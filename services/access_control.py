"""内部小范围访问控制：一次性邀请码绑定 + OpenID 白名单。"""

from __future__ import annotations

import asyncio
import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from services.privacy import hash_openid


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts)
    except Exception:
        return None


class AccessControlService:
    """白名单与一次性邀请码服务（适用于家庭/内部小规模场景）。"""

    def __init__(self, store_path: Optional[str] = None, max_users: int = 30) -> None:
        default_path = Path(__file__).resolve().parents[1] / "data" / "access_control.json"
        self.store_path = Path(store_path).expanduser() if store_path else default_path
        self.max_users = max(1, max_users)
        self._lock = asyncio.Lock()
        self._state = self._load_state()

    @staticmethod
    def normalize_code(raw: str) -> str:
        """将用户输入的常见前缀、空格与符号归一化为标准邀请码。"""
        if not raw:
            return ""
        txt = raw.strip().upper()
        for prefix in ("邀请码", "绑定码", "激活码", "INVITE", "CODE", "：", ":"):
            txt = txt.replace(prefix, "")
        return "".join(ch for ch in txt if ch.isalnum())

    def _load_state(self) -> Dict:
        if not self.store_path.exists():
            return {"whitelist": {}, "invites": {}}

        try:
            with self.store_path.open("r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return {"whitelist": {}, "invites": {}}
            data.setdefault("whitelist", {})
            data.setdefault("invites", {})
            return data
        except Exception:
            return {"whitelist": {}, "invites": {}}

    def _save_state(self) -> None:
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        with self.store_path.open("w", encoding="utf-8") as f:
            json.dump(self._state, f, ensure_ascii=False, indent=2)

    @staticmethod
    def _generate_code() -> str:
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        body = "".join(secrets.choice(alphabet) for _ in range(8))
        return f"DUN{body}"

    async def create_invite_code(self, expires_hours: int = 72) -> str:
        async with self._lock:
            while True:
                code = self._generate_code()
                if code not in self._state["invites"]:
                    break

            expires_at = datetime.now(timezone.utc) + timedelta(hours=max(1, expires_hours))
            self._state["invites"][code] = {
                "created_at": _utc_now_iso(),
                "expires_at": expires_at.isoformat(),
                "disabled": False,
                "used_by_hash": None,
                "used_at": None,
            }
            self._save_state()
            return code

    async def create_many_invite_codes(self, count: int = 1, expires_hours: int = 72) -> List[str]:
        codes: List[str] = []
        for _ in range(max(1, min(count, 100))):
            codes.append(await self.create_invite_code(expires_hours=expires_hours))
        return codes

    async def is_allowed(self, openid: str) -> bool:
        user_hash = hash_openid(openid)
        # 兼容历史上可能按原值写入的条目，但新写入全部存单向哈希
        whitelist = self._state["whitelist"]
        return user_hash in whitelist or openid in whitelist

    async def whitelist_count(self) -> int:
        return len(self._state["whitelist"])

    async def bind_openid_by_invite(self, openid: str, raw_code: str) -> Tuple[bool, str]:
        """使用一次性邀请码绑定用户，返回 (success, reason)。"""
        code = self.normalize_code(raw_code)
        if not code:
            return False, "invalid_code"

        user_hash = hash_openid(openid)

        async with self._lock:
            if user_hash in self._state["whitelist"] or openid in self._state["whitelist"]:
                return True, "already_allowed"

            if len(self._state["whitelist"]) >= self.max_users:
                return False, "user_limit_reached"

            invite = self._state["invites"].get(code)
            if not invite:
                return False, "invalid_code"

            if bool(invite.get("disabled", False)):
                return False, "code_disabled"

            expires_at = _parse_iso(invite.get("expires_at"))
            if expires_at and datetime.now(timezone.utc) > expires_at:
                return False, "code_expired"

            if invite.get("used_by_hash") or invite.get("used_by"):
                return False, "code_used"

            now_iso = _utc_now_iso()
            invite["used_by_hash"] = user_hash
            invite["used_at"] = now_iso
            self._state["whitelist"][user_hash] = {
                "bound_at": now_iso,
                "source": "invite",
                "invite_code": code,
            }
            self._save_state()
            return True, "ok"

    async def add_openid_manual(self, openid: str) -> str:
        """手动将用户加入白名单（仅保存哈希标识），返回哈希 ID。"""
        user_hash = hash_openid(openid)
        async with self._lock:
            if user_hash not in self._state["whitelist"]:
                self._state["whitelist"][user_hash] = {
                    "bound_at": _utc_now_iso(),
                    "source": "manual",
                }
                self._save_state()
        return user_hash

    async def dump_summary(self) -> Dict:
        async with self._lock:
            invites = self._state["invites"]
            whitelist = self._state["whitelist"]
            used = sum(1 for item in invites.values() if item.get("used_by_hash") or item.get("used_by"))
            unused = len(invites) - used
            disabled = sum(1 for item in invites.values() if bool(item.get("disabled", False)))
            return {
                "whitelist_count": len(whitelist),
                "invite_total": len(invites),
                "invite_used": used,
                "invite_unused": unused,
                "invite_disabled": disabled,
                "max_users": self.max_users,
            }

    async def list_invites(self) -> List[Dict]:
        async with self._lock:
            now = datetime.now(timezone.utc)
            rows: List[Dict] = []
            for code, item in self._state["invites"].items():
                expires_at_raw = item.get("expires_at")
                expires_at = _parse_iso(expires_at_raw)
                expired = bool(expires_at and now > expires_at)
                disabled = bool(item.get("disabled", False))
                used_by_hash = item.get("used_by_hash") or (
                    hash_openid(item.get("used_by")) if item.get("used_by") else None
                )

                if used_by_hash:
                    status = "used"
                elif disabled:
                    status = "disabled"
                elif expired:
                    status = "expired"
                else:
                    status = "active"

                rows.append(
                    {
                        "code": code,
                        "status": status,
                        "created_at": item.get("created_at"),
                        "expires_at": expires_at_raw,
                        "disabled": disabled,
                        "used_by": used_by_hash,
                        "used_at": item.get("used_at"),
                    }
                )

            rows.sort(key=lambda x: x.get("created_at") or "", reverse=True)
            return rows

    async def set_invite_disabled(self, raw_code: str, disabled: bool) -> Tuple[bool, str]:
        code = self.normalize_code(raw_code)
        if not code:
            return False, "invalid_code"

        async with self._lock:
            invite = self._state["invites"].get(code)
            if not invite:
                return False, "invalid_code"

            if invite.get("used_by_hash") or invite.get("used_by"):
                return False, "code_used"

            invite["disabled"] = bool(disabled)
            self._save_state()
            return True, "ok"

    async def delete_invite(self, raw_code: str) -> Tuple[bool, str]:
        code = self.normalize_code(raw_code)
        if not code:
            return False, "invalid_code"

        async with self._lock:
            invite = self._state["invites"].get(code)
            if not invite:
                return False, "invalid_code"

            if invite.get("used_by_hash") or invite.get("used_by"):
                return False, "code_used"

            self._state["invites"].pop(code, None)
            self._save_state()
            return True, "ok"
