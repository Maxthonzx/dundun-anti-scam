"""邀请码与白名单访问控制测试。"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from services.access_control import AccessControlService


@pytest.mark.asyncio
async def test_invite_bind_and_single_use(tmp_path):
    store = tmp_path / "access.json"
    svc = AccessControlService(store_path=str(store), max_users=2)

    code = await svc.create_invite_code(expires_hours=24)
    assert code.startswith("DUN")

    # 支持带中文前缀和空格的输入
    ok, reason = await svc.bind_openid_by_invite("openid_user_1", f"邀请码： {code.lower()} ")
    assert ok is True
    assert reason == "ok"
    assert await svc.is_allowed("openid_user_1") is True

    # 同一邀请码不能被第二个人重复使用
    ok2, reason2 = await svc.bind_openid_by_invite("openid_user_2", code)
    assert ok2 is False
    assert reason2 == "code_used"

    # 持久化文件中不得明文保存原始 openid
    raw_json = store.read_text(encoding="utf-8")
    assert "openid_user_1" not in raw_json


@pytest.mark.asyncio
async def test_invite_disabled_expired_and_user_limit(tmp_path):
    svc = AccessControlService(store_path=str(tmp_path / "access.json"), max_users=1)

    code_disabled = await svc.create_invite_code(expires_hours=24)
    ok_d, _ = await svc.set_invite_disabled(code_disabled, disabled=True)
    assert ok_d is True
    ok, reason = await svc.bind_openid_by_invite("u_a", code_disabled)
    assert (ok, reason) == (False, "code_disabled")

    # 人为将邀请码改为过期
    code_expired = await svc.create_invite_code(expires_hours=24)
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    svc._state["invites"][code_expired]["expires_at"] = past
    ok, reason = await svc.bind_openid_by_invite("u_b", code_expired)
    assert (ok, reason) == (False, "code_expired")

    # 达到人数上限
    code_ok1, code_ok2 = await svc.create_many_invite_codes(count=2, expires_hours=24)
    assert (await svc.bind_openid_by_invite("u_1", code_ok1)) == (True, "ok")
    assert (await svc.bind_openid_by_invite("u_2", code_ok2)) == (False, "user_limit_reached")

    # 已使用邀请码不可删除，未使用可删除
    assert (await svc.delete_invite(code_ok1)) == (False, "code_used")
    assert (await svc.delete_invite(code_ok2)) == (True, "ok")

    summary = await svc.dump_summary()
    assert summary["whitelist_count"] == 1
    assert summary["max_users"] == 1
