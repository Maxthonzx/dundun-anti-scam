#!/usr/bin/env python3
"""白名单与一次性邀请码命令行管理工具。"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

load_dotenv(ROOT / ".env")

from services.access_control import AccessControlService  # noqa: E402
from services.config import get_settings  # noqa: E402


def _get_service() -> AccessControlService:
    cfg = get_settings()
    return AccessControlService(
        store_path=cfg.access_store_path or None,
        max_users=cfg.max_whitelist_users,
    )


async def cmd_create(args: argparse.Namespace) -> None:
    svc = _get_service()
    codes = await svc.create_many_invite_codes(
        count=args.count,
        expires_hours=args.expires_hours,
    )
    print("已生成一次性邀请码：")
    for code in codes:
        print(code)


async def cmd_summary(_args: argparse.Namespace) -> None:
    svc = _get_service()
    s = await svc.dump_summary()
    print("访问控制概览：")
    print(f"- 白名单人数: {s['whitelist_count']} / {s['max_users']}")
    print(f"- 邀请码总数: {s['invite_total']}")
    print(f"- 已使用邀请码: {s['invite_used']}")
    print(f"- 未使用邀请码: {s['invite_unused']}")
    print(f"- 已停用邀请码: {s['invite_disabled']}")


async def cmd_whitelist_add(args: argparse.Namespace) -> None:
    svc = _get_service()
    user_hash = await svc.add_openid_manual(args.openid)
    print(f"已手动加入白名单（脱敏标识）: {user_hash}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="白名单与一次性邀请码管理工具")
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("create", help="生成一次性邀请码")
    p_create.add_argument("--count", type=int, default=1, help="生成数量，默认 1")
    p_create.add_argument("--expires-hours", type=int, default=72, help="过期小时数，默认 72")

    sub.add_parser("summary", help="查看白名单与邀请码概览")

    p_wl_add = sub.add_parser("whitelist-add", help="手动加入白名单（仅保存哈希）")
    p_wl_add.add_argument("openid", help="目标微信 OpenID")

    return parser


async def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "create":
        await cmd_create(args)
    elif args.command == "summary":
        await cmd_summary(args)
    elif args.command == "whitelist-add":
        await cmd_whitelist_add(args)


if __name__ == "__main__":
    asyncio.run(main())
