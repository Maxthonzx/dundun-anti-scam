"""隐私保护与安全日志工具：避免在日志和展示层泄露用户消息原文或原始 OpenID。"""

from __future__ import annotations

import hashlib
import logging


def hash_openid(openid: str | None) -> str:
    """将微信 OpenID 单向哈希并截断，用于日志关联与安全展示。"""
    if not openid:
        return "u_anonymous"
    digest = hashlib.sha256(openid.encode("utf-8")).hexdigest()[:12]
    return f"u_{digest}"


def configure_logging(level: str = "INFO") -> None:
    """配置结构化基础日志，不记录用户消息原文与原始标识。"""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    root_logger = logging.getLogger()
    if not root_logger.handlers:
        logging.basicConfig(
            level=numeric_level,
            format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        )
    else:
        root_logger.setLevel(numeric_level)
