"""集中式配置管理，所有敏感信息与运行参数均从环境变量读取。"""

from __future__ import annotations

import os
from dataclasses import dataclass


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return max(minimum, int(raw.strip()))
    except ValueError:
        return default


def _env_float(name: str, default: float, minimum: float = 0.1) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return max(minimum, float(raw.strip()))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    # 微信公众平台配置
    wechat_token: str
    wechat_verify_signature: bool

    # 主大模型配置（兼容 DeepSeek / OpenAI 接口）
    openai_api_key: str
    openai_base_url: str
    llm_model: str
    llm_timeout_seconds: float

    # 可选备用大模型配置
    backup_api_key: str
    backup_base_url: str
    backup_model: str

    # 百度 OCR 配置
    baidu_ocr_api_key: str
    baidu_ocr_secret_key: str
    ocr_text_max_chars: int
    ocr_timeout_seconds: float

    # 搜索核查配置（可插拔 provider）
    search_provider: str
    search_max_results: int
    search_timeout_seconds: float

    # 结果缓存配置（内存默认，Redis 可选）
    redis_url: str
    result_cache_ttl_seconds: int
    result_cache_max_items: int

    # 微信响应快路径超时（微信个人订阅号要求 5 秒内响应）
    fast_path_timeout_seconds: float

    # 访问控制（内部小范围邀请码 + 白名单）
    access_control_enabled: bool
    max_whitelist_users: int
    access_store_path: str
    access_admin_token: str

    # 日志配置
    log_level: str

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            wechat_token=os.getenv("WECHAT_TOKEN", "").strip(),
            wechat_verify_signature=_env_bool("WECHAT_VERIFY_SIGNATURE", True),
            openai_api_key=os.getenv("OPENAI_API_KEY", "").strip(),
            openai_base_url=os.getenv("OPENAI_BASE_URL", "https://api.deepseek.com").strip(),
            llm_model=os.getenv("LLM_MODEL", "deepseek-chat").strip() or "deepseek-chat",
            llm_timeout_seconds=_env_float("LLM_TIMEOUT_SECONDS", 20.0, minimum=1.0),
            backup_api_key=os.getenv("OPENAI_API_KEY_BACKUP", "").strip(),
            backup_base_url=os.getenv("OPENAI_BASE_URL_BACKUP", "").strip(),
            backup_model=os.getenv("LLM_MODEL_BACKUP", "").strip(),
            baidu_ocr_api_key=os.getenv("BAIDU_OCR_API_KEY", "").strip(),
            baidu_ocr_secret_key=os.getenv("BAIDU_OCR_SECRET_KEY", "").strip(),
            ocr_text_max_chars=_env_int("OCR_TEXT_MAX_CHARS", 3500, minimum=200),
            ocr_timeout_seconds=_env_float("OCR_TIMEOUT_SECONDS", 15.0, minimum=1.0),
            search_provider=os.getenv("SEARCH_PROVIDER", "ddgs").strip().lower() or "ddgs",
            search_max_results=_env_int("SEARCH_MAX_RESULTS", 3, minimum=1),
            search_timeout_seconds=_env_float("SEARCH_TIMEOUT_SECONDS", 6.0, minimum=1.0),
            redis_url=os.getenv("REDIS_URL", "").strip(),
            result_cache_ttl_seconds=_env_int("RESULT_CACHE_TTL_SECONDS", 1800, minimum=10),
            result_cache_max_items=_env_int("RESULT_CACHE_MAX_ITEMS", 1000, minimum=10),
            fast_path_timeout_seconds=_env_float("FAST_PATH_TIMEOUT_SECONDS", 4.2, minimum=0.5),
            access_control_enabled=_env_bool("ACCESS_CONTROL_ENABLED", True),
            max_whitelist_users=_env_int("MAX_WHITELIST_USERS", 30, minimum=1),
            access_store_path=os.getenv("ACCESS_STORE_PATH", "").strip(),
            access_admin_token=os.getenv("ACCESS_ADMIN_TOKEN", "").strip(),
            log_level=os.getenv("LOG_LEVEL", "INFO").strip().upper() or "INFO",
        )


def get_settings() -> Settings:
    """每次从当前环境变量构造配置，便于测试环境动态覆盖。"""
    return Settings.from_env()
