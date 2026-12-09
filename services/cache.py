"""结果缓存层：默认使用带 TTL 与容量上限的内存缓存，可选切换至 Redis。"""

from __future__ import annotations

import asyncio
import logging
import time
from abc import ABC, abstractmethod
from collections import OrderedDict
from typing import Callable, Optional

from services.privacy import hash_openid

logger = logging.getLogger(__name__)


class ResultCache(ABC):
    """鉴定结果缓存抽象接口。"""

    backend_name: str = "unknown"

    @abstractmethod
    async def set(self, user_key: str, value: str, ttl_seconds: Optional[int] = None) -> None:
        """写入用户最新鉴定结果。"""

    @abstractmethod
    async def pop(self, user_key: str) -> Optional[str]:
        """读取并移除用户鉴定结果（已过期返回 None）。"""

    async def close(self) -> None:
        """释放缓存资源（可选实现）。"""


class MemoryResultCache(ResultCache):
    """基于 OrderedDict 的内存 LRU + TTL 缓存。"""

    backend_name = "memory"

    def __init__(
        self,
        ttl_seconds: int = 1800,
        max_items: int = 1000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ttl_seconds = max(1, ttl_seconds)
        self.max_items = max(1, max_items)
        self._clock = clock
        self._lock = asyncio.Lock()
        self._store: OrderedDict[str, tuple[str, float]] = OrderedDict()

    def _purge_expired_locked(self, now: float) -> None:
        expired_keys = [k for k, (_, expires_at) in self._store.items() if expires_at <= now]
        for key in expired_keys:
            self._store.pop(key, None)

    async def set(self, user_key: str, value: str, ttl_seconds: Optional[int] = None) -> None:
        ttl = max(1, ttl_seconds if ttl_seconds is not None else self.ttl_seconds)
        now = self._clock()
        expires_at = now + ttl

        async with self._lock:
            self._purge_expired_locked(now)
            if user_key in self._store:
                self._store.move_to_end(user_key)
            self._store[user_key] = (value, expires_at)

            while len(self._store) > self.max_items:
                self._store.popitem(last=False)

    async def pop(self, user_key: str) -> Optional[str]:
        now = self._clock()
        async with self._lock:
            self._purge_expired_locked(now)
            item = self._store.pop(user_key, None)
            if item is None:
                return None
            value, expires_at = item
            if expires_at <= now:
                return None
            return value

    async def size(self) -> int:
        now = self._clock()
        async with self._lock:
            self._purge_expired_locked(now)
            return len(self._store)


class RedisResultCache(ResultCache):
    """Redis 缓存实现，故障时自动回落至内存缓存以保证可用性。"""

    backend_name = "redis"

    def __init__(
        self,
        redis_url: str,
        ttl_seconds: int = 1800,
        max_fallback_items: int = 1000,
        redis_client: Optional[object] = None,
    ) -> None:
        self.ttl_seconds = max(1, ttl_seconds)
        self._fallback = MemoryResultCache(ttl_seconds=ttl_seconds, max_items=max_fallback_items)
        if redis_client is not None:
            self._redis = redis_client
        else:
            from redis.asyncio import Redis

            self._redis = Redis.from_url(redis_url, decode_responses=True)

    @staticmethod
    def _build_key(user_key: str) -> str:
        # 使用单向哈希作为 key，避免 Redis 中明文存储微信 OpenID
        return f"dundun:result:{hash_openid(user_key)}"

    async def set(self, user_key: str, value: str, ttl_seconds: Optional[int] = None) -> None:
        ttl = max(1, ttl_seconds if ttl_seconds is not None else self.ttl_seconds)
        key = self._build_key(user_key)
        try:
            await self._redis.setex(key, ttl, value)
            return
        except Exception as exc:
            logger.warning("Redis set 失败，回落到内存缓存: %s", type(exc).__name__)
        await self._fallback.set(user_key, value, ttl_seconds=ttl)

    async def pop(self, user_key: str) -> Optional[str]:
        key = self._build_key(user_key)
        try:
            value = await self._redis.get(key)
            if value is not None:
                await self._redis.delete(key)
                return str(value)
        except Exception as exc:
            logger.warning("Redis pop 失败，尝试内存回落缓存: %s", type(exc).__name__)
        return await self._fallback.pop(user_key)

    async def close(self) -> None:
        close_fn = getattr(self._redis, "aclose", None) or getattr(self._redis, "close", None)
        if close_fn is None:
            return
        try:
            res = close_fn()
            if asyncio.iscoroutine(res):
                await res
        except Exception as exc:
            logger.debug("关闭 Redis 连接时忽略异常: %s", type(exc).__name__)


def create_result_cache(
    redis_url: str = "",
    ttl_seconds: int = 1800,
    max_items: int = 1000,
) -> ResultCache:
    """根据配置构建缓存实例：默认内存缓存，配置 REDIS_URL 时启用 Redis。"""
    if redis_url.strip():
        try:
            return RedisResultCache(
                redis_url=redis_url.strip(),
                ttl_seconds=ttl_seconds,
                max_fallback_items=max_items,
            )
        except Exception as exc:
            logger.warning("初始化 Redis 缓存失败，已降级为内存缓存: %s", type(exc).__name__)
    return MemoryResultCache(ttl_seconds=ttl_seconds, max_items=max_items)
