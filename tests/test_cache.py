"""结果缓存测试：内存缓存 TTL、容量上限 LRU 淘汰、Redis 正常与故障回落。"""

from __future__ import annotations

import pytest

from services.cache import MemoryResultCache, RedisResultCache


class FakeClock:
    def __init__(self, initial: float = 100.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.mark.asyncio
async def test_memory_cache_ttl_expiration():
    clock = FakeClock()
    cache = MemoryResultCache(ttl_seconds=10, max_items=10, clock=clock)

    await cache.set("user_a", "report_1")
    clock.advance(5)
    assert await cache.pop("user_a") == "report_1"
    assert await cache.pop("user_a") is None

    await cache.set("user_b", "report_2")
    clock.advance(11)
    assert await cache.pop("user_b") is None


@pytest.mark.asyncio
async def test_memory_cache_capacity_limit_evicts_oldest():
    clock = FakeClock()
    cache = MemoryResultCache(ttl_seconds=60, max_items=2, clock=clock)

    await cache.set("u1", "r1")
    await cache.set("u2", "r2")
    await cache.set("u3", "r3")

    assert await cache.size() == 2
    assert await cache.pop("u1") is None
    assert await cache.pop("u2") == "r2"
    assert await cache.pop("u3") == "r3"


class FakeRedisClient:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.data: dict[str, str] = {}
        self.closed = False

    async def setex(self, key: str, _ttl: int, value: str) -> None:
        if self.fail:
            raise ConnectionError("redis down")
        self.data[key] = value

    async def get(self, key: str):
        if self.fail:
            raise ConnectionError("redis down")
        return self.data.get(key)

    async def delete(self, key: str) -> None:
        self.data.pop(key, None)

    async def aclose(self) -> None:
        self.closed = True


@pytest.mark.asyncio
async def test_redis_cache_uses_hashed_key_and_fallback_on_error():
    fake_ok = FakeRedisClient(fail=False)
    cache = RedisResultCache(redis_url="redis://mock:6379/0", ttl_seconds=60, redis_client=fake_ok)

    raw_openid = "oTestSensitiveOpenId123456"
    await cache.set(raw_openid, "result_from_redis")

    # 确认 Redis key 不含原始 openid
    assert all(raw_openid not in k for k in fake_ok.data.keys())
    assert await cache.pop(raw_openid) == "result_from_redis"
    await cache.close()
    assert fake_ok.closed is True

    # 模拟 Redis 宕机时自动回落内存缓存
    fake_down = FakeRedisClient(fail=True)
    fallback_cache = RedisResultCache(
        redis_url="redis://mock:6379/0",
        ttl_seconds=60,
        redis_client=fake_down,
    )
    await fallback_cache.set(raw_openid, "result_from_fallback")
    assert await fallback_cache.pop(raw_openid) == "result_from_fallback"
