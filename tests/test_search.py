"""可插拔搜索 Provider 测试。"""

from __future__ import annotations

import asyncio

import pytest

from services.search import (
    DDGSSearchProvider,
    DisabledSearchProvider,
    SearchProvider,
    SearchResult,
    create_search_provider,
    register_search_provider,
)


@pytest.mark.asyncio
async def test_disabled_search_provider():
    provider = create_search_provider("none")
    assert isinstance(provider, DisabledSearchProvider)
    assert provider.enabled is False
    text = await provider.safe_search_text("测试关键词")
    assert "未启用" in text


@pytest.mark.asyncio
async def test_unknown_provider_degrades_to_disabled():
    provider = create_search_provider("nonexistent_provider_xyz")
    assert provider.enabled is False


@pytest.mark.asyncio
async def test_ddgs_provider_mocked_and_timeout_safe(monkeypatch):
    provider = DDGSSearchProvider(timeout_seconds=1.0)

    monkeypatch.setattr(
        DDGSSearchProvider,
        "_sync_ddgs_query",
        staticmethod(
            lambda query, max_results: [
                SearchResult(title="虚构辟谣条目", snippet=f"关于{query}的辟谣说明")
            ]
        ),
    )
    text = await provider.safe_search_text("某虚构传言")
    assert "虚构辟谣条目" in text

    async def _slow_search(query: str, max_results: int = 3):
        raise asyncio.TimeoutError()

    monkeypatch.setattr(provider, "search", _slow_search)
    timeout_text = await provider.safe_search_text("超时查询")
    assert "超时" in timeout_text


@pytest.mark.asyncio
async def test_custom_search_provider_registration():
    class CustomProvider(SearchProvider):
        name = "custom_test"
        enabled = True

        async def search(self, query: str, max_results: int = 3):
            return [SearchResult(title="自定义库", snippet=f"命中:{query}")]

    register_search_provider("custom_test", lambda _timeout: CustomProvider())
    provider = create_search_provider("custom_test")
    out = await provider.safe_search_text("样例")
    assert "自定义库" in out
