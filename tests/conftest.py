"""公共测试夹具与 Mock 辅助类（所有测试不调用任何真实付费接口）。"""

from __future__ import annotations

from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, List, Optional

import pytest

from services.config import Settings
from services.search import SearchProvider, SearchResult


@dataclass
class MockToolCall:
    id: str
    name: str
    arguments: str

    @property
    def function(self) -> Any:
        return SimpleNamespace(name=self.name, arguments=self.arguments)


class MockLLMClient:
    """可编程的 Mock AsyncOpenAI 客户端。"""

    def __init__(self, responses: List[Any]) -> None:
        self._responses = list(responses)
        self.calls: List[dict] = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    async def _create(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        if not self._responses:
            raise RuntimeError("MockLLMClient 预设响应已耗尽")
        nxt = self._responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        if isinstance(nxt, tuple):
            content, tool_calls = nxt
        else:
            content, tool_calls = nxt, None
        message = SimpleNamespace(content=content, tool_calls=tool_calls)
        return SimpleNamespace(choices=[SimpleNamespace(message=message)])


class MockSearchProvider(SearchProvider):
    """可编程的 Mock 搜索 Provider。"""

    name = "mock_search"
    enabled = True

    def __init__(
        self,
        results: Optional[List[SearchResult]] = None,
        error: Optional[Exception] = None,
    ) -> None:
        self._results = results or []
        self._error = error
        self.queries: List[str] = []

    async def search(self, query: str, max_results: int = 3) -> List[SearchResult]:
        self.queries.append(query)
        if self._error is not None:
            raise self._error
        return self._results[:max_results]


@pytest.fixture
def base_settings(tmp_path) -> Settings:
    return Settings(
        wechat_token="test_wechat_verify_token",
        wechat_verify_signature=True,
        openai_api_key="test-placeholder-llm-key",
        openai_base_url="https://mock.local/v1",
        llm_model="mock-model",
        llm_timeout_seconds=5.0,
        backup_api_key="",
        backup_base_url="",
        backup_model="",
        baidu_ocr_api_key="",
        baidu_ocr_secret_key="",
        ocr_text_max_chars=3500,
        ocr_timeout_seconds=5.0,
        search_provider="none",
        search_max_results=3,
        search_timeout_seconds=3.0,
        redis_url="",
        result_cache_ttl_seconds=1800,
        result_cache_max_items=100,
        fast_path_timeout_seconds=2.0,
        access_control_enabled=True,
        max_whitelist_users=5,
        access_store_path=str(tmp_path / "access_control.json"),
        access_admin_token="test-admin-token-only",
        log_level="INFO",
    )
