"""可插拔联网核查搜索 Provider（默认 DDGS，支持关闭或扩展自定义实现）。"""

from __future__ import annotations

import asyncio
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SearchResult:
    title: str
    snippet: str
    url: str = ""


class SearchProvider(ABC):
    """搜索核查提供者抽象基类。"""

    name: str = "base"
    enabled: bool = True

    @abstractmethod
    async def search(self, query: str, max_results: int = 3) -> List[SearchResult]:
        """执行联网辟谣搜索。实现方在出错时应抛出异常或返回空列表。"""

    async def safe_search_text(self, query: str, max_results: int = 3) -> str:
        """面向大模型工具调用的安全封装：任何失败均不影响主流程。"""
        cleaned = (query or "").strip()
        if not self.enabled:
            return "当前未启用联网搜索，请仅基于内容本身进行谨慎分析。"
        if not cleaned:
            return "未提供有效的核查关键词。"

        try:
            items = await self.search(cleaned[:120], max_results=max(1, max_results))
        except asyncio.TimeoutError:
            logger.warning("搜索核查超时 provider=%s", self.name)
            return "联网搜索超时，已跳过搜索，请基于内容本身谨慎分析。"
        except Exception as exc:
            logger.warning("搜索核查失败 provider=%s err=%s", self.name, type(exc).__name__)
            return "联网搜索暂不可用，已跳过搜索，请基于内容本身谨慎分析。"

        if not items:
            return "未搜索到明确的公开辟谣条目，请结合常识与风险特征谨慎判断。"

        lines = []
        for item in items[:max_results]:
            title = (item.title or "").strip()[:120]
            snippet = (item.snippet or "").strip()[:260]
            if title or snippet:
                lines.append(f"- {title}: {snippet}")
        return "\n".join(lines) if lines else "未搜索到明确的公开辟谣条目。"


class DisabledSearchProvider(SearchProvider):
    """关闭联网搜索时的空实现。"""

    name = "none"
    enabled = False

    async def search(self, query: str, max_results: int = 3) -> List[SearchResult]:
        return []


class DDGSSearchProvider(SearchProvider):
    """基于 DDGS（DuckDuckGo Search）的默认辟谣搜索实现。"""

    name = "ddgs"
    enabled = True

    def __init__(self, timeout_seconds: float = 6.0) -> None:
        self.timeout_seconds = max(1.0, timeout_seconds)

    @staticmethod
    def _sync_ddgs_query(query: str, max_results: int) -> List[SearchResult]:
        try:
            from ddgs import DDGS
        except ImportError:
            from duckduckgo_search import DDGS  # type: ignore[no-redef]

        search_expr = f"{query} (site:piyao.org.cn OR site:jiaozhen.qq.com OR 辟谣)"
        with DDGS() as ddgs:
            raw_results = list(ddgs.text(search_expr, max_results=max_results))

        parsed: List[SearchResult] = []
        for entry in raw_results:
            if not isinstance(entry, dict):
                continue
            parsed.append(
                SearchResult(
                    title=str(entry.get("title") or ""),
                    snippet=str(entry.get("body") or entry.get("snippet") or ""),
                    url=str(entry.get("href") or entry.get("url") or ""),
                )
            )
        return parsed

    async def search(self, query: str, max_results: int = 3) -> List[SearchResult]:
        return await asyncio.wait_for(
            asyncio.to_thread(self._sync_ddgs_query, query, max_results),
            timeout=self.timeout_seconds,
        )


ProviderFactory = Callable[[float], SearchProvider]

_PROVIDER_REGISTRY: Dict[str, ProviderFactory] = {
    "ddgs": lambda timeout: DDGSSearchProvider(timeout_seconds=timeout),
    "none": lambda _timeout: DisabledSearchProvider(),
    "off": lambda _timeout: DisabledSearchProvider(),
    "disabled": lambda _timeout: DisabledSearchProvider(),
}


def register_search_provider(name: str, factory: ProviderFactory) -> None:
    """允许外部注册自定义搜索 Provider（如自建辟谣库、SearXNG 等）。"""
    _PROVIDER_REGISTRY[name.strip().lower()] = factory


def create_search_provider(
    provider_name: Optional[str] = None,
    timeout_seconds: float = 6.0,
) -> SearchProvider:
    """按名称创建搜索 Provider；未知名称将记录告警并安全降级为关闭状态。"""
    normalized = (provider_name or "ddgs").strip().lower()
    factory = _PROVIDER_REGISTRY.get(normalized)
    if factory is None:
        logger.warning("未知搜索 provider=%s，已安全关闭联网搜索", normalized)
        return DisabledSearchProvider()
    return factory(timeout_seconds)
