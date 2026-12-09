"""微信公众号文章解析与抓取（Playwright 按需懒加载，未安装不影响主服务启动）。"""

from __future__ import annotations

import asyncio
import re
from typing import Any, Optional

from bs4 import BeautifulSoup


class WechatArticleParser:
    """提取和解析微信公众号文章 HTML。"""

    @staticmethod
    def parse(html: str, url: str) -> dict:
        soup = BeautifulSoup(html, "html.parser")

        og_image = soup.find("meta", property="og:image")
        cover_url = og_image.get("content", "") if og_image else ""

        title_elem = soup.find("h1", {"id": "activity-name"})
        title = title_elem.get_text(strip=True) if title_elem else "未找到标题"

        author_elem = soup.find("a", {"id": "js_name"}) or soup.find("span", {"id": "js_author_name"})
        author = author_elem.get_text(strip=True) if author_elem else "未知公众号"

        time_elem = soup.find("em", {"id": "publish_time"})
        publish_time = time_elem.get_text(strip=True) if time_elem else "未知时间"

        content_elem = soup.find("div", {"id": "js_content"})
        content = "未找到正文内容"

        if content_elem:
            for tag in content_elem.find_all(["script", "style"]):
                tag.decompose()
            text = content_elem.get_text(separator="\n", strip=True)
            text = re.sub(r"\n{3,}", "\n\n", text)
            text = re.sub(r" {2,}", " ", text)
            content = text.strip()

        return {
            "title": title,
            "author": author,
            "publish_time": publish_time,
            "content": content,
            "cover_url": cover_url,
            "source_url": url,
        }


class WechatArticleCrawler:
    """基于 Playwright 获取公众号文章正文（可选依赖）。"""

    _init_lock = asyncio.Lock()
    _fetch_semaphore = asyncio.Semaphore(2)

    def __init__(self) -> None:
        self.playwright: Optional[Any] = None
        self.browser: Optional[Any] = None
        self.context: Optional[Any] = None

    async def initialize(self) -> None:
        if self.browser:
            return

        async with WechatArticleCrawler._init_lock:
            if self.browser:
                return
            from playwright.async_api import async_playwright

            self.playwright = await async_playwright().start()
            self.browser = await self.playwright.chromium.launch(
                headless=True,
                args=["--disable-blink-features=AutomationControlled"],
            )
            self.context = await self.browser.new_context(
                viewport={"width": 1280, "height": 800},
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
                ),
            )

    async def fetch(self, url: str) -> dict:
        async with WechatArticleCrawler._fetch_semaphore:
            try:
                await self.initialize()
                page = await self.context.new_page()
                try:
                    await page.goto(url, wait_until="networkidle", timeout=30000)
                    await page.wait_for_selector("#js_content", timeout=10000)
                    html_content = await page.content()
                    result = WechatArticleParser.parse(html_content, url)
                    return {"success": True, **result, "error": None}
                finally:
                    await page.close()
            except Exception as exc:
                return {"success": False, "error": f"文章抓取失败: {type(exc).__name__}"}

    async def cleanup(self) -> None:
        if self.context:
            await self.context.close()
            self.context = None
        if self.browser:
            await self.browser.close()
            self.browser = None
        if self.playwright:
            await self.playwright.stop()
            self.playwright = None
