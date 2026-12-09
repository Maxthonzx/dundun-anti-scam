"""百度云高精度 OCR 抽取器（支持超长截图切片与体积压缩）。"""

from __future__ import annotations

import base64
import os
import urllib.parse
from io import BytesIO
from typing import List, Optional

import httpx
from PIL import Image


class BaiduOCR:
    def __init__(
        self,
        api_key: Optional[str] = None,
        secret_key: Optional[str] = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        self.api_key = (api_key if api_key is not None else os.getenv("BAIDU_OCR_API_KEY", "")).strip()
        self.secret_key = (
            secret_key if secret_key is not None else os.getenv("BAIDU_OCR_SECRET_KEY", "")
        ).strip()
        self.timeout_seconds = max(1.0, timeout_seconds)
        self.token_url = "https://aip.baidubce.com/oauth/2.0/token"
        self.ocr_url = "https://aip.baidubce.com/rest/2.0/ocr/v1/accurate_basic"
        self._access_token: Optional[str] = None
        # 百度 OCR 单次尺寸与请求体限制保守阈值
        self.max_chunk_height = 4000
        self.max_chunk_width = 4000
        self.max_payload_bytes = 4 * 1024 * 1024

    def is_configured(self) -> bool:
        return bool(self.api_key and self.secret_key)

    async def get_access_token(self) -> str:
        """获取并缓存百度云鉴权 access_token。"""
        if self._access_token:
            return self._access_token

        if not self.is_configured():
            raise RuntimeError("未配置 BAIDU_OCR_API_KEY 或 BAIDU_OCR_SECRET_KEY")

        params = {
            "grant_type": "client_credentials",
            "client_id": self.api_key,
            "client_secret": self.secret_key,
        }
        async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
            resp = await client.post(self.token_url, params=params)
            data = resp.json()
            if "access_token" in data:
                self._access_token = str(data["access_token"])
                return self._access_token
            err_desc = data.get("error_description") or data.get("error") or "未知鉴权错误"
            raise RuntimeError(f"获取百度 OCR Token 失败: {err_desc}")

    async def extract_text_from_url(self, image_url: str) -> str:
        """从微信临时图片链接下载并抽取文字。"""
        async with httpx.AsyncClient(timeout=self.timeout_seconds, follow_redirects=True) as client:
            img_resp = await client.get(image_url)
            if img_resp.status_code != 200:
                raise RuntimeError(f"下载图片失败，状态码: {img_resp.status_code}")
            image_data = img_resp.content

        return await self.extract_text_from_bytes(image_data)

    async def extract_text_from_bytes(self, image_data: bytes) -> str:
        """对图片字节进行切片压缩并逐片 OCR。"""
        image_chunks = self._prepare_image_chunks(image_data)
        all_lines: List[str] = []

        for chunk in image_chunks:
            chunk_text = await self._extract_single_chunk(chunk)
            if chunk_text:
                all_lines.extend(chunk_text.splitlines())

        return "\n".join(line for line in all_lines if line.strip()).strip()

    async def _extract_single_chunk(self, image_data: bytes) -> str:
        token = await self.get_access_token()
        b64_img = base64.b64encode(image_data).decode("utf-8")
        payload = f"image={urllib.parse.quote(b64_img)}"
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        }

        request_url = f"{self.ocr_url}?access_token={token}"
        async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
            resp = await client.post(request_url, content=payload, headers=headers)
            result = resp.json()

        if "words_result" in result:
            words_list = [str(item.get("words", "")) for item in result["words_result"]]
            return "\n".join(words_list)

        err_msg = result.get("error_msg", "未知 OCR 解析错误")
        raise RuntimeError(str(err_msg))

    def _prepare_image_chunks(self, image_data: bytes) -> List[bytes]:
        with Image.open(BytesIO(image_data)) as image:
            image = image.convert("RGB")
            width, height = image.size

            if width > self.max_chunk_width:
                ratio = self.max_chunk_width / width
                target_size = (self.max_chunk_width, max(1, int(height * ratio)))
                image = image.resize(target_size, Image.Resampling.LANCZOS)
                width, height = image.size

            chunks: List[bytes] = []
            top = 0
            while top < height:
                bottom = min(top + self.max_chunk_height, height)
                crop = image.crop((0, top, width, bottom))
                chunks.append(self._compress_image(crop))
                top = bottom

            return chunks

    def _compress_image(self, image: Image.Image) -> bytes:
        quality = 90
        while quality >= 40:
            output = BytesIO()
            image.save(output, format="JPEG", quality=quality, optimize=True)
            payload = output.getvalue()
            if len(payload) <= self.max_payload_bytes:
                return payload
            quality -= 10

        output = BytesIO()
        image.save(output, format="JPEG", quality=35, optimize=True)
        return output.getvalue()
