"""dundun-anti-scam：面向长辈的微信公众号反诈与辟谣鉴别助手（FastAPI 入口）。"""

from __future__ import annotations

import asyncio
import hmac
import logging
import re
from contextlib import asynccontextmanager
from typing import Callable, Optional

from dotenv import load_dotenv
from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from wechatpy import create_reply, parse_message
from wechatpy.exceptions import InvalidSignatureException
from wechatpy.utils import check_signature

load_dotenv()

from services.access_control import AccessControlService  # noqa: E402
from services.ai_engine import AntiFraudEngine, make_degraded_result  # noqa: E402
from services.cache import ResultCache, create_result_cache  # noqa: E402
from services.config import Settings, get_settings  # noqa: E402
from services.extractors.baidu_ocr import BaiduOCR  # noqa: E402
from services.extractors.wechat_crawler import WechatArticleCrawler  # noqa: E402
from services.privacy import configure_logging, hash_openid  # noqa: E402

logger = logging.getLogger(__name__)

FETCH_COMMANDS = {"结果", "查结果", "查询结果", "查询", "进度", "状态"}
URL_PATTERN = re.compile(r"https?://[^\s]+")

INVITE_REASON_MESSAGES = {
    "user_limit_reached": "🟡 当前可用名额已满，请联系管理员处理。",
    "code_expired": "🟡 邀请码已过期，请向管理员获取新的邀请码。",
    "code_used": "🟡 这个邀请码已被使用，请向管理员获取新的邀请码。",
    "code_disabled": "🟡 这个邀请码已被停用，请向管理员获取新的邀请码。",
    "invalid_code": (
        "🔒 您还未开通使用权限。\n\n"
        "请先把管理员发给您的【一次性邀请码】直接发送给我，绑定后即可使用。"
    ),
}

ADMIN_INVITES_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>邀请码管理</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Noto Sans CJK SC", "Microsoft YaHei", sans-serif; margin: 24px; color: #222; }
    .card { border: 1px solid #e5e7eb; border-radius: 12px; padding: 16px; margin-bottom: 16px; }
    .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 8px; }
    input, button { padding: 8px 10px; border-radius: 8px; border: 1px solid #d1d5db; }
    button { cursor: pointer; background: #111827; color: white; border: none; }
    button.gray { background: #6b7280; }
    button.red { background: #b91c1c; }
    table { width: 100%; border-collapse: collapse; }
    th, td { border-bottom: 1px solid #e5e7eb; text-align: left; padding: 8px; font-size: 14px; }
    .muted { color: #6b7280; font-size: 13px; }
    .ok { color: #047857; }
    .warn { color: #b45309; }
    .bad { color: #b91c1c; }
    code { background: #f3f4f6; padding: 2px 6px; border-radius: 6px; }
  </style>
</head>
<body>
  <h2>邀请码管理（内部小范围使用）</h2>
  <div class="card">
    <div class="row">
      <label for="token">管理员令牌：</label>
      <input id="token" type="password" placeholder="ACCESS_ADMIN_TOKEN" style="min-width:280px;" />
      <button class="gray" id="btn-save-token" type="button">保存令牌</button>
    </div>
    <div class="muted">先输入管理员令牌，再执行创建、禁用或删除操作。列表中的用户标识已做单向哈希脱敏。</div>
  </div>

  <div class="card">
    <div class="row">
      <label for="count">创建邀请码：</label>
      <input id="count" type="number" min="1" max="50" value="1" style="width:90px;" />
      <label for="hours">有效小时：</label>
      <input id="hours" type="number" min="1" value="168" style="width:90px;" />
      <button id="btn-create" type="button">生成</button>
      <button class="gray" id="btn-refresh" type="button">刷新</button>
    </div>
    <div id="created" class="muted"></div>
    <div id="summary" class="muted"></div>
  </div>

  <div class="card">
    <table>
      <thead>
        <tr>
          <th>邀请码</th><th>状态</th><th>创建时间</th><th>过期时间</th><th>绑定用户（脱敏）</th><th>操作</th>
        </tr>
      </thead>
      <tbody id="rows"></tbody>
    </table>
  </div>

<script>
  const tokenInput = document.getElementById('token');
  const rowsEl = document.getElementById('rows');
  const summaryEl = document.getElementById('summary');
  const createdEl = document.getElementById('created');
  tokenInput.value = sessionStorage.getItem('admin_token') || '';

  function headers() {
    return { 'Content-Type': 'application/json', 'X-Admin-Token': tokenInput.value.trim() };
  }

  function statusStyle(status) {
    if (status === 'active') return 'ok';
    if (status === 'expired' || status === 'disabled') return 'warn';
    return 'bad';
  }

  async function api(path, options = {}) {
    const resp = await fetch(path, { ...options, headers: { ...(options.headers || {}), ...headers() } });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || '请求失败');
    return data;
  }

  function createCell(text, className) {
    const td = document.createElement('td');
    if (className) td.className = className;
    td.textContent = text || '-';
    return td;
  }

  async function refreshAll() {
    if (!tokenInput.value.trim()) return;
    try {
      const s = await api('/admin/api/summary');
      summaryEl.textContent = `白名单 ${s.whitelist_count}/${s.max_users} | 邀请码总数 ${s.invite_total} | 已用 ${s.invite_used} | 未用 ${s.invite_unused} | 已停用 ${s.invite_disabled}`;
      const r = await api('/admin/api/invites');
      rowsEl.innerHTML = '';
      for (const it of r.invites) {
        const tr = document.createElement('tr');
        const tdCode = document.createElement('td');
        const codeEl = document.createElement('code');
        codeEl.textContent = it.code;
        tdCode.appendChild(codeEl);
        tr.appendChild(tdCode);

        tr.appendChild(createCell(it.status, statusStyle(it.status)));
        tr.appendChild(createCell(it.created_at));
        tr.appendChild(createCell(it.expires_at));
        tr.appendChild(createCell(it.used_by));

        const tdActions = document.createElement('td');
        const toggleBtn = document.createElement('button');
        toggleBtn.type = 'button';
        toggleBtn.className = 'gray';
        toggleBtn.textContent = it.disabled ? '启用' : '禁用';
        toggleBtn.addEventListener('click', () => toggleCode(it.code, !it.disabled));

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'red';
        delBtn.style.marginLeft = '6px';
        delBtn.textContent = '删除';
        delBtn.addEventListener('click', () => deleteCode(it.code));

        tdActions.appendChild(toggleBtn);
        tdActions.appendChild(delBtn);
        tr.appendChild(tdActions);
        rowsEl.appendChild(tr);
      }
    } catch (e) {
      alert(e.message);
    }
  }

  async function createCodes() {
    try {
      const count = Number(document.getElementById('count').value || 1);
      const expires_hours = Number(document.getElementById('hours').value || 168);
      const r = await api('/admin/api/invites', { method: 'POST', body: JSON.stringify({ count, expires_hours }) });
      createdEl.textContent = '新邀请码：' + r.codes.join('、');
      await refreshAll();
    } catch (e) {
      alert(e.message);
    }
  }

  async function toggleCode(code, disabled) {
    try {
      await api(`/admin/api/invites/${encodeURIComponent(code)}/disable`, { method: 'POST', body: JSON.stringify({ disabled }) });
      await refreshAll();
    } catch (e) {
      alert(e.message);
    }
  }

  async function deleteCode(code) {
    if (!confirm('确认删除邀请码 ' + code + ' ?')) return;
    try {
      await api(`/admin/api/invites/${encodeURIComponent(code)}`, { method: 'DELETE' });
      await refreshAll();
    } catch (e) {
      alert(e.message);
    }
  }

  document.getElementById('btn-save-token').addEventListener('click', () => {
    sessionStorage.setItem('admin_token', tokenInput.value.trim());
    alert('已保存到当前标签页会话');
    refreshAll();
  });
  document.getElementById('btn-create').addEventListener('click', createCodes);
  document.getElementById('btn-refresh').addEventListener('click', refreshAll);

  refreshAll();
</script>
</body>
</html>
"""


def _is_fetch_command(content: str) -> bool:
    return (content or "").strip() in FETCH_COMMANDS


def create_app(
    settings: Optional[Settings] = None,
    engine: Optional[AntiFraudEngine] = None,
    cache: Optional[ResultCache] = None,
    access_control_service: Optional[AccessControlService] = None,
    ocr_factory: Optional[Callable[[], BaiduOCR]] = None,
    crawler_factory: Optional[Callable[[], WechatArticleCrawler]] = None,
) -> FastAPI:
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    ai_engine = engine or AntiFraudEngine(settings=cfg)
    result_cache = cache or create_result_cache(
        redis_url=cfg.redis_url,
        ttl_seconds=cfg.result_cache_ttl_seconds,
        max_items=cfg.result_cache_max_items,
    )
    access_control = access_control_service or AccessControlService(
        store_path=cfg.access_store_path or None,
        max_users=cfg.max_whitelist_users,
    )
    make_ocr = ocr_factory or (
        lambda: BaiduOCR(
            api_key=cfg.baidu_ocr_api_key,
            secret_key=cfg.baidu_ocr_secret_key,
            timeout_seconds=cfg.ocr_timeout_seconds,
        )
    )
    make_crawler = crawler_factory or WechatArticleCrawler

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        logger.info(
            "服务启动 cache=%s search=%s access_control=%s llm_configured=%s ocr_configured=%s",
            result_cache.backend_name,
            ai_engine.search_provider.name,
            cfg.access_control_enabled,
            bool(cfg.openai_api_key),
            bool(cfg.baidu_ocr_api_key and cfg.baidu_ocr_secret_key),
        )
        yield
        await result_cache.close()

    app = FastAPI(title="dundun-anti-scam", lifespan=lifespan)

    def _verify_wechat_signature(
        signature: Optional[str],
        timestamp: Optional[str],
        nonce: Optional[str],
    ) -> None:
        if not cfg.wechat_token:
            raise HTTPException(status_code=503, detail="WECHAT_TOKEN 未配置")
        if not (signature and timestamp and nonce):
            raise HTTPException(status_code=403, detail="Invalid Signature")
        try:
            check_signature(cfg.wechat_token, signature, timestamp, nonce)
        except InvalidSignatureException as exc:
            raise HTTPException(status_code=403, detail="Invalid Signature") from exc

    def _verify_admin_token(x_admin_token: Optional[str]) -> None:
        if not cfg.access_admin_token:
            raise HTTPException(status_code=503, detail="管理员令牌未配置（请设置 ACCESS_ADMIN_TOKEN）")
        if not x_admin_token or not hmac.compare_digest(x_admin_token, cfg.access_admin_token):
            raise HTTPException(status_code=401, detail="管理员令牌无效")

    async def _try_fast_text_reply(raw_content: str) -> Optional[str]:
        """在微信 5 秒回复窗口内尝试直出结论（含外链时不走快路径）。"""
        if URL_PATTERN.search(raw_content):
            return None
        try:
            return await asyncio.wait_for(
                ai_engine.analyze(raw_content, source_label="用户发送文本"),
                timeout=max(0.5, cfg.fast_path_timeout_seconds),
            )
        except Exception:
            return None

    async def _background_task_text(openid: str, raw_content: str) -> None:
        user_hash = hash_openid(openid)
        text_to_analyze = raw_content
        source_label = "用户发送文本"

        urls = URL_PATTERN.findall(raw_content)
        if urls:
            target_url = urls[0]
            crawler = make_crawler()
            try:
                res = await crawler.fetch(target_url)
                if res.get("success"):
                    title = res.get("title", "无标题")
                    content = res.get("content", "无正文")
                    text_to_analyze = (
                        f"【用户附言】\n{raw_content}\n\n"
                        f"【抓取的网页内容】\n标题：{title}\n正文：{content[:2000]}"
                    )
                    source_label = "网页抓取内容"
            except Exception as exc:
                logger.warning("网页抓取失败 user=%s err=%s", user_hash, type(exc).__name__)
            finally:
                try:
                    await crawler.cleanup()
                except Exception:
                    pass

        try:
            final_result = await ai_engine.analyze(text_to_analyze, source_label=source_label)
            await result_cache.set(openid, final_result)
        except Exception as exc:
            logger.warning("后台文本分析异常 user=%s err=%s", user_hash, type(exc).__name__)
            await result_cache.set(
                openid,
                make_degraded_result("网络拥堵或模型服务异常，暂无法完成分析。").format_reply(),
            )

    async def _background_task_vision(openid: str, image_url: str) -> None:
        user_hash = hash_openid(openid)
        try:
            ocr_engine = make_ocr()
            extracted_text = await ocr_engine.extract_text_from_url(image_url)

            if not extracted_text or len(extracted_text.strip()) < 5:
                await result_cache.set(
                    openid,
                    "🟢 【图片文字较少】\n\n未在图片中识别到足够多的文字内容。"
                    "如图片包含二维码或可疑操作引导，仍请谨慎核实，切勿随意扫码转账。",
                )
                return

            normalized_text = extracted_text.strip()
            truncated_text = normalized_text[: cfg.ocr_text_max_chars]
            if len(normalized_text) > cfg.ocr_text_max_chars:
                truncated_text += "\n\n[系统提示] 已截取长图前半部分文字进行分析。"

            final_result = await ai_engine.analyze(truncated_text, source_label="图片 OCR 识别文字")
            await result_cache.set(openid, final_result)
        except Exception as exc:
            logger.warning("后台图片识别异常 user=%s err=%s", user_hash, type(exc).__name__)
            await result_cache.set(
                openid,
                make_degraded_result("图片文字识别服务暂不可用，无法分析该截图。").format_reply(),
            )

    @app.get("/")
    async def root():
        return {
            "service": "dundun-anti-scam",
            "message": "微信公众号反诈与辟谣鉴别助手服务已启动，请配置公众号回调至 /wechat",
            "health": "/health",
        }

    @app.get("/health")
    async def health():
        return {
            "status": "ok",
            "cache_backend": result_cache.backend_name,
            "search_provider": ai_engine.search_provider.name,
            "access_control_enabled": cfg.access_control_enabled,
            "llm_configured": bool(cfg.openai_api_key),
            "ocr_configured": bool(cfg.baidu_ocr_api_key and cfg.baidu_ocr_secret_key),
        }

    @app.get("/wechat")
    @app.get("/wechat/", include_in_schema=False)
    async def verify_wechat(
        signature: str = Query(...),
        timestamp: str = Query(...),
        nonce: str = Query(...),
        echostr: str = Query(...),
    ):
        _verify_wechat_signature(signature, timestamp, nonce)
        return PlainTextResponse(content=echostr)

    @app.post("/wechat")
    @app.post("/wechat/", include_in_schema=False)
    async def handle_wechat_message(
        request: Request,
        background_tasks: BackgroundTasks,
        signature: Optional[str] = Query(default=None),
        timestamp: Optional[str] = Query(default=None),
        nonce: Optional[str] = Query(default=None),
    ):
        if cfg.wechat_verify_signature:
            _verify_wechat_signature(signature, timestamp, nonce)

        body = await request.body()
        try:
            msg = parse_message(body)
        except Exception:
            return PlainTextResponse("error", status_code=400)

        user_id = msg.source
        user_hash = hash_openid(user_id)
        logger.info("收到微信消息 user=%s msg_type=%s", user_hash, msg.type)

        if msg.type == "text":
            content = (msg.content or "").strip()
            logger.info("处理文本消息 user=%s content_len=%d", user_hash, len(content))

            if cfg.access_control_enabled:
                is_allowed = await access_control.is_allowed(user_id)
                if not is_allowed:
                    bind_ok, bind_reason = await access_control.bind_openid_by_invite(user_id, content)
                    if bind_ok:
                        logger.info("邀请码绑定成功 user=%s", user_hash)
                        reply = create_reply(
                            "✅ 已完成绑定！您现在可以直接发送可疑文字、链接或图片给我分析。\n\n"
                            "如果内容较长需要后台分析，请稍等几秒后回复【结果】查看报告。",
                            msg,
                        )
                        return PlainTextResponse(content=reply.render(), media_type="application/xml")

                    logger.info("未授权访问或邀请码校验未通过 user=%s reason=%s", user_hash, bind_reason)
                    reply_text = INVITE_REASON_MESSAGES.get(
                        bind_reason, "🟡 邀请码无效，请检查后重试。"
                    )
                    reply = create_reply(reply_text, msg)
                    return PlainTextResponse(content=reply.render(), media_type="application/xml")

            ready_result = await result_cache.pop(user_id)
            if ready_result:
                if _is_fetch_command(content):
                    reply = create_reply(ready_result, msg)
                else:
                    background_tasks.add_task(_background_task_text, user_id, content)
                    reply = create_reply(
                        f"{ready_result}\n\n——\n"
                        "我也已收到您刚发的新内容，正在继续分析。一般 3~8 秒后再回复【结果】或任意文字即可查看。",
                        msg,
                    )
                return PlainTextResponse(content=reply.render(), media_type="application/xml")

            if _is_fetch_command(content):
                reply = create_reply(
                    "当前暂无待查看的鉴定报告。您可以直接发送可疑文字、链接或截图给我。",
                    msg,
                )
                return PlainTextResponse(content=reply.render(), media_type="application/xml")

            fast_result = await _try_fast_text_reply(content)
            if fast_result:
                reply = create_reply(fast_result, msg)
                return PlainTextResponse(content=reply.render(), media_type="application/xml")

            background_tasks.add_task(_background_task_text, user_id, content)
            reply = create_reply(
                "🔍 收到！这条内容较复杂，我已转入后台深度分析。\n\n"
                "👉 一般 3~8 秒后，请回复【结果】（或任意文字）即可查看完整报告。",
                msg,
            )
            return PlainTextResponse(content=reply.render(), media_type="application/xml")

        if msg.type == "image":
            if cfg.access_control_enabled and not await access_control.is_allowed(user_id):
                reply = create_reply(
                    "🔒 您还未开通使用权限。\n\n"
                    "请先把管理员发给您的【一次性邀请码】发送给我，绑定后即可使用图片鉴别。",
                    msg,
                )
                return PlainTextResponse(content=reply.render(), media_type="application/xml")

            ready_result = await result_cache.pop(user_id)
            pic_url = msg.image
            background_tasks.add_task(_background_task_vision, user_id, pic_url)

            if ready_result:
                reply = create_reply(
                    f"{ready_result}\n\n——\n"
                    "新图片已收到，正在识别文字并分析风险。一般 3~8 秒后回复【结果】即可查看。",
                    msg,
                )
                return PlainTextResponse(content=reply.render(), media_type="application/xml")

            reply = create_reply(
                "📸 已收到您的截图！正在识别图片文字并分析风险。\n\n"
                "👉 一般 3~8 秒后，请回复【结果】（或任意文字）即可查看报告。",
                msg,
            )
            return PlainTextResponse(content=reply.render(), media_type="application/xml")

        reply = create_reply(
            "暂不支持此类型消息。您可以直接复制可疑文字、转发链接或发送聊天/海报截图给我核查。",
            msg,
        )
        return PlainTextResponse(content=reply.render(), media_type="application/xml")

    @app.get("/admin/invites")
    async def admin_invites_page():
        return HTMLResponse(content=ADMIN_INVITES_HTML)

    @app.get("/admin/api/summary")
    async def admin_summary(x_admin_token: Optional[str] = Header(default=None)):
        _verify_admin_token(x_admin_token)
        return await access_control.dump_summary()

    @app.get("/admin/api/invites")
    async def admin_list_invites(x_admin_token: Optional[str] = Header(default=None)):
        _verify_admin_token(x_admin_token)
        return {"invites": await access_control.list_invites()}

    @app.post("/admin/api/invites")
    async def admin_create_invites(request: Request, x_admin_token: Optional[str] = Header(default=None)):
        _verify_admin_token(x_admin_token)
        body = await request.json()
        count = int(body.get("count", 1))
        expires_hours = int(body.get("expires_hours", 168))
        codes = await access_control.create_many_invite_codes(count=count, expires_hours=expires_hours)
        return {"codes": codes}

    @app.post("/admin/api/invites/{code}/disable")
    async def admin_disable_invite(
        code: str,
        request: Request,
        x_admin_token: Optional[str] = Header(default=None),
    ):
        _verify_admin_token(x_admin_token)
        body = await request.json()
        disabled = bool(body.get("disabled", True))
        ok, reason = await access_control.set_invite_disabled(code, disabled=disabled)
        if not ok:
            raise HTTPException(status_code=400, detail=reason)
        return {"ok": True}

    @app.delete("/admin/api/invites/{code}")
    async def admin_delete_invite(code: str, x_admin_token: Optional[str] = Header(default=None)):
        _verify_admin_token(x_admin_token)
        ok, reason = await access_control.delete_invite(code)
        if not ok:
            raise HTTPException(status_code=400, detail=reason)
        return {"ok": True}

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
