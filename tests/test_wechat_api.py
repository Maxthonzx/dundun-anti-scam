"""FastAPI 路由、微信验签、消息流、OCR Mock 与日志隐私测试。"""

from __future__ import annotations

import hashlib
import json
import logging

from fastapi.testclient import TestClient

from main import create_app
from services.access_control import AccessControlService
from services.ai_engine import AntiFraudEngine
from services.cache import MemoryResultCache
from services.config import Settings
from tests.conftest import MockLLMClient


def _make_wechat_signature(token: str, timestamp: str, nonce: str) -> str:
    parts = sorted([token, timestamp, nonce])
    return hashlib.sha1("".join(parts).encode("utf-8")).hexdigest()


def _text_xml(from_user: str, content: str) -> str:
    return (
        "<xml>"
        "<ToUserName><![CDATA[gh_test_official]]></ToUserName>"
        f"<FromUserName><![CDATA[{from_user}]]></FromUserName>"
        "<CreateTime>1700000000</CreateTime>"
        "<MsgType><![CDATA[text]]></MsgType>"
        f"<Content><![CDATA[{content}]]></Content>"
        "<MsgId>1234567890</MsgId>"
        "</xml>"
    )


def _image_xml(from_user: str, pic_url: str) -> str:
    return (
        "<xml>"
        "<ToUserName><![CDATA[gh_test_official]]></ToUserName>"
        f"<FromUserName><![CDATA[{from_user}]]></FromUserName>"
        "<CreateTime>1700000001</CreateTime>"
        "<MsgType><![CDATA[image]]></MsgType>"
        f"<PicUrl><![CDATA[{pic_url}]]></PicUrl>"
        "<MediaId><![CDATA[media_mock_1]]></MediaId>"
        "<MsgId>1234567891</MsgId>"
        "</xml>"
    )


class FakeOCR:
    def __init__(self, text: str) -> None:
        self.text = text

    async def extract_text_from_url(self, _image_url: str) -> str:
        return self.text


def test_health_returns_200_without_any_real_keys(tmp_path):
    """不配置任何真实密钥时，服务仍可正常启动且 /health 返回 200。"""
    empty_settings = Settings(
        wechat_token="",
        wechat_verify_signature=True,
        openai_api_key="",
        openai_base_url="https://api.deepseek.com",
        llm_model="deepseek-chat",
        llm_timeout_seconds=10.0,
        backup_api_key="",
        backup_base_url="",
        backup_model="",
        baidu_ocr_api_key="",
        baidu_ocr_secret_key="",
        ocr_text_max_chars=3500,
        ocr_timeout_seconds=10.0,
        search_provider="none",
        search_max_results=3,
        search_timeout_seconds=5.0,
        redis_url="",
        result_cache_ttl_seconds=1800,
        result_cache_max_items=100,
        fast_path_timeout_seconds=2.0,
        access_control_enabled=True,
        max_whitelist_users=30,
        access_store_path=str(tmp_path / "access.json"),
        access_admin_token="",
        log_level="INFO",
    )
    app = create_app(settings=empty_settings)
    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["cache_backend"] == "memory"
        assert body["llm_configured"] is False
        assert body["ocr_configured"] is False


def test_wechat_get_and_post_signature_verification(base_settings):
    app = create_app(settings=base_settings)
    ts = "1700000000"
    nonce = "randomnonce123"
    valid_sig = _make_wechat_signature(base_settings.wechat_token, ts, nonce)

    with TestClient(app) as client:
        # GET 验签成功
        ok_resp = client.get(
            "/wechat",
            params={"signature": valid_sig, "timestamp": ts, "nonce": nonce, "echostr": "hello_wx"},
        )
        assert ok_resp.status_code == 200
        assert ok_resp.text == "hello_wx"

        # GET 带尾斜杠验签成功
        slash_resp = client.get(
            "/wechat/",
            params={"signature": valid_sig, "timestamp": ts, "nonce": nonce, "echostr": "ok_slash"},
        )
        assert slash_resp.status_code == 200
        assert slash_resp.text == "ok_slash"

        # GET 验签失败
        bad_resp = client.get(
            "/wechat",
            params={"signature": "wrong_sig", "timestamp": ts, "nonce": nonce, "echostr": "hello_wx"},
        )
        assert bad_resp.status_code == 403

        # POST 缺签名或错签名返回 403
        post_no_sig = client.post(
            "/wechat",
            content=_text_xml("user_raw_id", "你好"),
            headers={"Content-Type": "application/xml"},
        )
        assert post_no_sig.status_code == 403

        post_bad_sig = client.post(
            "/wechat",
            params={"signature": "bad", "timestamp": ts, "nonce": nonce},
            content=_text_xml("user_raw_id", "你好"),
            headers={"Content-Type": "application/xml"},
        )
        assert post_bad_sig.status_code == 403


def test_wechat_invite_bind_text_and_ocr_flow_and_log_privacy(base_settings, caplog):
    """完整端到端流程（全 Mock）：邀请码绑定 -> 文本鉴别 -> 截图 OCR 鉴别 -> 日志脱敏检查。"""
    llm = MockLLMClient(
        [
            json.dumps(
                {
                    "verdict": "red",
                    "reasons": ["要求转账到安全账户属于典型电信诈骗"],
                    "advice": "切勿转账，立即拨打 96110。",
                },
                ensure_ascii=False,
            ),
            json.dumps(
                {
                    "verdict": "yellow",
                    "reasons": ["图片中提及验证码操作，请务必核实"],
                    "advice": "不要向陌生人透露验证码。",
                },
                ensure_ascii=False,
            ),
        ]
    )
    engine = AntiFraudEngine(settings=base_settings, llm_client=llm)
    cache = MemoryResultCache(ttl_seconds=60, max_items=10)
    ac = AccessControlService(store_path=base_settings.access_store_path, max_users=5)

    app = create_app(
        settings=base_settings,
        engine=engine,
        cache=cache,
        access_control_service=ac,
        ocr_factory=lambda: FakeOCR("【虚构截图文字】请立即提供手机验证码以领取补贴"),
    )

    ts = "1700000100"
    nonce = "nonce456"
    sig = _make_wechat_signature(base_settings.wechat_token, ts, nonce)
    params = {"signature": sig, "timestamp": ts, "nonce": nonce}

    raw_openid = "oPrivateRealLikeOpenId998877"
    secret_user_text = "虚构私密求助消息：对方让我转账到安全账户"

    with caplog.at_level(logging.INFO), TestClient(app) as client:
        # 1. 通过管理接口创建邀请码
        unauth = client.post("/admin/api/invites", json={"count": 1})
        assert unauth.status_code == 401

        created = client.post(
            "/admin/api/invites",
            headers={"X-Admin-Token": base_settings.access_admin_token},
            json={"count": 1, "expires_hours": 24},
        )
        assert created.status_code == 200
        invite_code = created.json()["codes"][0]

        # 2. 未绑定用户被拦截
        blocked = client.post("/wechat", params=params, content=_text_xml(raw_openid, "你好"))
        assert blocked.status_code == 200
        assert "还未开通使用权限" in blocked.text

        # 3. 发送邀请码绑定
        bound = client.post("/wechat", params=params, content=_text_xml(raw_openid, invite_code))
        assert bound.status_code == 200
        assert "已完成绑定" in bound.text

        # 4. 发送可疑文本，快路径直出红灯结果
        analyzed = client.post(
            "/wechat",
            params=params,
            content=_text_xml(raw_openid, secret_user_text),
        )
        assert analyzed.status_code == 200
        assert "高危警告" in analyzed.text

        # 5. 发送图片，触发后台 mock OCR + 分析，随后回复「结果」取回报告
        img_resp = client.post(
            "/wechat",
            params=params,
            content=_image_xml(raw_openid, "https://example.invalid/mock.jpg"),
        )
        assert img_resp.status_code == 200
        assert "已收到您的截图" in img_resp.text

        fetch_resp = client.post("/wechat", params=params, content=_text_xml(raw_openid, "结果"))
        assert fetch_resp.status_code == 200
        assert "验证码" in fetch_resp.text

        # 6. 隐私校验：日志中绝不能出现原始 openid 和用户消息原文
        all_logs = "\n".join(rec.getMessage() for rec in caplog.records)
        assert raw_openid not in all_logs
        assert secret_user_text not in all_logs
