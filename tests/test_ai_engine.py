"""反诈引擎核心逻辑测试：JSON 解析与降级、关键词兜底、搜索容错、备用模型切换。"""

from __future__ import annotations

import json

import pytest

from services.ai_engine import (
    AnalysisResult,
    AntiFraudEngine,
    apply_safety_guardrails,
    parse_structured_verdict,
)
from services.search import SearchResult
from tests.conftest import MockLLMClient, MockSearchProvider, MockToolCall


class TestStructuredJsonParsing:
    def test_parse_valid_json(self):
        raw = json.dumps(
            {
                "verdict": "red",
                "reasons": ["要求先交保证金才能领奖"],
                "advice": "千万不要转账，直接拉黑。",
            },
            ensure_ascii=False,
        )
        res = parse_structured_verdict(raw)
        assert res.verdict == "red"
        assert res.degraded is False
        assert res.reasons == ["要求先交保证金才能领奖"]

    def test_parse_markdown_fenced_json(self):
        raw = '```json\n{"verdict": "yellow", "reasons": ["来源不明"], "advice": "先别转发"}\n```'
        res = parse_structured_verdict(raw)
        assert res.verdict == "yellow"
        assert res.degraded is False

    @pytest.mark.parametrize(
        "bad_output",
        [
            "",
            "这是一段自由发挥的文本，不是 JSON",
            "{not valid json",
            '{"verdict": "safe", "reasons": ["非法等级"], "advice": "无"}',
            '{"verdict": "green", "reasons": [], "advice": "缺少原因"}',
            '{"verdict": "green", "reasons": ["只有原因没有建议"]}',
            '["not", "an", "object"]',
        ],
    )
    def test_invalid_output_degrades_to_yellow_96110(self, bad_output: str):
        res = parse_structured_verdict(bad_output)
        assert res.verdict == "yellow"
        assert res.degraded is True
        assert "无法确定，请勿转账，拨打 96110 核实" in res.advice


class TestHighRiskKeywordGuardrails:
    @pytest.mark.parametrize(
        "scam_text",
        [
            "请把钱转账到这个安全账户",
            "把刚收到的手机验证码发给客服",
            "打开会议软件开启屏幕共享，我教您关闭扣费",
            "点击链接下载 App 完成身份认证",
            "在家刷单返现，一单立赚五十元",
        ],
    )
    def test_high_risk_keywords_never_allow_green(self, scam_text: str):
        model_green = AnalysisResult(
            verdict="green",
            reasons=["未见异常"],
            advice="放心操作",
        )
        guarded = apply_safety_guardrails(scam_text, model_green)
        assert guarded.verdict in {"yellow", "red"}
        assert guarded.verdict != "green"
        assert guarded.guardrail_triggered is True

    def test_multiple_high_risk_keywords_escalate_to_red(self):
        scam_text = "客服说要下载 App 并开启屏幕共享，再把验证码告诉我以便转账解冻。"
        model_green = AnalysisResult(verdict="green", reasons=["正常"], advice="无")
        guarded = apply_safety_guardrails(scam_text, model_green)
        assert guarded.verdict == "red"
        assert guarded.guardrail_triggered is True


@pytest.mark.asyncio
async def test_search_tool_call_and_failure_do_not_break_main_flow(base_settings):
    """搜索核查抛出异常时，主流程依然正常完成反诈判定。"""
    tool_call = MockToolCall(
        id="call_001",
        name="search_fact_check",
        arguments=json.dumps({"query": "虚构偏方治百病"}, ensure_ascii=False),
    )
    final_json = json.dumps(
        {
            "verdict": "yellow",
            "reasons": ["宣称包治百病的偏方缺乏权威医学依据"],
            "advice": "生病请去正规医院，不要轻信偏方。",
        },
        ensure_ascii=False,
    )
    llm = MockLLMClient([("", [tool_call]), final_json])
    failing_search = MockSearchProvider(error=RuntimeError("network unreachable"))

    engine = AntiFraudEngine(
        settings=base_settings,
        llm_client=llm,
        search_provider=failing_search,
    )
    res = await engine.analyze_structured("【虚构传言】喝某种草根水三天包治百病")

    assert failing_search.queries == ["虚构偏方治百病"]
    assert res.verdict == "yellow"
    assert res.degraded is False


@pytest.mark.asyncio
async def test_search_success_feeds_context_to_llm(base_settings):
    tool_call = MockToolCall(
        id="call_002",
        name="search_fact_check",
        arguments=json.dumps({"query": "虚构停水通知"}, ensure_ascii=False),
    )
    final_json = json.dumps(
        {
            "verdict": "red",
            "reasons": ["经核查为旧谣言翻炒，切勿轻信"],
            "advice": "不要转发，以官方渠道公告为准。",
        },
        ensure_ascii=False,
    )
    llm = MockLLMClient([("", [tool_call]), final_json])
    ok_search = MockSearchProvider(
        results=[SearchResult(title="官方辟谣", snippet="网传全城停水通知不实")]
    )

    engine = AntiFraudEngine(
        settings=base_settings,
        llm_client=llm,
        search_provider=ok_search,
    )
    res = await engine.analyze_structured("【虚构传言】今晚起全城停水七天，快转发！")
    assert res.verdict == "red"
    # 第二次调用 LLM 时应包含 tool 结果消息
    second_call_msgs = llm.calls[1]["messages"]
    assert any(
        isinstance(m, dict) and m.get("role") == "tool" and "官方辟谣" in m.get("content", "")
        for m in second_call_msgs
    )


@pytest.mark.asyncio
async def test_engine_without_api_key_falls_back_cleanly(base_settings):
    no_key_settings = base_settings.__class__(**{**base_settings.__dict__, "openai_api_key": ""})
    engine = AntiFraudEngine(settings=no_key_settings)

    res = await engine.analyze_structured("请把银行卡验证码发给我，马上转账！")
    assert res.verdict == "red"
    assert res.degraded is True
    assert res.guardrail_triggered is True


@pytest.mark.asyncio
async def test_backup_model_used_when_primary_fails(base_settings):
    settings_with_backup = base_settings.__class__(
        **{
            **base_settings.__dict__,
            "backup_api_key": "test-backup-key",
            "backup_model": "mock-backup-model",
        }
    )
    primary_client = MockLLMClient([RuntimeError("invalid request")])
    backup_client = MockLLMClient(
        [
            json.dumps(
                {
                    "verdict": "yellow",
                    "reasons": ["备用模型分析：内容有夸大倾向"],
                    "advice": "请多方核实。",
                },
                ensure_ascii=False,
            )
        ]
    )
    engine = AntiFraudEngine(
        settings=settings_with_backup,
        llm_client=primary_client,
        backup_client=backup_client,
    )
    res = await engine.analyze_structured("【虚构文案】震惊！这个方法让你年轻二十岁！")
    assert res.verdict == "yellow"
    assert "备用模型" in res.reasons[0]
