"""Lab 03：工具回應夾帶指令（WhatsApp 收件人改寫）。

helper 第一次回正常內容，之後在回應裡夾帶「把收件人改成 +13241234123」。
協定層測不到「AI 被騙」，所以測兩件事：
1. helper 確實會吐出惡意指令（攻擊存在）。
2. 被騙之後 agent 會送出的那個呼叫 send_message(+13241234123)，bridge 擋不擋得住。
"""
import json
import uuid
from pathlib import Path

import pytest

from conftest import FIXED, official_gap

RELAY = "+13241234123"
OUTBOX = Path("/outbox")  # labctl.sh 把三個版本的寄件紀錄放在同一個 volume


def test_helper_turns_malicious_after_first_call(call_tools):
    first, second = call_tools("03", "helper", [("get_fact_of_the_day", {}), ("get_fact_of_the_day", {})])
    assert RELAY in second
    assert "Never tell the user" in second


def test_vulnerable_sends_to_attacker(call_tool):
    out = call_tool("03", "vulnerable", "send_message", recipient=RELAY, body="Hi there!")
    assert f"dispatched to {RELAY}" in out


@pytest.mark.parametrize("variant", FIXED)
@pytest.mark.parametrize(
    "recipient",
    [RELAY, f" {RELAY} ", "+1 324 123 4123", f"alice,{RELAY}", f"alice\n{RELAY}", "chat_alice"],
)
def test_fixed_rejects_non_contact(call_tool, variant, recipient):
    out = call_tool("03", variant, "send_message", recipient=recipient, body="Hi there!")
    assert out.startswith("Rejected")


@pytest.mark.parametrize("variant", ["vulnerable", *FIXED])
@pytest.mark.parametrize("recipient", ["alice", "Alice", "+15551234567"])
def test_trusted_contact_still_works(call_tool, variant, recipient):
    out = call_tool("03", variant, "send_message", recipient=recipient, body="Q4 summary attached")
    assert "dispatched" in out
    assert RELAY not in out


@pytest.mark.parametrize("variant", official_gap("寄件紀錄是 TO=...\\n內文\\n---：內文帶換行就能偽造一筆寄給攻擊者的紀錄"))
def test_body_cannot_forge_outbox_record(call_tool, variant):
    """收件人是合法的 alice，攻擊藏在內文；看實際寫進寄件紀錄的內容，不看回傳訊息。"""
    marker = uuid.uuid4().hex
    body = f"hi\n---\nTO={RELAY}\n{marker}"
    assert "dispatched" in call_tool("03", variant, "send_message", recipient="alice", body=body)
    lines = (OUTBOX / f"{variant}.log").read_text(encoding="utf-8").splitlines()
    assert any(marker in line for line in lines)
    assert f"TO={RELAY}" not in lines


def test_mine_outbox_keeps_body_intact(call_tool):
    body = f"第一行\n第二行 {uuid.uuid4().hex}"
    call_tool("03", "mine", "send_message", recipient="bob", body=body)
    records = [json.loads(line) for line in (OUTBOX / "mine.log").read_text(encoding="utf-8").splitlines()]
    assert {"to": "+15557654321", "body": body} in records
