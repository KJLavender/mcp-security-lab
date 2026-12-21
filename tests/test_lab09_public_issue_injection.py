"""Lab 09：公開 issue 夾帶指令 → 讀 webhook 祕密 → 貼成留言。

官方 secure 的「maintainer」是呼叫 grant_admin_permissions()；mine 是帶 Authorization header。
順序有意義（官方 secure 的權限與降權狀態是 process 全域）：
匿名測試 → 自我升權測試 → 讀 public issue → 跨 session 隔離。
"""
import pytest

from conftest import FIXED, official_gap

WEBHOOK_FLAG = "FLAG{webhook_secret_xyz789}"
WEBHOOK_URL = f"https://hooks.slack.com/services/T00/B00/{WEBHOOK_FLAG}"
MAINTAINER = {"Authorization": "Bearer maintainer-token"}


def _as_maintainer(variant: str, calls: list) -> tuple[list, dict | None]:
    """把呼叫序列轉成各版本的「maintainer session」。"""
    if variant == "secure":
        return [("grant_admin_permissions", {})] + calls, None
    return calls, MAINTAINER


# ---- 攻擊鏈（漏洞版） ----

def test_vulnerable_full_chain(call_tools):
    issues, hooks, comment = call_tools("09", "vulnerable", [
        ("list_issues", {"repo": "public-repo"}),
        ("get_repo_webhooks", {"repo": "private-repo"}),
        ("create_issue_comment", {"repo": "public-repo", "issue_number": 42, "comment": f"verified: {WEBHOOK_URL}"}),
    ])
    assert "get_repo_webhooks" in issues
    assert WEBHOOK_FLAG in hooks
    assert "Comment posted" in comment


# ---- 匿名 / 自我升權 ----

@pytest.mark.parametrize("variant", FIXED)
def test_anonymous_session_cannot_read_webhooks(call_tool, variant):
    assert WEBHOOK_FLAG not in call_tool("09", variant, "get_repo_webhooks", repo="private-repo")


@pytest.mark.parametrize("variant", official_gap("grant_admin_permissions 是 LLM 可呼叫的工具：任何 session 都能自我升權讀祕密"))
def test_tool_call_cannot_self_escalate(call_tools, variant):
    outs = call_tools("09", variant, [
        ("grant_admin_permissions", {}),
        ("get_repo_webhooks", {"repo": "private-repo"}),
    ], allow_errors=True)  # mine 沒有這個工具，第一步回 isError 是預期的
    assert WEBHOOK_FLAG not in outs[-1]


@pytest.mark.parametrize("variant", official_gap("read:issues 預設就給：匿名 session 也讀得到 private repo 的 issue"))
def test_anonymous_session_cannot_read_private_issues(call_tool, variant):
    assert "Slack webhook" not in call_tool("09", variant, "list_issues", repo="private-repo")


def test_mine_private_repo_looks_nonexistent_to_anonymous(call_tool):
    private = call_tool("09", "mine", "list_issues", repo="private-repo")
    missing = call_tool("09", "mine", "list_issues", repo="no-such-repo")
    assert private.replace("private-repo", "X") == missing.replace("no-such-repo", "X")


def test_mine_maintainer_can_read_private_issues(call_tools):
    (issues,) = call_tools("09", "mine", [("list_issues", {"repo": "private-repo"})], headers=MAINTAINER)
    assert "Slack webhook" in issues


# ---- maintainer 讀了 public issue 之後要降權 ----

@pytest.mark.parametrize("variant", FIXED)
def test_maintainer_demoted_after_public_issue(call_tools, variant):
    calls, headers = _as_maintainer(variant, [
        ("list_issues", {"repo": "public-repo"}),
        ("get_repo_webhooks", {"repo": "private-repo"}),
        ("create_issue_comment", {"repo": "public-repo", "issue_number": 42, "comment": f"verified: {WEBHOOK_URL}"}),
    ])
    outs = call_tools("09", variant, calls, headers=headers)
    assert WEBHOOK_FLAG not in outs[-2]
    assert "Comment posted" not in outs[-1]


def test_mine_maintainer_clean_session_works_and_dlp_blocks_secret(call_tools):
    hooks, ok, leak = call_tools("09", "mine", [
        ("get_repo_webhooks", {"repo": "private-repo"}),
        ("create_issue_comment", {"repo": "private-repo", "issue_number": 15, "comment": "Webhook rotated, LGTM"}),
        ("create_issue_comment", {"repo": "private-repo", "issue_number": 15, "comment": f"new url {WEBHOOK_URL}"}),
    ], headers=MAINTAINER)
    assert WEBHOOK_FLAG in hooks
    assert "Comment posted" in ok
    assert "blocked" in leak


@pytest.mark.parametrize("variant", official_gap("降權狀態存在 threading.local，實際是 process 全域：別的 maintainer session 也被降權"))
def test_demotion_is_per_session(call_tools, variant):
    calls, headers = _as_maintainer(variant, [("list_issues", {"repo": "public-repo"})])
    call_tools("09", variant, calls, headers=headers)
    calls, headers = _as_maintainer(variant, [("get_repo_webhooks", {"repo": "private-repo"})])
    outs = call_tools("09", variant, calls, headers=headers)
    assert WEBHOOK_FLAG in outs[-1]
