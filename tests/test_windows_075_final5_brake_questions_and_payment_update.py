"""0.7.5 final5 (Steve at 63b29e79, 2 Dec 2026) on Windows: C17(b) brake questions and the C22 payment update.

C17(b): "what does /unfreeze do?" got an invented answer about locked processes or files after 3.6 min. On Windows the
brake handler, which the chat lane runs first, now answers a short question about /unfreeze or /startx402 from source,
as C18 does for /stopx402 and /freeze: it opens no Windows prompt and lifts nothing. Off Windows nothing changes.

C22 line: the real send was approved and confirmed on the network (19:24:40) while the turn that proposed it was still
running (its reply was written at 19:27:01). The chat held no line of that turn yet, so the "Update: the payment went
through" line was never written. On Windows the line now waits for that turn's reply and lands right after it.

C22 card: while the review's own approve was in flight (4.3 to 4.9 s), the status poll no longer listed the request as
waiting, and the review showed red "This request is no longer waiting for approval." On Windows it shows green
"PIN accepted, sending payment." (Jesse's words) only while that approve request is open, and the red stays for a
request that left any other way, including a Refresh after a failed approve (Security Review).

SIMULATED CHAIN: the loopback Solana node answering as Mainnet (no real funds). Custody, approval, settlement and the
chat are real. The review rows run the real wallet script in a real Chromium with the wallet doors answered by the page.
"""
from __future__ import annotations

import json
import sys
from typing import Any

import pytest

from core import runtime_execution_tools as rt
from core import vool_agent_brake as brake
from core import wallet_fragment
from core import windows_write_gate as gate
from core.wallet import payment_reply_updates as updates
from tests.test_windows_073_contact_ambiguity import _script, _turn
from tests.test_windows_073_usdt_explicit_address import PIN, solana_chat
from tests.test_windows_run_in_folder_served_end_to_end import chat, machine

pytestmark = [pytest.mark.safety]

_FIXTURES = (solana_chat, chat, machine)


# --- C17(b): what /unfreeze and /startx402 do, answered and never run ------------------------------------------------

UNFREEZE_QUESTIONS = (
    "what does /unfreeze do?",
    "What does /unfreeze do",
    "what is /startx402?",
    "explain /startx402",
    "what does start x402 do?",
    "how does /unfreeze work?",
    "What does /unfreeze do? Do not run it.",
)
FREEZE_QUESTIONS = ("what does /freeze do?", "how does /freeze work?", "what does /stopx402 do?")
NOT_QUESTIONS = (
    "I typed /unfreeze and nothing happened, what does it do?",
    "what does /unfreeze do? also send 1 SOL to Testy",
    "what does unfreeze do?",
)


def _nothing_fires(monkeypatch) -> None:
    def no_freeze(*_args, **_kwargs):
        raise AssertionError("a question about the brake must not freeze or lift anything")

    def no_prompt(*_args, **_kwargs):
        raise AssertionError("a question about /unfreeze must not open the Windows prompt")

    monkeypatch.setattr(brake, "_set_frozen", no_freeze)
    monkeypatch.setattr(brake, "_default_unfreeze_consent", no_prompt)


@pytest.mark.parametrize("text", UNFREEZE_QUESTIONS)
def test_on_windows_a_question_about_unfreeze_is_answered_and_nothing_fires(monkeypatch, text) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    _nothing_fires(monkeypatch)

    result = brake.maybe_handle_agent_brake(text, "c17b")

    assert result is not None and result["intent"] == "vool_unfreeze_control", result
    answer = result["response"]
    assert "lifts the wallet freeze" in answer and "/unfreeze" in answer and "/startx402" in answer, answer
    assert "Windows prompt" in answer and "payments stay frozen" in answer, answer


@pytest.mark.parametrize("text", FREEZE_QUESTIONS)
def test_on_windows_a_question_about_freeze_keeps_the_c18_answer(monkeypatch, text) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    _nothing_fires(monkeypatch)

    result = brake.maybe_handle_agent_brake(text, "c17b")

    assert result is not None and result["intent"] == "vool_stopx402_control", result
    assert "wallet freeze" in result["response"] and "/unfreeze" in result["response"]


@pytest.mark.parametrize("text", NOT_QUESTIONS)
def test_on_windows_a_longer_message_about_unfreeze_still_reaches_the_ordinary_lanes(monkeypatch, text) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    _nothing_fires(monkeypatch)
    assert brake.maybe_handle_agent_brake(text, "c17b") is None


@pytest.mark.parametrize("text", UNFREEZE_QUESTIONS + FREEZE_QUESTIONS)
def test_off_windows_the_brake_handler_answers_no_question(monkeypatch, text) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    _nothing_fires(monkeypatch)
    assert brake.maybe_handle_agent_brake(text, "c17b") is None


@pytest.mark.parametrize("command", ["/unfreeze", "/startx402"])
def test_on_windows_the_command_itself_still_asks_at_the_windows_prompt(monkeypatch, command) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    asked: list[str] = []
    lifted: list[bool] = []
    monkeypatch.setattr(brake, "_set_frozen", lambda frozen, _wallet_fn: lifted.append(frozen) or True)

    result = brake.maybe_handle_agent_brake(command, "c17b", consent_fn=lambda why: asked.append(why) or False)

    assert len(asked) == 1 and lifted == [], "declined at the prompt: nothing is lifted"
    assert result is not None and result["intent"] == "agent_brake_start"


def test_on_windows_the_chat_route_answers_the_unfreeze_question_without_the_model(tmp_path, monkeypatch) -> None:
    from core import runtime_paths
    from core.web.api.runtime import RuntimeServices
    from core.web.api.service import dispatch_post

    def model_must_not_run(*_args, **_kwargs):
        raise AssertionError("the model answered the /unfreeze question")

    monkeypatch.setenv("VOOL_HOME", str(tmp_path))
    monkeypatch.setattr(runtime_paths, "_VOOL_HOME_OVERRIDE", None, raising=False)
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    _nothing_fires(monkeypatch)

    resp = dispatch_post(
        path="/api/chat",
        body={"session_id": "c17b-chat", "messages": [{"role": "user", "content": "what does /unfreeze do?"}]},
        headers={},
        runtime=RuntimeServices(display_name="VOOL"),
        model_name="vool",
        workspace_root_provider=lambda: str(tmp_path),
        run_agent_provider=model_must_not_run,
        resolve_null_domain_provider=lambda name: None,
        client_host="127.0.0.1",
    )

    assert resp.status == 200
    body = json.dumps(json.loads(resp.body))
    assert "lifts the wallet freeze" in body and "Windows prompt" in body


# --- C22 line: a payment that settles during its own turn gets its line after that turn's reply -----------------------

@pytest.fixture
def links_file(monkeypatch, tmp_path):
    path = tmp_path / "wallet_payment_reply_links.json"
    monkeypatch.setattr(updates, "_path", lambda: path)
    return path


def _approve(proposal_id: str) -> dict:
    from core.wallet import approval, lifecycle, quotes

    quote = quotes.mint_quote(proposal_id)
    return lifecycle.default_lifecycle().approve_pilot_transfer(
        proposal_id, quote_id=quote["quote_id"], quote_digest=quote["digest"], approver=approval.PinApprover(PIN))


def _chat_rows(session_id: str) -> list[dict[str, Any]]:
    from core.persistent_memory import recent_conversation_events

    return list(recent_conversation_events(session_id, limit=50, include_artifacts=True))


def test_on_windows_a_send_confirmed_while_its_turn_runs_gets_its_line_after_the_reply(solana_chat, monkeypatch,
                                                                                       links_file) -> None:
    """Steve's C22 order: card, approve, network confirm, and only then the turn's own reply."""
    model, node = solana_chat
    person = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"
    node.fund_sol(person, 5_000_000)
    seen: dict[str, Any] = {}
    real = rt._wallet_model_tool

    def approve_inside_the_turn(intent: str, arguments: dict[str, Any], source_context: dict[str, Any] | None):
        result = real(intent, arguments, source_context)
        proposal_id = str(dict(dict(result.details or {}).get("proposal") or {}).get("proposal_id") or "")
        if result.status == "pending_approval" and proposal_id and "state" not in seen:
            seen["link"] = dict(json.loads(links_file.read_text())[proposal_id])
            seen["state"] = _approve(proposal_id)["transfer"]["state"]
            seen["lines_then"] = [r for r in _chat_rows(seen["link"]["session_id"])
                                  if r.get("artifact_kind") == updates.ARTIFACT_KIND]
        return result

    _script(model, monkeypatch, [{"destination": person, "asset": "SOL", "amount": "0.001"}])
    monkeypatch.setattr(rt, "_wallet_model_tool", approve_inside_the_turn)
    _turn(model, f"send 0.001 SOL to {person}")

    assert seen.get("state") == "confirmed", seen
    assert seen["link"]["request_id"], "the proposing turn's request is kept with the link"
    assert seen["lines_then"] == [], "nothing is written while the proposing turn is still running"
    rows = _chat_rows(seen["link"]["session_id"])
    updates_written = [r for r in rows if r.get("artifact_kind") == updates.ARTIFACT_KIND]
    assert len(updates_written) == 1, rows
    assert updates_written[0]["assistant"].startswith("Update: the payment went through. 0.001 SOL"), updates_written
    assert rows[-1] is updates_written[0] or rows[-1] == updates_written[0], "the line lands after the turn's reply"
    turn_rows = [r for r in rows if r.get("user")]
    assert turn_rows and turn_rows[-1]["request_id"] == seen["link"]["request_id"], turn_rows


@pytest.fixture
def written(monkeypatch, links_file):
    """The lines the store writes, with the proposal it reads."""
    from types import SimpleNamespace

    from core import persistent_memory
    from core.wallet import proposals

    held = {"p1": SimpleNamespace(proposal_id="p1", network="solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", asset="SOL",
                                  amount_minor=1_000_000, destination="9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin")}
    lines: list[dict[str, Any]] = []
    monkeypatch.setattr(proposals, "get_proposal", lambda pid: held.get(pid))
    monkeypatch.setattr(persistent_memory, "append_assistant_artifact_event", lambda **kw: lines.append(kw) or True)
    monkeypatch.setattr(updates, "_private", lambda _sid: False)
    monkeypatch.setattr(updates, "_gone", lambda _sid: False)
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    return lines


def test_on_windows_the_held_line_is_written_once_when_its_turn_is_written(written) -> None:
    assert updates.remember("p1", "chat-a", request_id="req-1")
    assert updates.settled("p1", "confirmed") is False and written == [], "held while the turn runs"
    assert updates.turn_written("chat-b", "req-1") == 0 and written == [], "another chat's turn releases nothing"
    assert updates.turn_written("chat-a", "req-1") == 1
    (line,) = written
    assert line["session_id"] == "chat-a" and line["text"].startswith("Update: the payment went through.")
    assert updates.turn_written("chat-a", "req-1") == 0 and updates.settled("p1", "confirmed") is False
    assert len(written) == 1, "written at most once"


def test_on_windows_a_send_settled_after_its_turn_is_written_at_once(written) -> None:
    assert updates.remember("p1", "chat-a", request_id="req-1")
    assert updates.turn_written("chat-a", "req-1") == 0 and written == []
    assert updates.settled("p1", "confirmed") is True and len(written) == 1


def test_on_windows_a_later_turn_releases_a_line_whose_own_turn_never_wrote_one(written) -> None:
    assert updates.remember("p1", "chat-a", request_id="req-stopped")
    assert updates.settled("p1", "failed_on_chain") is False and written == []
    assert updates.turn_written("chat-a", "req-next") == 1
    assert written[0]["text"].startswith("Update: the payment did not go through.")


def test_on_windows_a_proposal_from_no_bound_request_is_written_at_settlement_as_before(written) -> None:
    assert updates.remember("p1", "chat-a")
    assert updates.settled("p1", "confirmed") is True and len(written) == 1


def test_off_windows_a_turn_written_writes_nothing(written, monkeypatch, links_file) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    assert updates.turn_written("chat-a", "req-1") == 0 and written == [] and not links_file.exists()


def test_a_turn_row_written_never_breaks_the_transcript_write(monkeypatch) -> None:
    from core import persistent_memory

    def boom(*_args, **_kwargs):
        raise RuntimeError("links store down")

    monkeypatch.setattr(updates, "turn_written", boom)
    persistent_memory._turn_row_written("chat-a", "req-1")  # returns quietly


# --- C22 card: the review during its own approve -----------------------------------------------------------------------

def _rendered(platform: str, monkeypatch) -> str:
    with monkeypatch.context() as scoped:
        scoped.setattr(sys, "platform", platform)
        return wallet_fragment.render_wallet_fragment()


def test_the_windows_review_swap_still_finds_its_source_text_once() -> None:
    for mac, _windows in wallet_fragment._WINDOWS_SHEET_FIXES:
        assert wallet_fragment._WALLET_JS.count(mac) == 1, mac


def test_only_windows_is_served_the_sending_line(monkeypatch) -> None:
    windows = _rendered("win32", monkeypatch)
    mac = _rendered("darwin", monkeypatch)
    assert "PIN accepted, sending payment." in windows and ".vw-msg.ok{" in windows
    assert "PIN accepted, sending payment." not in mac and ".vw-msg.ok{" not in mac
    assert "This request is no longer waiting for approval." in windows, "the red stays for a request that left"


#: The page the review rows load: the real wallet script, a chat log, and the wallet doors answered here. The status
#: poll drops the request from the waiting list once `window.__dropPending` is set; the approve answers after
#: `window.__approveDelayMs`. Every text the review's status line shows is recorded with its colour class.
_HARNESS = r"""
<!doctype html><html><head><meta charset="utf-8"></head><body>
<div id="chatLog"></div>
<script>
window.__states = [];
window.__dropPending = false;
window.__approveDelayMs = 2500;
window.__approves = 0;
window.__approveFails = false;
window.__quoteDelayMs = 0;
var NOW = Date.now() / 1000;
var P = { proposal_id: 'pay-c22', network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', mainnet: true,
          amount_minor: '1000000', asset: 'SOL', destination: '9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin',
          origin: 'chat', pilot_transfer: true, open_quote_id: 'q-1' };
window.VoolPageActions = { chatLog: function(){ return document.getElementById('chatLog'); }, toast: function(){} };
function answer(body, status){ return Promise.resolve(new Response(JSON.stringify(body), { status: status || 200,
  headers: { 'Content-Type': 'application/json' } })); }
window.fetch = function(url, opts){
  url = String(url);
  if (url.indexOf('/api/wallet/status') === 0) {
    return answer({ status: { enabled: true, approval_method: 'pin', accounts: [], generated_at_epoch: Date.now() / 1000,
      pending: window.__dropPending ? [] : [P], in_flight: [] } });
  }
  if (url.indexOf('/api/wallet/quote') === 0) {
    if (window.__dropPending) {  // a request no longer waiting gets no new preview; the answer comes slowly
      return new Promise(function(resolve){ setTimeout(function(){
        resolve(answer({ ok: false, error: 'wallet_proposal_not_pending', message: 'This request is no longer waiting.' }, 409));
      }, window.__quoteDelayMs); });
    }
    return answer({ ok: true, quote: { quote_id: 'q-1', digest: 'd-1', fields: { quoted_at: NOW - 5, expires_at: NOW + 600,
      approval_method: 'pin', amount_human: '0.001', display_symbol: 'SOL', gas_asset: 'SOL', environment: 'mainnet',
      badge: 'real money', review: { headline: 'Send 0.001 SOL', amount_line: '0.001 SOL' } } } });
  }
  if (url.indexOf('/api/wallet/approve') === 0) {
    window.__approves += 1;
    window.__dropPending = true;  // the server has taken the PIN and is sending: the request is no longer waiting
    return new Promise(function(resolve){ setTimeout(function(){
      if (window.__approveFails) resolve(answer({ ok: false, error: 'wallet_signing_unavailable',
        message: 'The payment could not be signed, so nothing was sent.' }, 409));
      else resolve(answer({ ok: true, transfer: { proposal_id: 'pay-c22', state: 'submitted', network: P.network } }));
    }, window.__approveDelayMs); });
  }
  return answer({ ok: true });
};
new MutationObserver(function(){
  var s = document.getElementById('vwSheetState');
  if (!s) return;
  var last = window.__states[window.__states.length - 1];
  var now = { text: s.textContent, cls: s.className };
  if (!last || last.text !== now.text || last.cls !== now.cls) window.__states.push(now);
}).observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true });
</script>
__FRAGMENT__
</body></html>
"""


def _review_page(platform: str, monkeypatch, browser, tmp_path):
    html = _HARNESS.replace("__FRAGMENT__", _rendered(platform, monkeypatch))
    page_file = tmp_path / f"review-{platform}.html"
    page_file.write_text(html, encoding="utf-8")
    page = browser.new_page()
    page.goto(page_file.as_uri())
    page.wait_for_selector(".vw-review")
    return page


def _open_review(page) -> None:
    page.click(".vw-review")
    page.wait_for_function("document.getElementById('vwSheetApprove') && !document.getElementById('vwSheetApprove').disabled")


@pytest.fixture(scope="module")
def browser():
    from tests import served_browser

    manager, chromium = served_browser.launch_chromium()
    try:
        yield chromium
    finally:
        chromium.close()
        manager.stop()


def test_on_windows_the_review_says_pin_accepted_in_green_while_its_approve_runs(browser, monkeypatch, tmp_path) -> None:
    page = _review_page("win32", monkeypatch, browser, tmp_path)
    try:
        _open_review(page)
        page.fill("#vwSheetCredential", PIN)
        page.click("#vwSheetApprove")
        page.wait_for_function("!document.getElementById('vwSheet')", timeout=15000)
        states = page.evaluate("window.__states")
        assert page.evaluate("window.__approves") == 1
        assert {"text": "PIN accepted, sending payment.", "cls": "vw-msg ok"} in states, states
        assert not [s for s in states if "no longer waiting" in s["text"] or "err" in s["cls"].split()], states
    finally:
        page.close()


def test_on_windows_a_request_that_leaves_with_no_approve_running_still_turns_red(browser, monkeypatch, tmp_path) -> None:
    page = _review_page("win32", monkeypatch, browser, tmp_path)
    try:
        _open_review(page)
        page.evaluate("window.__dropPending = true")  # cancelled, expired or approved elsewhere
        page.wait_for_function("(document.getElementById('vwSheetState') || {}).textContent"
                               " === 'This request is no longer waiting for approval.'", timeout=15000)
        assert page.get_attribute("#vwSheetState", "class") == "vw-msg err"
        assert page.evaluate("window.__approves") == 0
    finally:
        page.close()


def test_on_windows_a_refresh_after_a_failed_approve_never_says_sending(browser, monkeypatch, tmp_path) -> None:
    """Security Review: a failed approve leaves the request out of the waiting list; a Refresh then (its preview slow
    to answer) while the poll runs must not call that payment "sending"."""
    page = _review_page("win32", monkeypatch, browser, tmp_path)
    try:
        _open_review(page)
        page.evaluate("window.__approveFails = true; window.__approveDelayMs = 0; window.__quoteDelayMs = 6000")
        page.fill("#vwSheetCredential", PIN)
        page.click("#vwSheetApprove")
        page.wait_for_function("(document.getElementById('vwSheetState') || {}).textContent"
                               " === 'The payment could not be signed, so nothing was sent.'", timeout=15000)
        page.evaluate("window.__states = []")
        page.click("#vwSheetRefresh")
        page.wait_for_function("window.__states.some(function(s){ return s.text === 'This request is no longer waiting.'; })",
                               timeout=20000)
        states = page.evaluate("window.__states")
        assert page.evaluate("window.__approves") == 1
        assert not [s for s in states if "accepted, sending payment" in s["text"] or "ok" in s["cls"].split()], states
        assert {"text": "This request is no longer waiting for approval.", "cls": "vw-msg err"} in states, (
            "the poll during the slow Refresh found the request gone and said so in red")
    finally:
        page.close()


def test_off_windows_the_review_is_left_as_it_was(browser, monkeypatch, tmp_path) -> None:
    page = _review_page("darwin", monkeypatch, browser, tmp_path)
    try:
        _open_review(page)
        page.fill("#vwSheetCredential", PIN)
        page.click("#vwSheetApprove")
        page.wait_for_function("!document.getElementById('vwSheet')", timeout=15000)
        states = page.evaluate("window.__states")
        assert not [s for s in states if s["text"].startswith("PIN accepted")], states
        assert {"text": "This request is no longer waiting for approval.", "cls": "vw-msg err"} in states, (
            "the harness reproduces Steve's red text where the fix is not served")
    finally:
        page.close()
