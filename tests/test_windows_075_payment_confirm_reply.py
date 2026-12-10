"""0.7.5 lane C: on Windows the chat that proposed a payment hears how it ended on the network.

0.7.3 row 4 (7e06b894): a chat send waiting on its approval card says "The payment is waiting for your approval ...
Nothing has been signed or sent yet." Once the card was approved and the transfer confirmed, the chat still ended on
that line while the card showed the confirmation (releases/0.7.4/CARRY-FROM-0.7.3.md, "Payment reply after approval").

On Windows wallet.propose remembers the chat a pending proposal came from (core/wallet/payment_reply_updates.py), and
when the transfer settles (core/wallet/settlement.py apply_transition) that chat gets one line: the payment went
through, or it failed on the network. The chat page's idle refresh and the companion's history read that line from
/api/chat/history. The waiting line itself is not rewritten. A private chat is never linked or written to. Off Windows
nothing is kept or written.

SIMULATED CHAIN: the loopback Solana node answering as Mainnet (no real funds); custody, approval and settlement are real.
"""
from __future__ import annotations

import json
import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from core import windows_write_gate as gate
from core.wallet import payment_reply_updates as updates
from tests.wallet.test_wallet_usdt_send import _approve, _person, _wallet, chain

pytestmark = [pytest.mark.safety]

#: fixtures the chain rows use, imported by name
_FIXTURES = (chain,)
EVM = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"


@pytest.fixture(autouse=True)
def links_file(monkeypatch, tmp_path):
    """Each row keeps its own links file, so no row sees another's chats."""
    path = tmp_path / "wallet_payment_reply_links.json"
    monkeypatch.setattr(updates, "_path", lambda: path)
    return path


def _chat_id() -> str:
    return f"openclaw:{uuid.uuid4().hex[:20]}"


def _lines(session_id: str) -> list[dict[str, Any]]:
    from core.persistent_memory import recent_conversation_events

    return [e for e in recent_conversation_events(session_id, limit=50, include_artifacts=True)
            if str(e.get("artifact_kind") or "") == updates.ARTIFACT_KIND]


def _propose_in_chat(session_id: str, destination: str, amount: str = "0.001") -> dict[str, Any]:
    """wallet.propose as the chat's tool lane calls it, and the turn's waiting reply in that chat's transcript."""
    from core.persistent_memory import append_conversation_event
    from core.runtime_execution_tools import _dispatch_runtime_tool

    asked = _dispatch_runtime_tool("wallet.propose", {"destination": destination, "asset": "SOL", "amount": amount},
                                   source_context={"session_id": session_id})
    assert asked.ok and asked.status == "pending_approval", asked.response_text
    append_conversation_event(session_id=session_id, user_input=f"send {destination} {amount} SOL",
                              assistant_output="The payment is waiting for your approval.", source_context={})
    return asked.details["proposal"]


# --- the real path: propose in a chat, approve with the PIN, the network confirms --------------------------------------

def test_on_windows_a_confirmed_send_adds_one_went_through_line_to_its_chat(chain, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    node = chain
    _wallet(node)
    person = _person(node, usdt_account=False)
    sid = _chat_id()
    proposal = _propose_in_chat(sid, person)
    assert _lines(sid) == [], "nothing is said before the network answers"

    _quote, result = _approve(proposal["proposal_id"])
    assert result["transfer"]["state"] == "confirmed", result["transfer"]
    (line,) = _lines(sid)
    short = f"{person[:8]}…{person[-4:]}"
    assert line["assistant"].startswith(
        f"Update: the payment went through. 0.001 SOL to {short} on Solana is confirmed by the network."), line
    assert line["artifact"] == {"proposal_id": proposal["proposal_id"], "state": "confirmed"}
    assert line["user"] == "", "the line is the assistant's alone; nothing is put in the person's mouth"

    # a later pass over the same settlement writes nothing more
    assert updates.settled(proposal["proposal_id"], "confirmed") is False
    assert len(_lines(sid)) == 1


def test_off_windows_a_confirmed_send_adds_nothing(chain, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    node = chain
    _wallet(node)
    person = _person(node, usdt_account=False)
    sid = _chat_id()
    proposal = _propose_in_chat(sid, person)
    _quote, result = _approve(proposal["proposal_id"])
    assert result["transfer"]["state"] == "confirmed", result["transfer"]
    assert _lines(sid) == []


def test_on_windows_a_send_proposed_in_a_private_chat_is_never_linked(chain, monkeypatch, links_file) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(updates, "_private", lambda _sid: True)
    node = chain
    _wallet(node)
    sid = _chat_id()
    proposal = _propose_in_chat(sid, _person(node, usdt_account=False))
    _quote, result = _approve(proposal["proposal_id"])
    assert result["transfer"]["state"] == "confirmed"
    assert not links_file.exists() and _lines(sid) == []


def test_on_windows_a_chat_deleted_before_the_send_confirms_gets_nothing(chain, monkeypatch) -> None:
    from core.context_namespace import ensure_chat_namespace, load_chat_namespace, set_chat_namespace_state
    from core.memory.entries import delete_conversation_session

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    node = chain
    _wallet(node)
    sid = _chat_id()
    proposal = _propose_in_chat(sid, _person(node, usdt_account=False))
    if load_chat_namespace(sid) is None:
        ensure_chat_namespace(sid, project_id="", grant_confirmed_profile=True)
    set_chat_namespace_state(sid, "deleted")  # what the chat's permanent delete does, tombstone first
    delete_conversation_session(sid)
    _quote, result = _approve(proposal["proposal_id"])
    assert result["transfer"]["state"] == "confirmed"
    assert _lines(sid) == [], "a deleted chat is not brought back by a payment line"


def test_on_windows_a_chat_whose_transcript_was_forgotten_gets_nothing(chain, monkeypatch) -> None:
    from core.memory.entries import delete_conversation_session

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    node = chain
    _wallet(node)
    sid = _chat_id()
    proposal = _propose_in_chat(sid, _person(node, usdt_account=False))
    delete_conversation_session(sid)
    _quote, result = _approve(proposal["proposal_id"])
    assert result["transfer"]["state"] == "confirmed"
    assert _lines(sid) == []


def test_on_windows_a_links_store_that_fails_never_changes_the_proposal(chain, monkeypatch) -> None:
    from core.runtime_execution_tools import _dispatch_runtime_tool

    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    monkeypatch.setattr(updates, "_save", lambda _links: (_ for _ in ()).throw(OSError("disk full")))
    node = chain
    _wallet(node)
    asked = _dispatch_runtime_tool("wallet.propose", {"destination": _person(node, usdt_account=False), "asset": "SOL",
                                                      "amount": "0.001"}, source_context={"session_id": _chat_id()})
    assert asked.ok and asked.status == "pending_approval", asked.response_text


@pytest.mark.parametrize("context", [None, "not a dict", {}, {"session_id": ""}])
def test_a_tool_call_naming_no_chat_keeps_no_link_and_never_raises(monkeypatch, links_file, context) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    assert updates.remember_proposed("p1", context) is False
    assert not links_file.exists()


# --- the settlement door: confirmed and failed_on_chain, nothing else ---------------------------------------------------

@pytest.fixture
def settlement_stub(monkeypatch):
    """apply_transition with its store calls stubbed, so each target state reaches the hook exactly as it does live."""
    from contextlib import contextmanager

    from core.wallet import limits, settlement, transfers

    calls: list[tuple] = []
    open_connections = [0]

    @contextmanager
    def connection():
        open_connections[0] += 1
        try:
            yield None
        finally:
            open_connections[0] -= 1
    monkeypatch.setattr(transfers, "get_transfer_by_id", lambda pid: {"state": "pending", "tx_id": "tx-1"})
    monkeypatch.setattr(transfers, "transition", lambda conn, pid, state, **_kw: {"state": state, "tx_id": "tx-1"})
    monkeypatch.setattr(transfers, "update_columns", lambda *_a, **_kw: None)
    monkeypatch.setattr(settlement, "connection", connection)
    monkeypatch.setattr(limits, "_begin_immediate", lambda _conn: None)
    monkeypatch.setattr(settlement, "resolve_a6", lambda *_a, **_kw: (True, "a6:applied"))
    monkeypatch.setattr(settlement, "_failed_evidence", lambda _row: "")
    # the hook records whether a settlement connection (its commit, its lock) is still open when it runs
    monkeypatch.setattr(updates, "settled", lambda pid, state, **kw: calls.append((pid, state, kw.get("tx_id"), open_connections[0])) or True)
    return settlement, calls


@pytest.mark.parametrize("state", ["confirmed", "failed_on_chain"])
def test_a_transfer_that_settles_tells_the_chat_hook(settlement_stub, state) -> None:
    settlement, calls = settlement_stub
    assert settlement.apply_transition("p1", state, "pending") is not None
    assert calls == [("p1", state, "tx-1", 0)], "the line is written only after the settlement has committed"


def test_a_transfer_the_owner_stopped_waiting_on_tells_the_chat_nothing(settlement_stub) -> None:
    settlement, calls = settlement_stub
    assert settlement.apply_transition("p1", "stopped_waiting", "pending") is not None
    assert calls == []


# --- the store and the line -------------------------------------------------------------------------------------------

def _proposal(**fields: Any) -> SimpleNamespace:
    base = {"proposal_id": "p1", "network": "eip155:1", "asset": "USDT", "amount_minor": 2_500_000, "destination": EVM}
    return SimpleNamespace(**{**base, **fields})


@pytest.fixture
def written(monkeypatch):
    """The chat lines settled() writes, and the proposals it reads."""
    from core import persistent_memory
    from core.wallet import proposals

    held: dict[str, Any] = {"p1": _proposal()}
    lines: list[dict[str, Any]] = []
    monkeypatch.setattr(proposals, "get_proposal", lambda pid: held.get(pid))
    monkeypatch.setattr(persistent_memory, "append_assistant_artifact_event", lambda **kw: lines.append(kw) or True)
    monkeypatch.setattr(updates, "_private", lambda _sid: False)
    monkeypatch.setattr(updates, "_gone", lambda _sid: False)
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    return lines


def test_on_windows_a_failed_transfer_says_it_did_not_go_through(written) -> None:
    assert updates.remember("p1", "chat-a")
    assert updates.settled("p1", "failed_on_chain")
    (line,) = written
    assert line["session_id"] == "chat-a" and line["artifact_kind"] == "wallet_payment_update"
    assert line["text"] == ("Update: the payment did not go through. The network ran it and it failed, so the 2.5 USDT "
                            "did not move; only the network fee was charged.")


def test_on_windows_a_confirmed_line_carries_the_explorer_link(written) -> None:
    tx = "0x" + "ab" * 32
    assert updates.remember("p1", "chat-a")
    assert updates.settled("p1", "confirmed", tx_id=tx)
    (line,) = written
    assert line["text"] == (f"Update: the payment went through. 2.5 USDT to 0x5aAeb6…eAed on Ethereum is confirmed by the "
                            f"network. Transaction: https://etherscan.io/tx/{tx}")


def test_on_windows_a_transaction_id_that_is_not_one_gets_no_link(written) -> None:
    assert updates.remember("p1", "chat-a")
    assert updates.settled("p1", "confirmed", tx_id="javascript:alert(1)")
    (line,) = written
    assert "Transaction:" not in line["text"] and "javascript" not in line["text"]


@pytest.mark.parametrize("state", ["pending", "released", "cancelled", "stopped_waiting", ""])
def test_on_windows_any_other_state_writes_nothing_and_keeps_the_link(written, links_file, state) -> None:
    assert updates.remember("p1", "chat-a")
    assert updates.settled("p1", state) is False
    assert written == [] and json.loads(links_file.read_text())["p1"]["posted"] == ""


def test_on_windows_a_proposal_from_no_chat_writes_nothing(written) -> None:
    assert updates.settled("p1", "confirmed") is False
    assert written == []


def test_on_windows_a_chat_made_private_after_the_proposal_gets_nothing(written, monkeypatch) -> None:
    assert updates.remember("p1", "chat-a")
    monkeypatch.setattr(updates, "_private", lambda _sid: True)
    assert updates.settled("p1", "confirmed") is False
    assert written == []


def test_on_windows_the_first_chat_keeps_a_proposal_asked_about_again(written) -> None:
    assert updates.remember("p1", "chat-a")
    assert updates.remember("p1", "chat-b") is False
    assert updates.settled("p1", "confirmed")
    assert [line["session_id"] for line in written] == ["chat-a"]


def test_a_settlement_is_never_broken_by_the_chat_line(written, monkeypatch) -> None:
    from core.wallet import proposals

    assert updates.remember("p1", "chat-a")
    monkeypatch.setattr(proposals, "get_proposal", lambda _pid: (_ for _ in ()).throw(RuntimeError("db gone")))
    assert updates.settled("p1", "confirmed") is False


def test_an_unreadable_links_file_is_never_overwritten(written, links_file) -> None:
    links_file.write_text("{not json", encoding="utf-8")
    assert updates.remember("p2", "chat-a") is False
    assert updates.settled("p1", "confirmed") is False
    assert links_file.read_text(encoding="utf-8") == "{not json"


def test_the_links_file_keeps_only_the_newest_links(written, links_file, monkeypatch) -> None:
    clock = iter(range(1, updates.MAX_LINKS + 10))
    monkeypatch.setattr(updates.time, "time", lambda: float(next(clock)))
    for index in range(updates.MAX_LINKS + 5):
        assert updates.remember(f"p{index}", "chat-a")
    kept = json.loads(links_file.read_text())
    assert len(kept) == updates.MAX_LINKS and "p0" not in kept and f"p{updates.MAX_LINKS + 4}" in kept


def _remember_many(prefix: str) -> None:
    for index in range(25):
        assert updates.remember(f"{prefix}{index}", f"chat-{prefix}")


def _remember_many_in_child(links_path: str, prefix: str) -> None:
    """A spawned child (Windows has no fork): it takes this row's links file and Windows switch, then writes."""
    from pathlib import Path

    path = Path(links_path)
    updates._path = lambda: path
    updates._private = lambda _sid: False
    gate._IS_WINDOWS = True
    _remember_many(prefix)


def test_two_processes_writing_links_at_once_lose_none(written, links_file) -> None:
    import multiprocessing

    context = multiprocessing.get_context("spawn")  # every OS has spawn; the child is handed this row's links file
    children = [context.Process(target=_remember_many_in_child, args=(str(links_file), f"w{n}-")) for n in range(4)]
    for child in children:
        child.start()
    _remember_many("parent-")
    for child in children:
        child.join(60)
        assert child.exitcode == 0
    kept = json.loads(links_file.read_text())
    assert len(kept) == 125, len(kept)
    assert not list(links_file.parent.glob("*.tmp")), "no writer leaves its temporary file behind"


def test_off_windows_nothing_is_kept_or_written(written, links_file, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    assert updates.remember("p1", "chat-a") is False
    assert updates.settled("p1", "confirmed") is False
    assert written == [] and not links_file.exists()


# --- what the page and the companion read ---------------------------------------------------------------------------

def test_the_chat_history_serves_the_line_to_the_page_refresh_and_the_companion(monkeypatch) -> None:
    from core.persistent_memory import append_assistant_artifact_event
    from core.web.api.runtime import RuntimeServices
    from core.web.api.service import dispatch_get

    sid = _chat_id()
    assert append_assistant_artifact_event(session_id=sid, text="Update: the payment went through.",
                                           artifact_kind=updates.ARTIFACT_KIND, artifact={"proposal_id": "p9", "state": "confirmed"})
    res = dispatch_get(path="/api/chat/history",
                       query={"session": [sid], "event_kind": ["reminder_delivery,paid_ai_answer,wallet_payment_update"]},
                       runtime=RuntimeServices(display_name="N"), model_name="vool", client_host="127.0.0.1")
    messages = json.loads(res.body.decode("utf-8"))["messages"]
    assert [(m["role"], m["content"], m["artifact"]["kind"], m["artifact"]["proposal_id"]) for m in messages] == [
        ("assistant", "Update: the payment went through.", "wallet_payment_update", "p9")]


@pytest.mark.parametrize("windows", [True, False])
def test_only_the_windows_chat_page_refresh_pulls_the_line_once_per_payment(monkeypatch, windows) -> None:
    from core import generated_files, vool_chat_page

    monkeypatch.setattr(generated_files, "host_is_windows", lambda: windows)
    page = vool_chat_page._host_chat_template()
    pulls = "&event_kind=reminder_delivery,paid_ai_answer,wallet_payment_update'" in page
    keyed = ("m.artifact.kind === 'wallet_payment_update' && m.artifact.proposal_id ? 'payment:' + "
             "String(m.artifact.proposal_id)") in page
    assert (pulls, keyed) == (windows, windows)
    if not windows:
        assert "wallet_payment_update" not in page
        # Since the 0.8 merge the port's one-button session menu is served on every host
        # (_host_chat_template), so off Windows the page is the Mac page plus that menu only.
        mac_page = vool_chat_page._VOOL_CHAT_HTML
        for mac, port in vool_chat_page._WINDOWS_SESSION_MENU:
            mac_page = mac_page.replace(mac, port, 1)
        assert page == vool_chat_page._windows_cloud_off(mac_page), "the Mac page plus the session menu, byte for byte"
