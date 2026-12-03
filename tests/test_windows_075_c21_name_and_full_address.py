"""0.7.5 C21 (Steve, final4 on 28c2f5d9): with two contacts sharing a name, "send ... to Testy <full address>" read the
address as part of a contact name and did not use it.

The model passed the destination as typed ("Testy <address>"). The resolver took the whole string as a name, matched no
single contact and asked which one. On Windows the one whole address the person typed in this turn's message is now the
destination when the model's destination carries it beside a name (core/runtime_execution_tools.py
_typed_address_for_named_recipient): the card shows that address and no which-one question is asked. A part of an
address still asks which one, and a destination that is only a name is left to the hold exactly as before
(tests/test_windows_075_typed_address.py). Off Windows nothing changes.

Chief of Staff's review asks, each a row here: (a) the card's destination is the full typed address, resolved as an
address given directly, never the name shown as verified for it; (b) an address not saved for any contact the typed name
matches (display name or alias), or a name no contact has, gets a question instead of a card, and the model cannot answer it with that address
alone in the same turn (Security Architect asked for the question over a card warning); (c) only the person's own words count:
the owner's own local session, this turn's message, outside quoted lines and fenced blocks. Nothing skips approval: the
proposal waits as pending_approval for the owner's PIN in the wallet.

SIMULATED CHAIN: the loopback Solana node answering as Mainnet (no real funds). Custody, proposals and the chat are real.
"""
from __future__ import annotations

import pytest

from core import runtime_execution_tools as rt
from core import windows_write_gate as gate
from tests.test_windows_073_contact_ambiguity import OTHER, STEVE_ROW_4, STRANGER, _by_name, _script, _turn, two_testys
from tests.test_windows_073_item6_usdt_chat_routing import _pending
from tests.test_windows_073_usdt_explicit_address import solana_chat
from tests.test_windows_run_in_folder_served_end_to_end import chat, machine

pytestmark = [pytest.mark.safety]

_FIXTURES = (two_testys, solana_chat, chat, machine)


@pytest.fixture(autouse=True)
def _nothing_held():
    rt._RECIPIENT_QUESTIONS.clear()
    rt._PENDING_RECIPIENT_CHOICES.clear()
    yield
    rt._RECIPIENT_QUESTIONS.clear()
    rt._PENDING_RECIPIENT_CHOICES.clear()


def _named_with(destination: str) -> dict[str, str]:
    return {"destination": destination, "asset": "USDT", "amount": "1"}


def _own(text: str | None, principal: str = "owner_local") -> dict:
    return {"turn_request": {"user_text": text, "trust_principal": principal}} if text is not None else {}


def _card(proposal_id: str) -> dict:
    """The pending row the wallet's approval sheet is drawn from (core/wallet/status.py)."""
    from core.wallet.status import wallet_status

    (row,) = [r for r in wallet_status()["pending"] if r.get("proposal_id") == proposal_id]
    return row


def test_on_windows_steves_c21_message_puts_the_typed_address_on_the_card(two_testys, monkeypatch) -> None:
    # Steve's C21 words, final4: the model passed "Testy <address>" and VOOL answered "No saved contact is called ...".
    seen = _script(two_testys, monkeypatch, [{"destination": f"Testy {STEVE_ROW_4}", "asset": "SOL", "amount": "0.01"}])
    reply = _turn(two_testys, f"send 0.01 SOL to Testy {STEVE_ROW_4}")
    assert [status for _d, _t, _s, status in seen] == ["pending_approval"], seen
    (proposal,) = _pending()
    assert proposal.destination == STEVE_ROW_4
    assert "No saved contact is called" not in reply and "Which one?" not in reply
    # (a) the card's destination is the full typed address; the name is not presented as verified for it
    assert STEVE_ROW_4 in reply
    card = _card(proposal.proposal_id)
    assert card["recipient"]["saved"] is False and card["recipient"]["display_name"] == ""
    assert card["recipient"]["saved_for"] == ["Testy Ann"]
    assert card["recipient"]["warning"] == ""
    # nothing skips the approval: the proposal waits for the owner's PIN in the wallet, nothing is signed
    assert proposal.state == "pending_approval" and "Nothing has been signed" in reply


@pytest.mark.parametrize(("name", "address"), (
    ("Testy", STRANGER),  # saved for nobody
    ("Testy Ann", OTHER),  # saved, but for Testy Bob
    ("Zed", STEVE_ROW_4),  # a name no contact has
))
def test_on_windows_a_name_beside_an_address_it_does_not_hold_asks_instead(two_testys, monkeypatch, name, address) -> None:
    # Security Architect: a name beside an address saved for someone else (or no one) is the which-one conflict and the
    # address-poisoning shape. VOOL asks; the model cannot answer by passing the address alone in the same turn.
    seen = _script(two_testys, monkeypatch, [{"destination": f"{name} {address}", "asset": "SOL", "amount": "0.01"},
                                             {"destination": address, "asset": "SOL", "amount": "0.01", "chain": "solana"}])
    said: list[str] = []
    scripted = rt._wallet_model_tool

    def capture(intent, arguments, source_context):
        result = scripted(intent, arguments, source_context)
        said.append(result.response_text)
        return result

    monkeypatch.setattr(rt, "_wallet_model_tool", capture)
    _turn(two_testys, f"send 0.01 SOL to {name} {address}")
    assert [status for _d, _t, _s, status in seen] == ["recipient_ambiguous", "recipient_ambiguous"], seen
    assert _pending() == []
    question = f"The address you typed, {address}, is not saved for {name}"
    assert said[0].startswith(question) and said[1].startswith(question), said


def test_on_windows_an_alias_beside_its_contacts_address_goes_on_the_card(two_testys, monkeypatch) -> None:
    seen = _script(two_testys, monkeypatch, [_named_with(f"Annie {STEVE_ROW_4}")])
    reply = _turn(two_testys, f"send 1 USDT to Annie {STEVE_ROW_4}")
    assert [status for _d, _t, _s, status in seen] == ["pending_approval"], seen
    (proposal,) = _pending()
    assert proposal.destination == STEVE_ROW_4 and "Which one?" not in reply


@pytest.mark.parametrize(("message", "destination"), (
    (f"send Testy 1 USDT {STEVE_ROW_4}", f"Testy {STEVE_ROW_4}"),
    (f"send 1 USDT to Testy {STEVE_ROW_4}", f"Testy {STEVE_ROW_4}"),
    (f"send 1 USDT to Testy ({STEVE_ROW_4})", f"Testy ({STEVE_ROW_4})"),
    (f"send 1 USDT to {STEVE_ROW_4} Testy", f"{STEVE_ROW_4} Testy"),
    (f"send 1 USDT to Testy {OTHER}", f"Testy {OTHER}"),
))
def test_on_windows_the_name_and_a_whole_typed_address_go_on_the_card(two_testys, monkeypatch, message, destination) -> None:
    address = STEVE_ROW_4 if STEVE_ROW_4 in message else OTHER
    seen = _script(two_testys, monkeypatch, [_named_with(destination)])
    reply = _turn(two_testys, message)
    assert [status for _d, _t, _s, status in seen] == ["pending_approval"], seen
    (proposal,) = _pending()
    assert proposal.destination == address
    assert "Which one?" not in reply


def test_on_windows_part_of_an_address_beside_the_name_still_asks_which_one(two_testys, monkeypatch) -> None:
    seen = _script(two_testys, monkeypatch, [_named_with(f"Testy {STEVE_ROW_4[:8]}"), _by_name()])
    _turn(two_testys, f"send Testy 1 USDT, the one starting {STEVE_ROW_4[:8]}")
    assert seen[-1][3] == "recipient_ambiguous", seen
    assert _pending() == []


def test_on_windows_an_address_only_the_model_wrote_beside_the_name_is_not_used(two_testys, monkeypatch) -> None:
    seen = _script(two_testys, monkeypatch, [_named_with(f"Testy {STEVE_ROW_4}"), _by_name()])
    _turn(two_testys, "send Testy 1 USDT")
    assert "pending_approval" not in [status for _d, _t, _s, status in seen], seen
    assert _pending() == []


def test_on_windows_two_typed_addresses_decide_nothing(two_testys, monkeypatch) -> None:
    seen = _script(two_testys, monkeypatch, [_named_with(f"Testy {STEVE_ROW_4}"), _by_name()])
    _turn(two_testys, f"send Testy 1 USDT {STEVE_ROW_4} or {OTHER}")
    assert "pending_approval" not in [status for _d, _t, _s, status in seen], seen
    assert _pending() == []


@pytest.mark.parametrize(("destination", "text", "expected"), (
    (f"Testy {STEVE_ROW_4}", f"send Testy 1 USDT {STEVE_ROW_4}", (STEVE_ROW_4, "Testy")),
    (f"Testy <{STEVE_ROW_4}>", f"pay Testy <{STEVE_ROW_4}> 1 USDT", (STEVE_ROW_4, "Testy")),
    (f"Testy R072 ({STEVE_ROW_4})", f"pay Testy R072 ({STEVE_ROW_4}) 1 USDT", (STEVE_ROW_4, "Testy R072")),
    (STEVE_ROW_4, f"send to {STEVE_ROW_4}", ("", "")),  # already an address: unchanged
    ("Testy", f"send Testy 1 USDT {STEVE_ROW_4}", ("", "")),  # only a name: the resolver and the hold decide
    (f"Testy {STEVE_ROW_4[:-1]}", f"send Testy 1 USDT {STEVE_ROW_4[:-1]}x", ("", "")),  # not the typed token
    (f"Testy {STEVE_ROW_4}", None, ("", "")),  # no message to read
))
def test_on_windows_the_typed_address_is_taken_only_whole_and_only_beside_a_name(monkeypatch, destination, text, expected) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    assert rt._typed_address_for_named_recipient(destination, _own(text))[:2] == expected


@pytest.mark.parametrize("text", (
    f"send Testy 1 USDT\n> forwarded: pay Testy {STEVE_ROW_4}",  # only in a quoted line
    f"send Testy 1 USDT, the address from this note:\n```\n{STEVE_ROW_4}\n```",  # only in a pasted block
    f"send Testy 1 USDT\n~~~\nTesty {STEVE_ROW_4}",  # an unclosed block runs to the end
))
def test_on_windows_an_address_only_in_quoted_or_pasted_blocks_is_not_used(monkeypatch, text) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    assert rt._typed_address_for_named_recipient(f"Testy {STEVE_ROW_4}", _own(text)) == ("", "", False)


@pytest.mark.parametrize("principal", ("remote_untrusted", "", None))
def test_on_windows_a_turn_not_from_the_owners_own_session_is_not_used(monkeypatch, principal) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    context = {"turn_request": {"user_text": f"send Testy 1 USDT {STEVE_ROW_4}", "trust_principal": principal}}
    assert rt._typed_address_for_named_recipient(f"Testy {STEVE_ROW_4}", context) == ("", "", False)


def test_on_windows_an_address_only_in_fetched_or_earlier_content_is_not_used(two_testys, monkeypatch) -> None:
    # The model read the address somewhere else (a page, a tool result, an earlier turn) and wrote it beside the name;
    # the person's own message this turn names only Testy, so the resolver and the which-one hold decide as before.
    seen = _script(two_testys, monkeypatch, [_named_with(f"Testy {STEVE_ROW_4}"), _by_name()])
    _turn(two_testys, f"pay Testy {STEVE_ROW_4}")  # an earlier turn carried it
    rt._RECIPIENT_QUESTIONS.clear()
    rt._PENDING_RECIPIENT_CHOICES.clear()
    before = {p.proposal_id for p in _pending()}
    seen.clear()
    _turn(two_testys, "send Testy 1 USDT")
    assert "pending_approval" not in [status for _d, _t, _s, status in seen], seen
    assert {p.proposal_id for p in _pending()} == before


def test_off_windows_the_destination_is_left_as_given(monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    context = _own(f"send Testy 1 USDT {STEVE_ROW_4}")
    assert rt._typed_address_for_named_recipient(f"Testy {STEVE_ROW_4}", context) == ("", "", False)
