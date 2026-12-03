"""0.7.5 lane C: an address the person typed in this turn's own message passes the which-one hold, on Windows.

Code Integration's 0.7.3 nit (releases/0.7.4/CARRY-FROM-0.7.3.md): the hold (core/runtime_execution_tools.py
_asked_recipient_question / _asked_about_resolved_recipient) stops the model from answering its own "which one?" with
one of the offered addresses in the same turn. When the person names a contact AND types one of its addresses in the
same message ("send Testy 1 USDT to 7hfB...CxMe"), that address is the person's own choice, so holding it cost them one
extra reply. An address typed whole in this turn's message now passes (_address_typed_this_turn), and the proposal waits
on its approval card. A part of an address, an address only the model wrote, and a turn with no message to read are
held as before. Off Windows nothing is held, as Mac ships it.

SIMULATED CHAIN: the loopback Solana node answering as Mainnet (no real funds). Custody, proposals and the chat are real.
"""
from __future__ import annotations

import pytest

from core import runtime_execution_tools as rt
from core import windows_write_gate as gate
from tests.test_windows_073_contact_ambiguity import (
    OTHER,
    STEVE_ROW_4,
    _by_address,
    _by_name,
    _script,
    _turn,
    two_testys,
)
from tests.test_windows_073_item6_usdt_chat_routing import _pending
from tests.test_windows_073_usdt_explicit_address import solana_chat
from tests.test_windows_run_in_folder_served_end_to_end import chat, machine

pytestmark = [pytest.mark.safety]

#: fixtures the served rows use, imported by name
_FIXTURES = (two_testys, solana_chat, chat, machine)
EVM = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"


@pytest.fixture(autouse=True)
def _nothing_held():
    rt._RECIPIENT_QUESTIONS.clear()
    rt._PENDING_RECIPIENT_CHOICES.clear()
    yield
    rt._RECIPIENT_QUESTIONS.clear()
    rt._PENDING_RECIPIENT_CHOICES.clear()


@pytest.mark.parametrize("message", (
    f"send Testy 1 USDT to {STEVE_ROW_4}",
    f"send Testy 1 USDT ({STEVE_ROW_4})",
    f"pay Testy Ann 1 USDT at {STEVE_ROW_4}.",
))
def test_on_windows_an_address_the_person_typed_passes_the_hold_and_reaches_the_card(two_testys, monkeypatch, message) -> None:
    seen = _script(two_testys, monkeypatch, [_by_name(), _by_address(STEVE_ROW_4)])
    _turn(two_testys, message)
    assert [status for _d, _t, _s, status in seen] == ["recipient_ambiguous", "pending_approval"], seen
    (proposal,) = _pending()
    assert proposal.destination == STEVE_ROW_4


def test_on_windows_the_other_offered_address_the_person_did_not_type_is_still_held(two_testys, monkeypatch) -> None:
    seen = _script(two_testys, monkeypatch, [_by_name(), _by_address(OTHER)])
    _turn(two_testys, f"send Testy 1 USDT to {STEVE_ROW_4}")
    assert [status for _d, _t, _s, status in seen] == ["recipient_ambiguous", "recipient_ambiguous"], seen
    assert _pending() == []


def test_on_windows_part_of_an_address_is_still_held(two_testys, monkeypatch) -> None:
    seen = _script(two_testys, monkeypatch, [_by_name(), _by_address(STEVE_ROW_4)])
    _turn(two_testys, f"send Testy 1 USDT, the one starting {STEVE_ROW_4[:8]}")
    assert [status for _d, _t, _s, status in seen] == ["recipient_ambiguous", "recipient_ambiguous"], seen
    assert _pending() == []


def test_on_windows_with_no_typed_address_the_hold_is_as_before(two_testys, monkeypatch) -> None:
    seen = _script(two_testys, monkeypatch, [_by_name(), _by_address(STEVE_ROW_4)])
    _turn(two_testys, "send Testy 1 USDT")
    assert [status for _d, _t, _s, status in seen] == ["recipient_ambiguous", "recipient_ambiguous"], seen
    assert _pending() == []


@pytest.mark.parametrize(("address", "text", "typed"), (
    (STEVE_ROW_4, f"send Testy 1 USDT to {STEVE_ROW_4}", True),
    (STEVE_ROW_4, f"to:{STEVE_ROW_4}!", True),
    (STEVE_ROW_4, f"send Testy 1 USDT to {STEVE_ROW_4.lower()}", False),  # base58 is exact
    (STEVE_ROW_4, f"send to {STEVE_ROW_4}x", False),  # inside a longer token
    (STEVE_ROW_4, f"send to {STEVE_ROW_4[:-1]}", False),  # part of it
    (EVM, f"send to {EVM.lower()}", True),  # 0x in any case
    (EVM, "send Testy 1 USDT", False),
    ("Testy Ann", "send Testy Ann 1 USDT", False),  # a name is not an address
    ("ct-0123456789abcdef", "send ct-0123456789abcdef 1 USDT", False),  # nor an id
    (STEVE_ROW_4, None, False),  # no message to read: held
))
def test_on_windows_an_address_counts_as_typed_only_whole_and_in_this_turns_message(address, text, typed) -> None:
    context = {"turn_request": {"user_text": text}} if text is not None else {}
    assert rt._address_typed_this_turn(address, context) is typed


def test_on_windows_a_typed_address_is_held_no_longer_than_its_own_turn(monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    resolution = {"choices": [{"contact_id": "ct-a", "display_name": "Testy Ann", "value": STEVE_ROW_4},
                              {"contact_id": "ct-b", "display_name": "Testy Bob", "value": OTHER}]}
    rt._remember_recipient_question(resolution, "which one?", {"turn_id": "t1", "session_id": "s1"})
    held = {"turn_id": "t1", "session_id": "s1", "turn_request": {"user_text": "send Testy 1 USDT"}}
    assert rt._asked_recipient_question(STEVE_ROW_4, held) == "which one?"
    assert not rt._address_typed_this_turn(STEVE_ROW_4, held)
