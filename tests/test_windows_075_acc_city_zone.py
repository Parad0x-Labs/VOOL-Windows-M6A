"""0.7.5 acceptance, Steve R16 (C7): on Windows a city named before "time" is that city's zone.

Steve (r075-final1 at 4f7c42a7, 1 Dec 2026): "remind me on March 14 2027 at 2:30 AM Vancouver time to water the
plants" was saved due 2027-03-14T02:30:00+00:00 with tz_name UTC. core/operator/when.py read only an IANA path
("America/Vancouver") or UTC/GMT as a zone, so "Vancouver time" fell back to the scheduling clock's zone, UTC when no
zone is set. On Windows a city written with a capital that ends exactly one IANA zone of a real region now stands for
it ("Vancouver time", "New York time"); a word that is no city ("Mountain time"), an everyday word that is also a zone
name ("Christmas time", "Easter time", "reunion time", "Victoria time"), or a name that ends several zones falls
through as before. Off Windows the parser is as Mac ships it.
"""
from __future__ import annotations

from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import pytest

from core import windows_write_gate as gate
from core.operator.when import parse_when_expression

pytestmark = [pytest.mark.safety]

STEVE_R16 = "remind me on March 14 2027 at 2:30 AM Vancouver time to water the plants"
READ_AT = datetime(2026, 12, 1, 0, 22, tzinfo=timezone.utc)  # when Steve asked


def _parse(text: str):
    return parse_when_expression(text, now_fn=lambda: READ_AT)


def _expected(wall: datetime, zone: str) -> str:
    return wall.replace(tzinfo=ZoneInfo(zone)).astimezone(timezone.utc).isoformat()


def test_on_windows_steves_vancouver_reminder_is_due_at_2_30_in_vancouver(monkeypatch) -> None:
    # British Columbia has kept UTC-7 all year since 2026 (IANA tz 2026b, the Windows bundle's tzdata==2026.2), so
    # 02:30 on 14 March 2027 is no skipped time there: it is 09:30 UTC
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    resolution = _parse(STEVE_R16)
    assert resolution.ok, resolution.problem
    assert (resolution.tz_name, resolution.due_at_utc) == ("America/Vancouver", "2027-03-14T09:30:00+00:00")
    assert resolution.due_wall == "2027-03-14T02:30:00-07:00"


def test_on_windows_an_ordinary_vancouver_time_is_saved_in_vancouver(monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    resolution = _parse("remind me on 2027-07-05 at 7:15 AM Vancouver time to call the bank")
    assert resolution.ok, resolution.problem
    assert (resolution.tz_name, resolution.due_at_utc) == ("America/Vancouver", "2027-07-05T14:15:00+00:00")


@pytest.mark.parametrize(("text", "zone", "wall"), [
    ("remind me tomorrow at 9:00 New York time", "America/New_York", datetime(2026, 12, 1, 9, 0)),
    ("remind me tomorrow at 9:00 Athens time", "Europe/Athens", datetime(2026, 12, 2, 9, 0)),
    ("remind me on 2027-01-05 at 7:15 AM Vancouver time", "America/Vancouver", datetime(2027, 1, 5, 7, 15)),
    ("remind me on 2027-01-05 at 7:15 AM Vancouver Time", "America/Vancouver", datetime(2027, 1, 5, 7, 15)),
])
def test_on_windows_a_city_named_before_time_is_its_zone(monkeypatch, text, zone, wall) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    resolution = _parse(text)
    assert resolution.ok, resolution.problem
    assert (resolution.tz_name, resolution.due_at_utc) == (zone, _expected(wall, zone))


def test_on_windows_a_nonexistent_local_time_in_a_named_city_is_refused(monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    resolution = _parse("remind me on March 14 2027 at 2:30 AM Denver time")
    assert not resolution.ok
    assert "does not exist in America/Denver" in resolution.problem, resolution.problem


@pytest.mark.parametrize("text", [
    "remind me tomorrow at 9:00 Mountain time",
    "remind me at lunch time tomorrow at 12:00",
    "remind me tomorrow at 9:00 in my time",
    # Security Review: ordinary words and other places that are also zone names fall through exactly as before
    "remind me at 9 AM around Christmas time on 2026-12-24",
    "remind me at 9 AM christmas time on 2026-12-24",
    "remind me on 2027-03-28 at 9 AM Easter time",
    "remind me tomorrow at 9:00 for the reunion time",
    "remind me tomorrow at 9:00 Reunion time",
    "remind me tomorrow at 7:00 at wake time",
    "remind me tomorrow at 9:00 Victoria time",
    "remind me tomorrow at 9:00 New Jersey time",
    "remind me tomorrow at 9:00 Eastern time",
    "remind me tomorrow at 9:00 vancouver time",
])
def test_on_windows_a_word_that_is_no_city_falls_through_as_before(monkeypatch, text) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    on = _parse(text)
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    off = _parse(text)
    assert (on.ok, on.due_at_utc, on.tz_name) == (off.ok, off.due_at_utc, off.tz_name)


def test_on_windows_an_iana_zone_still_wins(monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    resolution = _parse("remind me tomorrow at 1:30 AM Vancouver America/Edmonton time")
    assert resolution.ok and resolution.tz_name == "America/Edmonton", resolution


def test_off_windows_the_parser_is_as_mac_ships_it(monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    resolution = _parse(STEVE_R16)
    assert (resolution.ok, resolution.tz_name, resolution.due_at_utc) == (True, "UTC", "2027-03-14T02:30:00+00:00")
