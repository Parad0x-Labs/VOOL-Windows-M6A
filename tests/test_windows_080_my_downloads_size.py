"""0.8 train, Windows shard 19 at 4a9b864b: "how much space does my Downloads folder take" listed 7 folders.

The ask reduces to a folder NAMED Downloads in the place Downloads, and the by-name search walks the home and then
every other non-system drive. On a Windows machine with a data drive (the CI runner's D:\\ holds other tests' homes)
that drive's own "Downloads" folders joined the answer. On Windows, a folder named as the place itself is now the
person's own known folder; any other name, and every platform off Windows, searches as before.

Driven through core.file_size_answer.size_answer_for_ask with a seeded home and a second "drive" holding two more
Downloads folders.

Mac 0.8.0 searches the plugged-in drives only when the ask names them (runtime_execution_tools._find_folder_roots), so
off Windows, and for any other folder name on Windows, the search now stays in the home: the data drive's folders are
no longer found. The Windows rule above still answers with the person's own known folder first.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from core import machine_diagnostics
from core import windows_write_gate as gate
from core.file_size_answer import size_answer_for_ask

ASK = "how much space does my Downloads folder take"


@pytest.fixture
def machine(tmp_path, monkeypatch):
    home = tmp_path / "home"
    for name in ("Desktop", "Documents", "Downloads"):
        (home / name).mkdir(parents=True)
    (home / "Downloads" / "photos.zip").write_bytes(b"\0" * 3000)
    taxes = home / "Documents" / "Taxes 2025"
    taxes.mkdir()
    (taxes / "scan.png").write_bytes(b"\0" * 100)
    drive = tmp_path / "data-drive"
    for owner in ("old-backup", "other-account"):
        (drive / owner / "Downloads").mkdir(parents=True)
        (drive / owner / "Downloads" / "x.bin").write_bytes(b"\0" * 10)
    (drive / "archive" / "Taxes 2025").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: cls(home)))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(machine_diagnostics, "disk_usage", lambda **_: [{"mount": str(drive)}])
    return home, drive


def test_on_windows_my_downloads_folder_is_the_persons_own(machine, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    answer = size_answer_for_ask(ASK)
    assert answer["ok"] and answer["response_text"] == "The Downloads folder is 2.9 KB.", answer["response_text"]
    assert answer["details"]["match_count"] == 1
    assert Path(answer["details"]["matches"][0]) == (machine[0] / "Downloads").resolve()


def test_off_windows_the_ask_searches_the_home_as_mac_does(machine, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    answer = size_answer_for_ask(ASK)
    assert answer["ok"] and answer["response_text"] == "The Downloads folder is 2.9 KB.", answer["response_text"]
    assert answer["details"]["match_count"] == 1
    assert Path(answer["details"]["matches"][0]).resolve() == (machine[0] / "Downloads").resolve()


def test_on_windows_another_folder_name_is_searched_as_mac_does(machine, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    answer = size_answer_for_ask("whats the total size of the Taxes 2025 folder in my documents?")
    assert answer["details"]["match_count"] == 1, answer["response_text"]
    assert Path(answer["details"]["matches"][0]).resolve() == (machine[0] / "Documents" / "Taxes 2025").resolve()


def test_on_windows_a_missing_downloads_folder_falls_back_to_the_search(machine, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    home, drive = machine
    (home / "Downloads" / "photos.zip").unlink()
    (home / "Downloads").rmdir()
    answer = size_answer_for_ask(ASK)
    # The search Mac runs: the home only, so no other drive's Downloads is offered as the person's own.
    assert not answer["ok"], answer["response_text"]
    assert "couldn't find a folder called 'Downloads'" in answer["response_text"], answer["response_text"]
    assert str(drive) not in str(answer)
