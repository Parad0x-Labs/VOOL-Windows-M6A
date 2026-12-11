"""0.7.5 (Bug Hunting's final5 slow-turn RCA): opening the memory store no longer costs the square of the saved chat.

Every VoolMemory open runs `_migrate`, whose two FTS backfill checks were a correlated NOT EXISTS against FTS5 tables
whose id column is UNINDEXED: 1.15 s at 4,000 occurrences, 4.2 s at 8,000, and a turn opens the store about 200 times
(Steve's 2.5 to 6 minute send turns). On Windows they are `id IS NULL OR id NOT IN (SELECT id ... WHERE id IS NOT
NULL)`, which reads the id list once. The rows backfilled must be exactly the old ones, NULL and duplicate ids included.

0.8 (step 3): Mac 0.8 reads each id list once and backfills by set difference on every platform, so Windows takes
Mac's query. Ids compare as text (an FTS integer 5 matches node '5') and a NULL id is never backfilled (the 0.7.5
query added it again on every open). The rows below are Mac 0.8's, and no backfill check is correlated anywhere.
"""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest

from core import windows_write_gate as gate
from core.vool_memory import VoolMemory


def _store(home: Path) -> VoolMemory:
    return VoolMemory(runtime_home=home)


def _occurrence(conn: sqlite3.Connection, occurrence_id: Any, body: str, *, status: str = "active") -> None:
    conn.execute(
        "INSERT INTO source_occurrences (occurrence_id, agent_id, chat_scope, role, authority, recorded_at, body, "
        "source_kind, status, body_sha256) VALUES (?, 'vool', 'chat:a', 'user', 'owner', 1.0, ?, 'chat', ?, ?)",
        (occurrence_id, body, status, hashlib.sha256(body.encode()).hexdigest()),
    )


def _node(conn: sqlite3.Connection, node_id: Any, content: str) -> None:
    conn.execute(
        "INSERT INTO memory_nodes (node_id, agent_id, content, timestamp, keywords, tags, context_description, "
        "embedding, linked_node_ids) VALUES (?, 'vool', ?, 1.0, 'k', '[]', '', '[]', '[]')",
        (node_id, content),
    )


def _seed_awkward_store(home: Path) -> None:
    """Rows missing from FTS, NULL ids, duplicate FTS ids, an FTS id stored as an integer, inactive and empty rows."""
    store = _store(home)
    conn = store._conn
    for node_id, content in (("n1", "alpha"), ("n2", "beta"), ("n3", "gamma"), ("n4", "delta"), ("5", "five")):
        _node(conn, node_id, content)
    _node(conn, None, "null node")
    for occurrence_id, body, status in (
        ("o1", "first", "active"), ("o2", "second", "active"), ("o3", "third", "active"),
        ("o4", "", "active"), ("o5", "inactive", "forgotten"), ("7", "seven", "active"), ("o8", "eighth", "active"),
    ):
        _occurrence(conn, occurrence_id, body, status=status)
    _occurrence(conn, None, "null occurrence")
    # the FTS side: drop what the inserts mirrored (if anything), then write it by hand
    conn.execute("DELETE FROM memory_fts")
    conn.execute("DELETE FROM source_fts")
    for node_id in ("n1", "n1", "n2", "ghost"):  # n1 twice, a row for a node that does not exist
        conn.execute("INSERT INTO memory_fts (node_id, agent_id, content, keywords) VALUES (?, 'vool', 'x', 'k')", (node_id,))
    conn.execute("INSERT INTO memory_fts (node_id, agent_id, content, keywords) VALUES (5, 'vool', 'x', 'k')")  # int 5
    conn.execute("INSERT INTO memory_fts (node_id, agent_id, content, keywords) VALUES (NULL, 'vool', 'x', 'k')")
    for occurrence_id in ("o1", "o1", "o8"):
        conn.execute("INSERT INTO source_fts (occurrence_id, body) VALUES (?, 'x')", (occurrence_id,))
    conn.execute("INSERT INTO source_fts (occurrence_id, body) VALUES (7, 'x')")  # int 7 against text '7'
    conn.execute("INSERT INTO source_fts (occurrence_id, body) VALUES (NULL, 'x')")
    conn.commit()
    store.close()


def _fts_rows(home: Path) -> tuple[list[tuple[Any, ...]], list[tuple[Any, ...]]]:
    conn = sqlite3.connect(str(home / "data" / "memory" / "vool_memory.db"))
    try:
        memory = sorted(
            conn.execute("SELECT typeof(node_id), quote(node_id), content FROM memory_fts").fetchall(),
            key=repr,
        )
        source = sorted(
            conn.execute("SELECT typeof(occurrence_id), quote(occurrence_id), body FROM source_fts").fetchall(),
            key=repr,
        )
        return memory, source
    finally:
        conn.close()


def _copy_home(source: Path, target: Path) -> Path:
    """The whole home (store and its memory authority), as a closed store leaves it."""
    shutil.copytree(source, target)
    return target


def test_windows_backfills_exactly_the_rows_the_mac_query_does(tmp_path, monkeypatch) -> None:
    seeded = tmp_path / "seed"
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    _seed_awkward_store(seeded)
    mac_home = _copy_home(seeded, tmp_path / "mac")
    windows_home = _copy_home(seeded, tmp_path / "windows")

    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    _store(mac_home).close()
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    _store(windows_home).close()

    assert _fts_rows(windows_home) == _fts_rows(mac_home)


def test_windows_backfills_the_missing_and_null_rows_and_nothing_else(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", False)
    _seed_awkward_store(tmp_path)
    before_memory, before_source = _fts_rows(tmp_path)
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    _store(tmp_path).close()
    after_memory, after_source = _fts_rows(tmp_path)

    def added(before: list[tuple[Any, ...]], after: list[tuple[Any, ...]]) -> list[tuple[Any, ...]]:
        rest = list(after)
        for row in before:
            rest.remove(row)
        return sorted(rest, key=repr)

    # n3 and n4 (Mac 0.8): n1 and n2 are present, text '5' matches the FTS integer 5, and a NULL id is never backfilled.
    assert sorted({row[2] for row in added(before_memory, after_memory)}) == ["delta", "gamma"]
    # o2 and o3; not o4 (empty body), o5 (not active), o1 and o8 (present), text '7' (matches 7) or the NULL occurrence
    assert sorted({row[2] for row in added(before_source, after_source)}) == ["second", "third"]


def test_windows_an_open_after_a_forget_left_an_fts_row_missing_still_backfills_it(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    store = _store(tmp_path)
    _occurrence(store._conn, "kept", "still said")
    store._conn.execute("DELETE FROM source_fts WHERE occurrence_id = 'kept'")
    store._conn.commit()
    store.close()
    _store(tmp_path).close()
    assert ("text", "'kept'", "still said") in _fts_rows(tmp_path)[1]


def _backfill_statements(store: VoolMemory) -> list[str]:
    seen: list[str] = []
    store._conn.set_trace_callback(seen.append)
    try:
        store._migrate()
    finally:
        store._conn.set_trace_callback(None)
    return [sql for sql in seen if sql.lstrip().upper().startswith("SELECT") and "_fts" in sql]


@pytest.mark.parametrize(("windows", "correlated"), [(True, False), (False, False)], ids=["windows", "off-windows"])
def test_the_backfill_check_reads_the_fts_ids_once_on_windows(tmp_path, monkeypatch, windows, correlated) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", windows)
    store = _store(tmp_path)
    try:
        statements = _backfill_statements(store)
        assert len(statements) == 2, statements
        for sql in statements:
            plan = " | ".join(str(row[-1]) for row in store._conn.execute("EXPLAIN QUERY PLAN " + sql).fetchall())
            assert ("CORRELATED" in plan.upper()) is correlated, plan
    finally:
        store.close()


#: Bug Hunting measured the shipped check at 4.2 s for 8,000 occurrences and the Windows one at 9 ms (Linux).
BACKFILL_BOUND_S = 1.0


def test_on_windows_the_backfill_check_at_8000_occurrences_is_within_the_bound(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_IS_WINDOWS", True)
    store = _store(tmp_path)
    try:
        conn = store._conn
        for index in range(8_000):
            _occurrence(conn, f"occ-{index}", f"said {index}")
            conn.execute("INSERT INTO source_fts (occurrence_id, body) VALUES (?, ?)", (f"occ-{index}", f"said {index}"))
        conn.commit()
        started = time.monotonic()
        store._migrate()
        elapsed = time.monotonic() - started
    finally:
        store.close()
    assert elapsed < BACKFILL_BOUND_S, f"{elapsed:.2f} s"
