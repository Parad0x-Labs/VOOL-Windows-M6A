"""Windows: a typed message's very long whitespace runs are shortened at the chat door, once.

0.7.5 acceptance C14 (Steve, final5 on 63b29e79): "hello" + 50,000 spaces + "world, how are you?" sent through
/api/chat was accepted, then the API process stopped answering its health checks for about a minute and the
supervisor restarted it; the turn never finished. The cause is not one scan. Reproduced on a served turn (about 98 s),
and a sweep of every compiled text pattern the turn path loads (3,643) found 84 whose cost grows faster than the
length of a whitespace run: they start a match at each space, let an optional part and a `\\s*` both run to the end
of the gap, and back off one space at a time. Eight of them take over 0.5 s on a gap of only 800 spaces, the worst
11 s; at 50,000 spaces they do not finish. The earlier fix (de6060c4) took one of them out of the path (the amounts
scan); the conductor's numeric facts scan, the clause splitters and the date phrases kept the turn busy.

So the message itself is bounded before any of them read it. A run of whitespace longer than `RUN_LIMIT` characters
is shortened: to the line breaks it holds (at most two, a paragraph break) or, with none, to one space. Inside a
fenced code block (```), where indentation and alignment can matter, only a run longer than `FENCED_RUN_LIMIT` (128) is
shortened, and real code almost never has one. Everything else in the message is left byte for byte.

Where it applies: the /api/chat door bounds every text part of the request's messages (the new one, and the earlier
ones the page sends back as history), which covers the chat page, the streaming reply, edit/retry/resend and the
paired phone or tablet (its LAN door posts to /api/chat). `VoolAgent.run_once` bounds its input once more, which
covers every door that reaches the planner without /api/chat: channels, the standing coordinator, goal follow-ups,
the CLI, and a replayed or resumed request.

What is recorded: the shortened text. Keeping the original in the transcript would put the long run back in front
of every scan that reads stored text again -- a continuation that re-plans the recorded request, retry and resend,
goal follow-ups, and the history read on the next turn -- so the bound would have to be repeated at each of those
readers. What a person loses is the shape of a long run outside a code fence: a pasted ASCII table or indented
block aligned with more than 32 spaces (or 33+ blank lines) is shown and kept with that gap as one space (or one
paragraph break). Put such text in a ``` fence to keep it exactly (gaps up to 128).

Each door logs one line naming this fast path when it changes text, so a run on Steve's machine shows it.
Off Windows the text is returned unchanged, as Mac ships it.
"""

from __future__ import annotations

import logging
import re
from typing import Any

RUN_LIMIT = 32
#: Inside a fence. Not higher: the worst scans are cubic in the run (11 s at 800 spaces), so a fenced gap near 1024
#: would bring the stall back (Code Integration, final5 review); at 128 the worst is about 0.05 s per run.
FENCED_RUN_LIMIT = 128

_FENCE_RE = re.compile(r"^[ \t]*(?:```|~~~)", re.MULTILINE)
_LONG_RUN_RE = re.compile(r"\s{%d,}" % (RUN_LIMIT + 1))

LOG_NAME = "windows_long_whitespace_fast_path"
_LOG = logging.getLogger("vool.api")


def _fenced_spans(text: str) -> list[tuple[int, int]]:
    """Where the message's fenced code blocks are, as (start, end) offsets. An unclosed fence runs to the end."""
    marks = [match.start() for match in _FENCE_RE.finditer(text)]
    spans: list[tuple[int, int]] = []
    for index in range(0, len(marks), 2):
        start = marks[index]
        end = marks[index + 1] if index + 1 < len(marks) else len(text)
        spans.append((start, end))
    return spans


def _shortened(run: str) -> str:
    breaks = run.count("\n")
    if breaks:
        return "\n" * min(breaks, 2)
    return " "


def bounded(text: str) -> tuple[str, int, int]:
    """(the text with its long whitespace runs shortened, runs shortened, characters removed). Pure.

    Applies on every platform; the Windows decision is `bound_on_windows`."""
    source = str(text or "")
    if len(source) <= RUN_LIMIT:
        return source, 0, 0
    fenced = _fenced_spans(source)
    parts: list[str] = []
    last = 0
    runs = 0
    for match in _LONG_RUN_RE.finditer(source):
        start, end = match.span()
        inside_fence = any(fence_start <= start < fence_end for fence_start, fence_end in fenced)
        if inside_fence and end - start <= FENCED_RUN_LIMIT:
            continue
        parts.append(source[last:start])
        parts.append(_shortened(match.group(0)))
        last = end
        runs += 1
    if not runs:
        return source, 0, 0
    parts.append(source[last:])
    result = "".join(parts)
    return result, runs, len(source) - len(result)


def bound_on_windows(text: str, *, request_id: str = "") -> str:
    """On Windows, `bounded(text)` with one log line when anything was shortened. Off Windows, `text` unchanged."""
    try:
        from core import windows_write_gate

        if not windows_write_gate.active():
            return text
        result, runs, removed = bounded(text)
        if runs:
            _LOG.info(
                "%s: shortened %d whitespace run(s), %d characters removed, %d -> %d characters (request_id=%s)",
                LOG_NAME, runs, removed, len(str(text or "")), len(result), request_id or "-",
            )
        return result
    except Exception:
        return text


def bound_messages_on_windows(messages: Any, *, request_id: str = "") -> Any:
    """On Windows, the chat request's messages with every text part bounded: the new message and the earlier ones the
    page sends back as history (a long gap typed one turn ago is read again on the next). One log line for the
    request when anything was shortened. Off Windows, or for anything that is not a list, `messages` unchanged."""
    try:
        from core import windows_write_gate

        if not windows_write_gate.active() or not isinstance(messages, list):
            return messages
        total_runs = 0
        total_removed = 0
        out: list[Any] = []
        for message in messages:
            if not isinstance(message, dict):
                out.append(message)
                continue
            content = message.get("content")
            if isinstance(content, str):
                text, runs, removed = bounded(content)
                total_runs += runs
                total_removed += removed
                out.append({**message, "content": text} if runs else message)
            elif isinstance(content, list):
                parts: list[Any] = []
                changed = False
                for part in content:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        text, runs, removed = bounded(part["text"])
                        if runs:
                            total_runs += runs
                            total_removed += removed
                            changed = True
                            part = {**part, "text": text}
                    parts.append(part)
                out.append({**message, "content": parts} if changed else message)
            else:
                out.append(message)
        if total_runs:
            _LOG.info(
                "%s: shortened %d whitespace run(s) in the chat request, %d characters removed (request_id=%s)",
                LOG_NAME, total_runs, total_removed, request_id or "-",
            )
        return out
    except Exception:
        return messages


__all__ = [
    "FENCED_RUN_LIMIT", "LOG_NAME", "RUN_LIMIT", "bound_messages_on_windows", "bound_on_windows", "bounded",
]
