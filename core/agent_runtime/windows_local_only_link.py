"""Windows: with Local Only on, a link VOOL did not open is answered naming Local Only first.

0.7.5 acceptance C8 (Steve, r075-final4 at 28c2f5d9, 1 Dec 2026): with Local Only on, a pasted link with a
question about it got a reply that never named Local Only. Local Only refuses every public web fetch (the
`web.fetch` contract is unsupported while it binds the turn, and the outbound door refuses it), so the link
stayed closed because of Local Only, yet the two replies that report it named something else:

* the URL lane (`core.agent_runtime.fast_paths_web`) said "I could not fetch `<url>`: Web fetch is disabled
  by runtime web policy.", a failed fetch blamed on a policy nobody named;
* the URL-grounding backstop (`core.agent_runtime.action_honesty_validator`) said "You linked a URL and I did
  not open it on this turn ...", true but silent on why;
* and Steve's own words, "https://example.com what is this link about?" with the Local Only lane picked in the
  model picker, reached neither: no read verb claimed it for the URL lane and the backstop's review words missed
  it, so the local model answered from what it already knew ("That's a placeholder link, buddy ...") with no
  word about Local Only.

Behind the Windows seam all three now lead with Local Only, the one switch that keeps the page closed, and say
what would open it (the model selection for the picker's lane; the whole computer's local-only mode has no
switch in Settings, so the reply says so): a pasted public link with a question about it is answered here before the model, without a
fetch. Off Windows nothing here answers, and Mac's words stand.
"""
from __future__ import annotations

import re
from typing import Any

#: What every Local Only link reply starts with.
LOCAL_ONLY_LINK_SENTINEL = "Local Only is on, so I did not open "

#: The way out when the picker's Local Only lane binds the turn.
ADVICE_PICKER_LANE = "To have me read it, leave Local Only by changing the model selection."
#: When the whole computer is set to local-only mode, which the model selection cannot leave (the words the
#: Settings page itself shows beside the switches local-only mode holds off).
ADVICE_WHOLE_COMPUTER = (
    "Local-only mode is on for this whole computer, and Settings has no switch to turn it off."
)

# Only the runtime's own sentence, whole: a model reply that starts the same way and then describes the page
# is still judged by the URL-grounding backstop.
_OWN_REPLY = re.compile(
    "^" + re.escape(LOCAL_ONLY_LINK_SENTINEL)
    + r"(?:`[^`\s]+`|the link), and I won't guess at what's on that page(?: or score it)?\. "
    + "(?:" + re.escape(ADVICE_PICKER_LANE) + "|" + re.escape(ADVICE_WHOLE_COMPUTER) + ")$"
)


def _advice(source_context: dict[str, Any] | None) -> str:
    """The way out that is true for what binds the turn: the whole computer wins over the picker lane."""
    try:
        from core import policy_engine

        if bool(policy_engine.local_only_mode()):
            return ADVICE_WHOLE_COMPUTER
    except Exception:
        return ADVICE_WHOLE_COMPUTER  # unknown: promise no way out that may not exist
    return ADVICE_PICKER_LANE


def local_only_link_reply(url: str = "", *, score: bool = False, source_context: dict[str, Any] | None = None) -> str:
    """The reply for a link Local Only kept closed; *url* named when it is known."""
    target = f"`{url}`" if url and not any(ch.isspace() or ch == "`" for ch in url) else "the link"
    guess = "guess at what's on that page or score it" if score else "guess at what's on that page"
    return f"{LOCAL_ONLY_LINK_SENTINEL}{target}, and I won't {guess}. {_advice(source_context)}"


# A question about the pasted link itself. Either the link is named ("this link", "the page", "that site") anywhere
# in the message, or the whole message besides the link is one short ask about it ("what is this?", "what does it
# say?", "explain"). A bare "explain" or "what is this" inside a longer question ("what is this error? see <url>",
# "explain recursion in python, docs at <url>") is about something else, and a link only mentioned ("I got it from
# <url>, anyway how are you today?") names none of these: those still go to the model.
_NAMES_THE_LINK = re.compile(
    r"\b(?:this|that|the)\s+(?:link|url|page|site|website|web\s*page|web\s*site|article|address)\b",
    re.IGNORECASE,
)
_WHOLE_SHORT_ASK = re.compile(
    r"(?:(?:can|could)\s+you\s+)?(?:"
    r"what(?:'s|\s+is)\s+(?:this|that|it|here)(?:\s+about)?"
    r"|what\s+(?:does|do)\s+(?:this|that|it)\s+(?:say|mean|contain|do|show)"
    r"|explain(?:\s+(?:this|that|it))?"
    r"|tell\s+me\s+about\s+(?:this|that|it)"
    r"|(?:what\s+)?about\s+(?:this|that|it)"
    r")(?:\s+(?:please|for\s+me))?",
    re.IGNORECASE,
)


def _asks_about_the_link(rest: str) -> bool:
    if _NAMES_THE_LINK.search(rest):
        return True
    ask = re.sub(r"[\s?.!,:;]+", " ", rest).strip()
    return bool(ask) and _WHOLE_SHORT_ASK.fullmatch(ask) is not None


def link_question_url(text: str) -> str | None:
    """The public-looking address a message pastes and asks about, or None.

    The same gates as the URL lane's own reader (`fast_paths_web.url_read_request`): an address shown inside
    quoted or code content, a message that forbids fetching, code being written, or a download is not asked
    about. What differs is the ask: a question about the link rather than a read verb.
    """
    from core.agent_runtime import fast_paths_web as web
    from core.retrieval_constraints import analyze_retrieval_constraints

    raw = str(text or "").strip()
    match = web._URL_RE.search(raw)
    if match is None or web._address_is_shown_not_asked_for(raw, match.start()):
        return None
    if analyze_retrieval_constraints(raw).forbids("web_fetch") or web._CODE_AUTHORING_RE.search(raw):
        return None
    padded = f" {' '.join(raw.split()).lower()} "
    if any(marker in padded for marker in web._DOWNLOAD_MARKERS):
        return None
    rest = (raw[: match.start()] + " " + raw[match.end():]).strip()
    if not _asks_about_the_link(rest):
        return None
    return match.group(0).rstrip(".,;:!?)\u201d\u2019")


def applies(source_context: dict[str, Any] | None = None) -> bool:
    """True on Windows while Local Only binds this turn. Unknown Local Only state reads as off (Mac's words)."""
    from core import windows_write_gate

    if not windows_write_gate.active():
        return False
    try:
        from core.remote_fetch_policy import local_only_active

        return bool(local_only_active(source_context))
    except Exception:
        return False


def is_local_only_link_reply(response: str) -> bool:
    """Whether *response* is this module's own decline (Windows only)."""
    from core import windows_write_gate

    return windows_write_gate.active() and _OWN_REPLY.fullmatch(str(response or "").strip()) is not None


__all__ = ["ADVICE_PICKER_LANE", "ADVICE_WHOLE_COMPUTER", "LOCAL_ONLY_LINK_SENTINEL", "applies", "is_local_only_link_reply", "link_question_url", "local_only_link_reply"]
