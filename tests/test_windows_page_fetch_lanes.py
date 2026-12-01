"""Windows: the chat page's periodic reads share two connections, so Send and the brake never wait.

Steve, 0.7.3 (24 Nov, r073-final7 unfreeze-timeout trace): WebView2 opens at most 6 connections to
127.0.0.1:11435. The page's periodic reads (update chip every 3.5 s, reminder history every 5 s,
the ledger, the sidebar) stacked while the server was slow and, with the turn streams, took all
six; /freeze, /unfreeze and Send then waited in the browser until their 5 s timer fired. A Windows
page now runs those reads in a lane of at most two, and the exact brake slash commands skip the
model pre-read (the server answers them before any model or spend). Other hosts get the page byte
for byte.

The lane script runs under node against a fake fetch that holds every request open until told.
"""
from __future__ import annotations

import json
import logging
import shutil
import subprocess

import pytest

from core import vool_chat_page as page

_HARNESS = r"""
const pending = [];
let inFlight = 0, peak = 0;
const sent = [];
globalThis.location = { href: 'http://127.0.0.1:11435/', origin: 'http://127.0.0.1:11435' };
globalThis.window = globalThis;
window.fetch = (input, init) => {
  const url = String(input);
  sent.push(url);
  inFlight++; peak = Math.max(peak, inFlight);
  return new Promise((resolve, reject) => {
    const done = () => { inFlight--; resolve(new Response(JSON.stringify({ url }), { status: 200 })); };
    pending.push({ url, done });
    if (init && init.signal) init.signal.addEventListener('abort', () => {
      const at = pending.findIndex((p) => p.done === done);
      if (at >= 0) { pending.splice(at, 1); inFlight--; reject(new Error('abort')); }
    });
  });
};
const warnings = [];
console.warn = (...args) => warnings.push(args.join(' '));
__LANES__
const tick = () => new Promise((r) => setTimeout(r, 0));
__SCENARIO__
"""

_MAIN = r"""
(async () => {
  const out = {};
  const polls = [];
  for (let i = 0; i < 6; i++) polls.push(fetch('/api/update/status'));
  polls.push(fetch('/api/chat/history?session=a&event_kind=reminder_delivery'));
  polls.push(fetch('/api/runtime/events?session=a&after=0&limit=200'));
  polls.push(fetch('/api/chat/sessions'));
  await tick();
  out.background_in_flight = inFlight;
  // The user's actions go straight out while every background slot is held.
  const sendTurn = fetch('/api/chat', { method: 'POST', body: '{}' });
  const preRead = fetch('/api/cloud/model?session_id=a');
  const opening = fetch('/api/chat/history?session=a');
  await tick();
  out.after_user_actions = inFlight;
  out.user_sent = sent.filter((u) => /\/api\/chat$|cloud\/model|history\?session=a$/.test(u)).length;
  // Release everything, in order, until the lane drains.
  while (pending.length) { pending.shift().done(); await tick(); await tick(); }
  const bodies = await Promise.all(polls.map((p) => p.then((r) => r.json())));
  out.poll_answers = bodies.length;
  out.every_poll_answered = bodies.every((b) => b && b.url);
  out.update_status_sent = sent.filter((u) => u.endsWith('/api/update/status')).length;
  out.peak_background = peak;
  await sendTurn; await preRead; await opening;
  // A queued read with its own signal leaves the lane when aborted, and never reaches the server.
  const held = [fetch('/api/runtime/version'), fetch('/api/connections?probe=0')];
  await tick();
  const ctl = new AbortController();
  const queued = fetch('/api/runtime/receipts?session=a', { signal: ctl.signal });
  ctl.abort();
  out.aborted = await queued.then(() => 'answered', (e) => e.name || String(e));
  while (pending.length) { pending.shift().done(); await tick(); await tick(); }
  await Promise.all(held);
  out.receipts_sent = sent.filter((u) => u.includes('/api/runtime/receipts')).length;
  out.brake = ['/freeze', ' /UNFREEZE ', '/stopx402', '/startx402', '/stopall'].map((t) => voolBrakeSlash(t));
  out.not_brake = ['freeze the wallet please', '/freezer', 'can you /freeze', '/freeze now', ''].map((t) => voolBrakeSlash(t));
  console.log(JSON.stringify(out));
})();
"""

_HUNG = r"""
(async () => {
  const out = {};
  // Two reads that never answer hold both slots; at the cap (shortened here) they give the slots
  // back, and the read waiting behind them goes out.
  const hung = [fetch('/api/connections?probe=0'), fetch('/api/runtime/sessions?summary=1')];
  const after = fetch('/api/runtime/usage');
  await tick();
  out.before_cap = sent.filter((u) => u.endsWith('/api/runtime/usage')).length;
  out.hung = await Promise.all(hung.map((p) => p.then(() => 'answered', () => 'gave the slot back')));
  await tick();
  out.after_cap = sent.filter((u) => u.endsWith('/api/runtime/usage')).length;
  pending.filter((p) => p.url.endsWith('/api/runtime/usage')).forEach((p) => p.done());
  out.after_answered = await after.then((r) => r.ok);
  out.console_writes = warnings.length;
  console.log(JSON.stringify(out));
})();
"""

_SLOW_SIDEBAR = r"""
(async () => {
  const out = {};
  // The sidebar's one chat-list read at start answers long after the cap (shortened here); a
  // capped read beside it still gives its slot back, and the lane keeps moving on the other slot.
  const sessions = fetch('/api/chat/sessions');
  const hung = fetch('/api/runtime/version');
  const after = fetch('/api/runtime/usage');
  await tick();
  out.hung = await hung.then(() => 'answered', () => 'gave the slot back');
  await tick();
  out.usage_sent = sent.filter((u) => u.endsWith('/api/runtime/usage')).length;
  pending.filter((p) => p.url.endsWith('/api/runtime/usage')).forEach((p) => p.done());
  out.usage_answered = await after.then((r) => r.ok);
  await new Promise((r) => setTimeout(r, 150));   // three caps
  out.sessions_still_open = pending.some((p) => p.url.endsWith('/api/chat/sessions'));
  pending.filter((p) => p.url.endsWith('/api/chat/sessions')).forEach((p) => p.done());
  const body = await sessions.then((r) => r.json(), (e) => ({ failed: e.name || String(e) }));
  out.sessions_answered = body.url ? body.url.endsWith('/api/chat/sessions') : body;
  out.sessions_sent = sent.filter((u) => u.endsWith('/api/chat/sessions')).length;
  out.console_writes = warnings.length;
  console.log(JSON.stringify(out));
})();
"""

_LIST_ONE_AT_A_TIME = r"""
(async () => {
  const out = {};
  // The first chat-list read hangs; three more sidebar reloads (a finished turn, a rename, a
  // reconnect) come back to back. They never take the second slot, other reads keep going out,
  // and once the first answers one fresh read answers all three.
  const first = fetch('/api/chat/sessions');
  await tick();
  const later = [fetch('/api/chat/sessions'), fetch('/api/chat/sessions'), fetch('/api/chat/sessions')];
  await tick();
  out.list_sent_while_first_out = sent.filter((u) => u.endsWith('/api/chat/sessions')).length;
  out.in_flight_while_first_out = inFlight;
  const others = [fetch('/api/runtime/receipts?session=a'), fetch('/api/runtime/usage'), fetch('/api/update/status')];
  for (let i = 0; i < 3; i++) {
    await tick();
    pending.filter((p) => !p.url.endsWith('/api/chat/sessions')).forEach((p) => p.done());
    await tick();
  }
  out.others_answered = (await Promise.all(others.map((p) => p.then((r) => r.ok)))).every(Boolean);
  out.peak = peak;
  await new Promise((r) => setTimeout(r, 150));   // three caps
  out.first_still_open = pending.some((p) => p.url.endsWith('/api/chat/sessions'));
  pending.filter((p) => p.url.endsWith('/api/chat/sessions')).forEach((p) => p.done());
  out.first_answered = await first.then((r) => r.ok);
  await tick(); await tick();
  out.list_sent_after_first = sent.filter((u) => u.endsWith('/api/chat/sessions')).length;
  pending.filter((p) => p.url.endsWith('/api/chat/sessions')).forEach((p) => p.done());
  out.later_answered = (await Promise.all(later.map((p) => p.then((r) => r.json())))).map((b) => b.url.endsWith('/api/chat/sessions'));
  out.console_writes = warnings.length;
  console.log(JSON.stringify(out));
})();
"""

_PROOFS = r"""
(async () => {
  const out = {};
  const count = (re) => sent.filter((u) => re.test(u)).length;
  window.__voolLaneShowChat('a');
  // Opening a chat asks for every saved answer's proof at once; on a slow server they hang.
  const proofsA = [1, 2, 3, 4, 5, 6].map((n) => fetch('/api/chat/proof?session=a&request_id=r' + n));
  await tick();
  out.proofs_out = count(/chat\/proof/);
  // The chat's history (the body the person is waiting for) and Send never wait behind them,
  // and the other background slot still serves the periodic reads.
  const history = fetch('/api/chat/history?session=b');
  const turn = fetch('/api/chat', { method: 'POST', body: '{}' });
  const usage = fetch('/api/runtime/usage');
  await tick();
  out.history_sent = count(/history\?session=b$/);
  out.turn_sent = count(/\/api\/chat$/);
  out.usage_sent = count(/runtime\/usage/);
  pending.filter((p) => /runtime\/usage|history\?session=b$|\/api\/chat$/.test(p.url)).forEach((p) => p.done());
  out.user_answered = (await Promise.all([history, turn, usage].map((p) => p.then((r) => r.ok)))).every(Boolean);
  // The person switches to chat b: chat a's proofs leave the lane, the one in flight included.
  window.__voolLaneShowChat('b');
  // The one in flight is aborted on the network (this fake rejects it as a plain Error); the five
  // still waiting reject as AbortError and never reach the server.
  out.proofs_a = await Promise.all(proofsA.map((p) => p.then(() => 'answered', (e) => e.name)));
  out.in_flight_a_left = !pending.some((p) => p.url.includes('session=a'));
  out.proof_a_after_switch = await fetch('/api/chat/proof?session=a&request_id=r9').then(() => 'answered', (e) => e.name);
  out.proofs_a_sent = count(/chat\/proof\?session=a/);
  // Chat b's proofs go out one at a time, and a hung one gives its slot back at the cap.
  const proofsB = [fetch('/api/chat/proof?session=b&request_id=s1'), fetch('/api/chat/proof?session=b&request_id=s2')];
  await tick();
  out.proofs_b_out = count(/chat\/proof\?session=b/);
  out.first_b = await proofsB[0].then(() => 'answered', () => 'gave the slot back');
  await tick();
  out.proofs_b_after_cap = count(/chat\/proof\?session=b/);
  pending.filter((p) => p.url.includes('request_id=s2')).forEach((p) => p.done());
  out.second_b = await proofsB[1].then((r) => r.ok);
  out.peak = peak;
  out.console_writes = warnings.length;
  console.log(JSON.stringify(out));
})();
"""

_LEFT_CHAT_READS = r"""
(async () => {
  const out = {};
  const open = (u) => pending.some((p) => p.url === u);
  const settle = (p) => p.then(() => 'answered', () => 'ended');
  window.__voolLaneShowChat('a');
  // Opening chat a on a slow server: its history, pins, queue and model selection hang.
  const reads = ['/api/chat/history?session=a', '/api/chat/pins?session=a', '/api/chat/queue?session=a&mine=t1',
    '/api/cloud/model?session_id=a'];
  const readsA = reads.map((u) => fetch(u));
  // Reads the switch must leave alone: another chat's queue (a background pump), a read with its
  // own signal (a turn's pre-read), and the lane's own background reads.
  const other = fetch('/api/chat/queue?session=z');
  const own = new AbortController();
  const preRead = fetch('/api/cloud/model?session_id=a', { signal: own.signal });
  const ledger = fetch('/api/chat/history?session=a&event_kind=reminder_delivery');
  await tick();
  out.out_before = reads.slice(0, 3).filter(open).length + pending.filter((p) => p.url === reads[3]).length;
  // The person moves to chat b: chat a's opening reads end and give their connections back.
  window.__voolLaneShowChat('b');
  out.reads_a = await Promise.all(readsA.map(settle));
  out.still_open_a = reads.slice(0, 3).filter(open).length;   // the model selection read is counted below
  out.other_open = open('/api/chat/queue?session=z');
  out.pre_read_open = pending.filter((p) => p.url === '/api/cloud/model?session_id=a').length;
  out.ledger_open = open('/api/chat/history?session=a&event_kind=reminder_delivery');
  // Chat b's own reads stay out when the page shows b again (a re-render of the same chat).
  const historyB = fetch('/api/chat/history?session=b');
  await tick();
  window.__voolLaneShowChat('b');
  out.b_open = open('/api/chat/history?session=b');
  // The brake goes straight out.
  const freeze = fetch('/api/chat', { method: 'POST', body: '{"message":"/freeze"}' });
  await tick();
  out.freeze_sent = sent.filter((u) => u === '/api/chat').length;
  pending.slice().forEach((p) => p.done());
  out.later = await Promise.all([other, preRead, ledger, historyB, freeze].map(settle));
  out.console_writes = warnings.length;
  console.log(JSON.stringify(out));
})();
"""


def _run(scenario: str = _MAIN, *, cap_ms: int | None = None) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available to execute the page script")
    lanes = page._WINDOWS_FETCH_LANES_JS
    if cap_ms is not None:
        lanes = lanes.replace("LANE_CAP_MS = 10000", f"LANE_CAP_MS = {cap_ms}")
        assert lanes != page._WINDOWS_FETCH_LANES_JS
    program = _HARNESS.replace("__LANES__", lanes + page._WINDOWS_BRAKE_SLASH_JS).replace("__SCENARIO__", scenario)
    done = subprocess.run([node, "-e", program], capture_output=True, text=True, timeout=60, check=True)
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_background_reads_hold_at_most_two_connections_and_user_actions_never_wait() -> None:
    out = _run()
    assert out["background_in_flight"] == 2
    assert out["after_user_actions"] == 5           # 2 background + Send + pre-read + opening a chat
    assert out["user_sent"] == 3
    assert out["peak_background"] <= 5


def test_every_read_is_answered_and_identical_waiting_reads_share_one_request() -> None:
    out = _run()
    assert out["poll_answers"] == 9 and out["every_poll_answered"] is True
    # Six update-chip reads at once: two go out, the four still waiting share one request (a read
    # already in flight is never shared, since it started before the later callers asked).
    assert out["update_status_sent"] == 3


def test_a_hung_background_read_gives_its_slot_back() -> None:
    out = _run(_HUNG, cap_ms=50)
    assert out["before_cap"] == 0
    assert out["hung"] == ["gave the slot back"] * 2
    assert out["after_cap"] == 1 and out["after_answered"] is True
    assert out["console_writes"] == 0   # the page writes nothing to the console (test_bug_report_chat_ui)


def test_a_slow_sidebar_chat_list_read_is_never_cut_by_the_cap() -> None:
    """VM upgrade 0.7.3 to 0.7.5 (1 Dec): the sidebar reads the chat list once at start; cut at the
    cap, it stayed blank. The read now waits for its answer, and the cap still frees other slots."""
    out = _run(_SLOW_SIDEBAR, cap_ms=50)
    assert out["hung"] == "gave the slot back"
    assert out["sessions_still_open"] is True
    assert out["usage_sent"] == 1 and out["usage_answered"] is True
    assert out["sessions_answered"] is True and out["sessions_sent"] == 1
    assert out["console_writes"] == 0


def test_chat_list_reads_go_one_at_a_time_and_never_take_the_second_slot() -> None:
    """Code Integration (1 Dec): the sidebar reloads after every finished turn, rename and reconnect,
    so reads of the list can stack; with one hung, the others wait for it and share one fresh read."""
    out = _run(_LIST_ONE_AT_A_TIME, cap_ms=50)
    assert out["list_sent_while_first_out"] == 1 and out["in_flight_while_first_out"] == 1
    assert out["others_answered"] is True and out["peak"] <= 2
    assert out["first_still_open"] is True and out["first_answered"] is True
    assert out["list_sent_after_first"] == 2
    assert out["later_answered"] == [True] * 3
    assert out["console_writes"] == 0


def test_answer_proofs_go_one_at_a_time_and_leave_with_the_chat() -> None:
    """Steve, final4 (1 Dec): after an API restart /api/chat/proof answered in 500 s or more; a chat's
    proofs took every connection, and the next chat's history and Send waited. Proofs now share the
    lane one at a time, capped, and a chat the person has left drops its proofs."""
    out = _run(_PROOFS, cap_ms=50)
    assert out["proofs_out"] == 1
    assert out["history_sent"] == 1 and out["turn_sent"] == 1 and out["usage_sent"] == 1
    assert out["user_answered"] is True
    assert out["proofs_a"][0] != "answered" and out["proofs_a"][1:] == ["AbortError"] * 5
    assert out["in_flight_a_left"] is True
    assert out["proof_a_after_switch"] == "AbortError" and out["proofs_a_sent"] == 1
    assert out["proofs_b_out"] == 1
    assert out["first_b"] == "gave the slot back"
    assert out["proofs_b_after_cap"] == 2 and out["second_b"] is True
    assert out["console_writes"] == 0


def test_a_windows_page_tells_the_lane_which_chat_is_on_screen(monkeypatch) -> None:
    from core import generated_files

    hook = "window.__voolLaneShowChat(displayedChat);"
    monkeypatch.setattr(generated_files, "host_is_windows", lambda: True)
    served = page._host_chat_template()
    assert served.count(hook) == 1
    start = served.index("function setDisplayedChat(chatId) {")
    assert start < served.index(hook) < served.index("return view;", start)
    monkeypatch.setattr(generated_files, "host_is_windows", lambda: False)
    assert "__voolLaneShowChat" not in page._host_chat_template()


def test_a_left_chats_opening_reads_end_when_the_person_moves_on() -> None:
    """Steve, 0.7.5 C17 (1 Dec): /freeze took 25 s after 29 chat switches. Each switch read the
    chat's history, pins, queue and model selection straight out and never ended them, so on a
    slow server they stacked ahead of Send and the brake. Leaving a chat now ends its own."""
    out = _run(_LEFT_CHAT_READS)
    assert out["out_before"] == 5   # the four opening reads, plus the pre-read with its own signal
    assert out["reads_a"] == ["ended"] * 4 and out["still_open_a"] == 0
    # only the pre-read is left of the two model selection reads; the opening one ended
    assert out["other_open"] is True and out["pre_read_open"] == 1 and out["ledger_open"] is True
    assert out["b_open"] is True and out["freeze_sent"] == 1
    assert out["later"] == ["answered"] * 5
    assert out["console_writes"] == 0


_PAGE_SWITCH = r"""
const A = 'openclaw:' + 'a'.repeat(20), B = 'openclaw:' + 'b'.repeat(20);
const held = [];
const ended = [];
const sentUrls = [];
const opening = /\/api\/(chat\/(history|pins|queue)|cloud\/model)\?/;
const reply = (body) => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
// In a browser the page's fetch IS window.fetch; this harness keeps a separate window object, so
// the global follows window's, and the lane's wrapper is what the page calls.
Object.defineProperty(globalThis, 'fetch', { get() { return window.fetch; }, set(v) { window.fetch = v; }, configurable: true });
window.fetch = (input, init) => {
  const url = String(input);
  sentUrls.push(url);
  // Chat a's opening reads hang, as on a slow server, until told to answer or ended by a signal.
  if (opening.test(url) && url.includes(encodeURIComponent(A)) && !url.includes('event_kind')) {
    return new Promise((resolve, reject) => {
      const entry = { url, answer: () => { held.splice(held.indexOf(entry), 1); resolve(reply(url.includes('/history') ? { messages: [
        { role: 'user', content: 'question in a' }, { role: 'assistant', content: 'answer in a' }] } : {})); } };
      held.push(entry);
      if (init && init.signal) init.signal.addEventListener('abort', () => {
        ended.push(url); held.splice(held.indexOf(entry), 1);
        reject(new DOMException('The operation was aborted.', 'AbortError'));
      });
    });
  }
  if (url.includes('/api/chat/history?session=' + encodeURIComponent(B)) && !url.includes('event_kind')) {
    return Promise.resolve(reply({ messages: [{ role: 'user', content: 'question in b' }, { role: 'assistant', content: 'answer in b' }] }));
  }
  return Promise.resolve(reply({ ok: true, sessions: [], messages: [], queue: [], pins: [], projects: [], events: [] }));
};
"""

_PAGE_SWITCH_DRIVE = r"""
_st(async () => {
  const marks = { loadFailed: 0, toasts: 0, consoleWrites: 0 };
  showLoadFailed = ((orig) => function (id) { marks.loadFailed++; return orig(id); })(showLoadFailed);
  toast = ((orig) => function (t, a) { marks.toasts++; return orig(t, a); })(toast);
  for (const k of ['log', 'warn', 'error', 'info']) { const o = console[k]; console[k] = (...x) => { if (k !== 'log') marks.consoleWrites++; return o(...x); }; }
  const settle = () => new Promise((r) => _st(r, 50));
  // Open chat a on a slow server, then move to chat b before a answers.
  const openA = openSession(A);
  await settle();
  const heldBefore = held.length;
  await openSession(B);
  await openA;
  await settle();
  const b = { shown: displayedChat === B, history: chatState(B).history.map((m) => m.content) };
  const aAfterSwitch = { held: held.length, ended: ended.length, history: chatState(A).history.length };
  const aSentAfterSwitch = sentUrls.filter((u) => u.startsWith('/api/chat/history?session=' + encodeURIComponent(A)) && !u.includes('event_kind')).length;
  // Back to chat a: its reads go out again, and this time the server answers each one.
  let reopened = false;
  const reopenA = openSession(A).then(() => { reopened = true; });
  for (let i = 0; i < 40 && !reopened; i++) { await settle(); held.slice().forEach((h) => h.answer()); }
  await reopenA;
  await settle();
  out({ heldBefore, b, aAfterSwitch, aSentAfterSwitch, a: { shown: displayedChat === A, history: chatState(A).history.map((m) => m.content) }, marks });
  __report(); process.exit(0);
}, 300);
"""


def test_a_quick_switch_away_and_back_paints_each_chat_clean(monkeypatch) -> None:
    """Release Lead and Chief of Staff (1 Dec, C17): an opening read ended by a switch must leave
    nothing behind on the chat now on screen: no "Couldn't load" text, no toast, no console line,
    and a switch back to the left chat reads it again and paints it."""
    from core import generated_files
    from tests.chat_page_js_harness import DOM, run_node, script_blocks

    monkeypatch.setattr(generated_files, "host_is_windows", lambda: True)
    main = max(script_blocks(page._host_chat_template()), key=len)
    assert "voolFetchLanes" in main
    out = run_node(DOM + _PAGE_SWITCH + main + _PAGE_SWITCH_DRIVE)
    assert out["errors"] == []
    assert out["heldBefore"] >= 1                       # chat a's opening reads were out
    assert out["b"] == {"shown": True, "history": ["question in b", "answer in b"]}
    assert out["aAfterSwitch"]["held"] == 0 and out["aAfterSwitch"]["ended"] >= 1
    assert out["aAfterSwitch"]["history"] == 0           # nothing from chat a was painted into b
    assert out["aSentAfterSwitch"] <= 1                  # the old open sent no further history read for a
    assert out["a"] == {"shown": True, "history": ["question in a", "answer in a"]}
    assert out["marks"] == {"loadFailed": 0, "toasts": 0, "consoleWrites": 0}


def test_an_aborted_waiting_read_leaves_the_lane_and_never_reaches_the_server() -> None:
    out = _run()
    assert out["aborted"] == "AbortError"
    assert out["receipts_sent"] == 0


def test_only_the_exact_brake_slash_commands_skip_the_pre_read() -> None:
    out = _run()
    assert out["brake"] == [True] * 5
    assert out["not_brake"] == [False] * 5


def test_each_brake_slash_command_is_a_brake_on_the_server() -> None:
    from core.vool_agent_brake import is_brake_command

    for text in ("/freeze", "/unfreeze", "/stopx402", "/startx402", "/stopall"):
        assert is_brake_command(text), text


def test_a_windows_page_carries_the_lane_and_the_brake_send(monkeypatch) -> None:
    from core import generated_files

    for mac, _ in page._WINDOWS_PAGE_LANES:
        assert page._VOOL_CHAT_HTML.count(mac) == 1, mac
    monkeypatch.setattr(generated_files, "host_is_windows", lambda: True)
    served = page._host_chat_template()
    assert "voolFetchLanes" in served
    assert "if (!voolBrakeSlash(lastUser.content || '')) try {" in served
    house = served[served.index("<script>\n"):]
    lanes_end = house.index("window.__voolFetchLanes = true;")
    # The lane wraps fetch before any other page code runs, so a read made while the page loads
    # (or a fragment's own reference to fetch) goes through it too.
    assert house.index("voolFetchLanes") < lanes_end < house.index("fetch(", lanes_end)
    assert "EventSource" not in served and "XMLHttpRequest" not in served   # nothing bypasses the wrapper


def test_off_windows_the_page_is_unchanged(monkeypatch) -> None:
    from core import generated_files

    monkeypatch.setattr(generated_files, "host_is_windows", lambda: False)
    served = page._host_chat_template()
    assert "voolFetchLanes" not in served and "voolBrakeSlash" not in served


def test_a_slow_request_writes_one_warning_line_on_windows(monkeypatch, caplog) -> None:
    from starlette.testclient import TestClient

    from core.web.api import app as api_app
    from core.web.api.runtime import RuntimeServices
    from core.web.api.service import json_response

    monkeypatch.setattr(api_app, "_SLOW_REQUEST_LOG", True)
    monkeypatch.setattr(api_app, "_SLOW_REQUEST_MS", 0.0)

    application = api_app.create_api_app(runtime=RuntimeServices(display_name="VOOL"), model_name="vool",
                                         get_dispatcher=lambda **kwargs: json_response(200, {"ok": True}))
    with caplog.at_level(logging.WARNING, logger="vool.api.http"), TestClient(application) as client:
        client.get("/api/update/status?token=secret-value", headers={"host": "127.0.0.1:11435"})
    lines = [r.getMessage() for r in caplog.records if r.name == "vool.api.http" and r.levelno == logging.WARNING]
    assert len(lines) == 1 and "slow api request GET /api/update/status status=200" in lines[0]
    assert "secret-value" not in lines[0]


def test_off_windows_no_slow_request_line(monkeypatch, caplog) -> None:
    from starlette.testclient import TestClient

    from core.web.api import app as api_app
    from core.web.api.runtime import RuntimeServices
    from core.web.api.service import json_response

    monkeypatch.setattr(api_app, "_SLOW_REQUEST_LOG", False)
    monkeypatch.setattr(api_app, "_SLOW_REQUEST_MS", 0.0)
    application = api_app.create_api_app(runtime=RuntimeServices(display_name="VOOL"), model_name="vool",
                                         get_dispatcher=lambda **kwargs: json_response(200, {"ok": True}))
    with caplog.at_level(logging.WARNING, logger="vool.api.http"), TestClient(application) as client:
        client.get("/api/update/status", headers={"host": "127.0.0.1:11435"})
    assert not [r for r in caplog.records if r.name == "vool.api.http" and r.levelno == logging.WARNING]
