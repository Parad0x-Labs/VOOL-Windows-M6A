"""Every text a served page words differently off a Mac, as the page source carries it.

Only the local-models card is worded differently on every host that is not a Mac; every other text here is Windows
only. Each test file pins its own words; these tables let any of them check that a page served on another host differs
from the page served on a Mac by that host's words and nothing else.
"""
from __future__ import annotations

#: Settings > Models & Providers: the local-models card on every host but macOS.
#: The card's ready flag and state line come from /api/models/local (clean-VM job 52: it said "ready" with no model).
MAC_CARD = "mkCard('local', 'This Mac', reads.local.ready"
NEUTRAL_CARD = "mkCard('local', 'This computer', reads.local.ready"

#: (Mac text, Windows text) for the chat page's file actions on Windows: show the folder, never open the file.
FILE_ACTION_WORDS: tuple[tuple[str, str], ...] = (
    ("prev.title = /Mac/.test(navigator.platform || '') ? pageT('session.reveal_folder_title', 'Reveal folder in Finder') : 'Show folder';",
     "prev.title = 'Show folder in File Explorer';"),
    ('title="Click to open in Preview - right-click for more">',
     'title="Opening files is not available on Windows yet - right-click for more">'),
    ("function openImageNative(local) { if (local) _fileOpen(local, false); }   // default app (Preview)",
     "function openImageNative(local) {}   // opening a file is not available on Windows yet"),
    ("if (local) add(pageT('msg.img_open_preview', 'Open in Preview'), () => openImageNative(local));",
     "if (local) { const off = document.createElement('button'); off.type = 'button'; off.className = 'proj-menu-item';"
     " off.disabled = true; off.style.opacity = '0.55'; off.textContent = 'Open (not available on Windows yet)';"
     " menu.appendChild(off); }"),
    ("if (local) add(/Mac/.test(navigator.platform || '') ? pageT('msg.img_show_in_finder', 'Show in Finder') : 'Show in folder', () => revealImage(local));",
     "if (local) add('Show in folder', () => revealImage(local));"),
)

WINDOWS_CONSENT = "Windows shows a confirmation window; choose OK to continue."
MAC_CONSENT = "Your computer now asks you to confirm it is you, in its own window."
MAC_CONSENT_NOTE = "Setting, changing or resetting it asks your computer to confirm it is you, in its own window."

#: (page source on a Mac, page source on Windows, times drawn) for every place the wallet shows device approval to a
#: Windows install. The option lists keep all three methods in the same order: only the words change.
WALLET_WORDS: tuple[tuple[str, str, int], ...] = (
    ("'Export private key — unlocks with Touch ID or your Mac password only; the PIN cannot export it.'",
     "'Export private key — unlocks only with device approval on a Mac, which is not available on Windows; the PIN cannot export it.'", 1),
    ("btn.disabled = true; setMsg('Confirm with Touch ID or your Mac password…');",
     "btn.disabled = true; setMsg('Checking whether this wallet can be exported…');", 1),
    ("var METHOD_LABELS = { pin: 'PIN', password: 'password', device: 'Touch ID / Mac password' };",
     "var METHOD_LABELS = { pin: 'PIN', password: 'password', device: 'Device approval (Mac only; not available on Windows)' };", 1),
    ("[['pin', 'PIN (4–8 digits)'], ['password', 'Wallet password (10+ characters)'], ['device', 'My computer’s own sign-in (such as Touch ID)']]",
     "[['pin', 'PIN (4–8 digits)'], ['password', 'Wallet password (10+ characters)'], ['device', 'Device approval (Mac only; not available on Windows)']]", 2),
    ("'Every payment and every export will ask for your computer’s own sign-in (such as Touch ID). Nothing is stored behind a PIN.'",
     "'Device approval is not available on Windows, so a wallet cannot be created with it here. Choose a PIN or a wallet password.'", 1),
    ("rform.appendChild(el('label', null, 'New PIN or password (none for your computer’s own sign-in)'));",
     "rform.appendChild(el('label', null, 'New PIN or password'));", 1),
    ("el('div', 'vw-cx-env', WT('wallet.cred.device_unavailable', 'Touch ID / Mac password approval: not available on this machine.'))",
     "el('div', 'vw-cx-env', 'Device approval (Mac only): not available on Windows.')", 1),
    ("dev.appendChild(el('h4', null, '2. Recover with Touch ID or your Mac password'));",
     "dev.appendChild(el('h4', null, '2. Recover with device approval (Mac only; not available on Windows)'));", 1),
    ("'Device recovery was set up, but this Mac cannot release the copy right now (' + (d.reason || 'unavailable') + '). Use the backup above.'",
     "'Device recovery was set up on a Mac, but Windows cannot release that copy (' + (d.reason || 'unavailable') + '). Use the backup above.'", 1),
)
CONTACTS_WORDS: tuple[tuple[str, str, int], ...] = (
    ("err.textContent = '" + MAC_CONSENT + "';", "err.textContent = '" + WINDOWS_CONSENT + "';", 1),
    ("It never approves a payment, an email or an invitation. " + MAC_CONSENT_NOTE + "'",
     "It never approves a payment, an email or an invitation. When you set, change or reset it, " + WINDOWS_CONSENT + "'", 1),
)


#: (Mac text, Windows text) for the shortcut key caps, as the chat page's palette and companion drawer fragments carry
#: them: every shortcut already answers Ctrl, and on Windows its key cap says so.
SHORTCUT_WORDS: tuple[tuple[str, str], ...] = (
    # 0.7.3: a Windows page serves IS_MAC = false, so every key-cap decision follows the Windows keyboard
    # 0.8: Mac's detector line changed; the swap source in core/command_palette_fragment.py follows it.
    ("var IS_MAC = /Mac|iPhone|iPad/.test(navigator.platform || (navigator.userAgentData && navigator.userAgentData.platform)"
     " || navigator.userAgent || '');",
     "var IS_MAC = false;"),
    ("var MOD = IS_MAC ? '\u2318' : 'Ctrl+';", "var MOD = 'Ctrl+';"),   # 0.7.2: the palette rows' key caps
    ("p.newChat(); }, '\\⌘N');", "p.newChat(); }, 'Ctrl+N');"),
    ("p.togglePanel(); }, '\\⌘J');", "p.togglePanel(); }, 'Ctrl+J');"),
    ("p.openModelMenu(); }, '\\⌘M');", "p.openModelMenu(); }, 'Ctrl+M');"),
    ("p.openSettings(); }, '\\⌘,');", "p.openSettings(); }, 'Ctrl+,');"),
    # 0.7.3: the palette builds its caps in the browser (vpCombo / vpKbdLabel); Windows is served the Ctrl caps
    ("function vpCombo(key){ return (VP_APPLE ? '⌘' : 'Ctrl+') + key; }", "function vpCombo(key){ return 'Ctrl+' + key; }"),
    ("  return kbd.charAt(0) === '⌘' ? vpCombo(kbd.slice(1)) : kbd;", "  return kbd;"),
    *((f"<kbd>' + vpCombo('{key}') + '</kbd>", f"<kbd>Ctrl+{key}</kbd>") for key in "KJ/F,"),
    # 0.7.2: the Mac page itself carries '<kbd>Ctrl+N</kbd>' (its own off-Mac hint filter), so only the drawn cap
    ("<kbd>' + vpCombo('N') + '</kbd> ' + vpHintT(", "<kbd>Ctrl+N</kbd> ' + vpHintT("),
    # 0.8: Mac's drawer chip picks its cap at run time; the drawer swap follows it.
    ("chip.textContent = (isApple ? '\\u2318' : 'Ctrl+') + 'N';", "chip.textContent = 'Ctrl+N';"),
    ("toggleDrawer, '\\u2318/');", "toggleDrawer, 'Ctrl+/');"),
)


#: (Mac text, Windows text) for the chat filter's shortcut hint, as the chat page's sidebar fragment carries it.
FILTER_HINT_WORDS = (
    "extrasT('chats.filter_placeholder', 'Search chats\\u2026  \\u2318F')",
    "extrasT('chats.filter_placeholder.windows', 'Search chats\\u2026  Ctrl+F')",
)
#: Settings model texts that name a Mac; on Windows the page's model carries each one's ".windows" catalog text.
SETTINGS_CATALOG_KEYS = (
    "settings.group.notifications.blurb",
    "settings.row.notifications_panel.label",
    "settings.row.notifications_panel.help",
    "settings.row.calendar_accounts_panel.help",
    "settings.row.chat_import.help",   # 0.7.2: on Windows only an export file is offered
)


def settings_catalog_words() -> tuple[tuple[str, str], ...]:
    """(Mac text, Windows text) for each Settings model text above, in every shipped language, as the page's JSON
    model carries them: each with its field name, since the page's i18n bundle carries both texts under their keys."""
    import json

    from core.i18n.catalog import CATALOGS_DIR

    pairs: list[tuple[str, str]] = []
    for path in sorted(CATALOGS_DIR.glob("*.json")):
        messages = json.loads(path.read_text(encoding="utf-8"))["messages"]
        for key in SETTINGS_CATALOG_KEYS:
            field = key.rsplit(".", 1)[1]
            mac, windows = (f'"{field}":' + json.dumps(messages[k], ensure_ascii=False) for k in (key, key + ".windows"))
            pairs.append((mac, windows))
    return tuple(pairs)


#: Windows (0.7.5): the chat page's idle refresh also pulls how a payment proposed in that chat ended, one line per
#: payment (core/wallet/payment_reply_updates.py); the Mac page is unchanged.
PAYMENT_UPDATE_WORDS: tuple[tuple[str, str], ...] = (
    ("&event_kind=reminder_delivery,paid_ai_answer');",
     "&event_kind=reminder_delivery,paid_ai_answer,wallet_payment_update');"),
    ("      : (m.artifact && m.artifact.kind === 'paid_ai_answer' && m.artifact.proposal_id ? 'paid:' + String(m.artifact.proposal_id) : '');",
     "      : (m.artifact && m.artifact.kind === 'paid_ai_answer' && m.artifact.proposal_id ? 'paid:' + String(m.artifact.proposal_id)\n"
     "        : (m.artifact && m.artifact.kind === 'wallet_payment_update' && m.artifact.proposal_id ? 'payment:' + String(m.artifact.proposal_id) : ''));"),
)


def as_the_mac_page(page: str, host: str = "win32") -> str:
    """``page``, served on ``host`` (a sys.platform value), with that host's texts above put back to their Mac text:
    every text on Windows, only the card on any other host that is not a Mac."""
    pairs: tuple[tuple[str, str], ...] = ((MAC_CARD, NEUTRAL_CARD),)
    if host == "win32":
        pairs += (*FILE_ACTION_WORDS, *((mac, windows) for mac, windows, _drawn in WALLET_WORDS + CONTACTS_WORDS))
        pairs += (FILTER_HINT_WORDS, *settings_catalog_words())
        pairs += SHORTCUT_WORDS
    if host == "win32":
        page = _without_windows_page_lanes(page)
        page = _without_windows_wallet_review(page)
        pairs += PAYMENT_UPDATE_WORDS
        # 0.8 (Mac 0.8.0 merge): the machine-wide Local Only switch keeps browser web search on Windows, so the
        # run-mode note's web/offline line is the Windows one (core.vool_chat_page._WINDOWS_LOCAL_ONLY_KEEPS_SEARCH).
        from core import vool_chat_page as chat

        pairs += chat._WINDOWS_LOCAL_ONLY_KEEPS_SEARCH
    for mac_text, windows_text in pairs:
        page = page.replace(windows_text, mac_text)
    return page


def _without_windows_wallet_review(page: str) -> str:
    """``page`` with the Windows wallet review's sending line (0.7.5 C22, core.wallet_fragment._WINDOWS_SHEET_FIXES: the
    `approving` flag and green "PIN accepted, sending payment.") and its one green CSS rule put back to the Mac page,
    each exactly once."""
    from core import wallet_fragment as wallet

    page = page.replace(wallet._WALLET_CSS + wallet._WINDOWS_SHEET_CSS, wallet._WALLET_CSS, 1)
    for mac, windows in wallet._WINDOWS_SHEET_FIXES:
        page = page.replace(windows, mac, 1)
    return page


def _without_windows_page_lanes(page: str) -> str:
    """``page`` with the Windows chat page's fetch lanes and brake slash script and its one pre-read guard (the
    Windows page-lanes fix, core.vool_chat_page._windows_page_lanes), and its Local Only web note (the machine-wide
    Local Only switch keeps web search on Windows, core.vool_chat_page._WINDOWS_LOCAL_ONLY_KEEPS_SEARCH), put back to
    the Mac page, each exactly once."""
    from core import vool_chat_page as chat

    page = page.replace(chat._WINDOWS_FETCH_LANES_JS + chat._WINDOWS_BRAKE_SLASH_JS, "", 1)
    for mac, windows in chat._WINDOWS_PAGE_LANES + chat._WINDOWS_LOCAL_ONLY_KEEPS_SEARCH:
        page = page.replace(windows, mac, 1)
    return page
