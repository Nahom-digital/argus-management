"""Static checks for the mobile terminal keys and the login theme button.

No browser and no database. The touch bar only exists in the JavaScript and
the stylesheet, so these tests read those sources the way the other frontend
suites do, and pin the one thing that is easy to break silently: the bytes
sent to the PTY.
"""
import os
import re

import panel

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

KEYS = ("esc", "tab", "ctrl", "alt", "left", "down", "up", "right",
        "home", "end", "pgup", "pgdn", "copy", "paste")


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _js():
    return _read("static_mgmt", "management.js")


def _css():
    return _read("static_mgmt", "dash.css")


def _fn(js, name):
    """The body of one top level function, up to the next declaration."""
    start = js.index("function " + name + "(")
    match = re.search(r"\n(?:async )?function ", js[start + 1:])
    end = start + 1 + match.start() if match else len(js)
    return js[start:end]


# ------------------------------------------------------------- touch key bar
def test_each_terminal_panel_builds_the_key_bar_before_the_host():
    body = _fn(_js(), "termBuildPanel")
    assert 'class="term-keys"' in body
    assert 'role="toolbar"' in body
    assert 'aria-label="Terminal keys"' in body
    for key in KEYS:
        assert 'data-tkey="%s"' % key in body, key
    assert body.index("term-view-panel") < body.index("term-keys")
    assert body.index("term-keys") < body.index('class="term-host"')


def test_the_bar_uses_one_delegated_listener_and_no_inline_sequences():
    body = _fn(_js(), "termBuildPanel")
    assert "keyBar.addEventListener('click'" in body
    assert "closest('[data-tkey]')" in body
    assert "termMobileKey(tab,btn.dataset.tkey)" in body
    # Sequences live in TERM_MOBILE_KEYS, never in a markup attribute.
    assert "\\x1b" not in body.split("term-keys")[1].split("term-host")[0]


def test_mobile_keys_send_the_bytes_xterm_sends():
    js = _js()
    match = re.search(r"const TERM_MOBILE_KEYS=\{([^}]*)\};", js)
    assert match, "TERM_MOBILE_KEYS is gone"
    table = match.group(1)
    expected = {
        "esc": r"\x1b", "tab": r"\t", "left": r"\x1b[D", "down": r"\x1b[B",
        "up": r"\x1b[A", "right": r"\x1b[C", "home": r"\x1b[H",
        "end": r"\x1b[F", "pgup": r"\x1b[5~", "pgdn": r"\x1b[6~",
    }
    for key, seq in expected.items():
        assert "%s:'%s'" % (key, seq) in table, (key, seq)


def test_send_data_goes_through_the_existing_socket_and_encoder():
    js = _js()
    body = _fn(js, "termSendData")
    assert "tab.ws.readyState===WebSocket.OPEN" in body
    assert "new TextEncoder().encode(out)" in body
    assert "term.onData(d=>termSendData(tab,d))" in js, \
        "typing must still be routed through the helper"


def test_ctrl_is_sticky_and_maps_a_letter_to_a_control_code():
    body = _fn(_js(), "termSendData")
    assert "data.length===1" in body
    assert "tab._ctrl" in body
    assert "String.fromCharCode(data.toUpperCase().charCodeAt(0)-64)" in body
    assert "tab._ctrl=false" in body
    assert "termSyncMobileMods(tab)" in body


def test_alt_is_sticky_and_prefixes_escape_then_resets():
    body = _fn(_js(), "termSendData")
    assert "tab._alt" in body
    assert "'\\x1b'+data" in body
    assert "tab._alt=false" in body


def test_ctrl_and_alt_toggles_keep_their_visual_state():
    js = _js()
    key = _fn(js, "termMobileKey")
    assert "tab._ctrl=!tab._ctrl" in key
    assert "tab._alt=!tab._alt" in key
    sync = _fn(js, "termSyncMobileMods")
    assert 'querySelector(\'[data-tkey="ctrl"]\')' in sync
    assert 'querySelector(\'[data-tkey="alt"]\')' in sync
    assert "aria-pressed" in sync


def test_arrows_and_paste_skip_the_sticky_modifiers():
    body = _fn(_js(), "termSendData")
    # Only a single character can be remapped, so escape sequences and a
    # pasted block leave both modifiers alone.
    assert "data.length===1" in body
    assert body.index("data.length===1") < body.index("tab._ctrl")


def test_paste_reads_the_clipboard_api_and_never_exec_command():
    js = _js()
    paste = _fn(js, "termPasteText")
    assert "navigator.clipboard" in paste
    assert "navigator.clipboard.readText()" in paste
    assert "term.paste" in paste
    assert "execCommand" not in paste
    assert "execCommand('paste'" not in js
    assert 'execCommand("paste"' not in js


def test_paste_is_hidden_when_the_clipboard_api_is_missing():
    body = _fn(_js(), "termBuildPanel")
    assert "canPaste" in body
    assert "navigator.clipboard.readText" in body
    assert "pasteBtn.hidden=true" in body


def test_copy_reuses_the_existing_selection_helper():
    key = _fn(_js(), "termMobileKey")
    assert "termCopySelection(tab)" in key


def test_tapping_the_terminal_focuses_xterm():
    body = _fn(_js(), "termBuildPanel")
    assert "host.addEventListener('click'" in body
    assert "tab.term.focus()" in body


# ----------------------------------------------------------- viewport fitting
def test_visual_viewport_listener_is_registered_once_and_guarded():
    js = _js()
    assert "if(window.visualViewport){" in js
    assert "window.visualViewport.addEventListener('resize'" in js
    assert js.count("visualViewport.addEventListener('resize'") == 1
    assert "setProperty('--term-vvh'" in js
    assert "termFitSoon()" in js


# ---------------------------------------------------------------- mobile css
def test_key_bar_is_hidden_by_default_and_shown_on_mobile():
    css = _css()
    base = css[css.index("  .term-keys {"):]
    assert "display:none" in base.split("}")[0]
    assert "body.mgmt-mobile .term-keys { display:flex; }" in css
    media = css[css.index("@media (max-width: 720px)",
                         css.index("body.mgmt-desktop .mobile-tabbar")):]
    assert ".term-keys { display:flex; }" in media


def test_key_bar_uses_tokens_and_has_large_touch_targets():
    css = _css()
    start = css.index("  .term-keys {")
    block = css[start:css.index("  .term-grip {", start)]
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", block), \
        "the key bar must use design tokens, not literal colours"
    for token in ("var(--gray-50)", "var(--gray-200)", "var(--white)",
                  "var(--accent)", "var(--on-accent)", "var(--ring)"):
        assert token in block, token
    assert "min-height:40px" in block
    assert "overflow-x:auto" in block


def test_mobile_bar_has_a_menu_instead_of_a_scrolling_toolbar():
    css = _css()
    assert ".term-menu { display:contents; }" in css
    assert "body.mgmt-mobile .term-menu-btn { display:inline-flex;" in css
    assert "body.mgmt-mobile .term-menu.open { display:flex; }" in css
    assert "body.mgmt-mobile .term-menu .term-tools { display:none; }" in css
    assert "body.mgmt-mobile .term-view-panel { display:none !important; }" in css
    assert ".term-clear, .term-tool { min-height:40px; }" in css
    assert "max-height:calc(var(--term-vvh" not in css, \
        "the terminal must not be capped into a shorter box while the keyboard is open"


def test_mobile_terminal_has_no_stretch_and_native_touch_scroll():
    js = _js()
    apply_box = _fn(js, "termApplyDisplayBox")
    fill_box = _fn(js, "termFillDisplayBox")
    assert "termIsMobile()" in apply_box
    assert "transform='none'" in apply_box
    assert "termIsMobile()" in fill_box
    assert "_stretchX=1" in fill_box
    layout = _fn(js, "termApplyLayout")
    assert "termIsMobile()?'single':termView.layout" in layout, \
        "a desktop split layout must not be applied on a phone"
    css = _css()
    assert "body.mgmt-mobile .term-screen-box { inset:0; width:100% !important; height:100% !important; transform:none !important;" in css
    assert "touch-action:pan-y" in css
    assert "-webkit-overflow-scrolling:touch" in css


def test_keyboard_shifts_the_terminal_and_hides_the_key_bar():
    js = _js()
    viewport = _fn(js, "termSyncViewport")
    assert "termViewportOverlap()" in viewport
    assert "document.body.classList.toggle('term-kb-open',open)" in viewport
    assert "setProperty('--term-kb'" in viewport
    assert "document.body.style.setProperty('--term-kb'" in viewport
    assert "scrollToBottom()" in viewport
    assert "termIsMobile()&&document.body.classList.contains('term-kb-open')" in _fn(js, "termFit")
    css = _css()
    assert "body.mgmt-mobile.term-kb-open .term-keys { display:none; }" in css
    assert "body.mgmt-mobile .term-host { transform:translateY(calc(-1 * var(--term-kb, 0px)));" in css


# -------------------------------------------------------------- login button
def test_login_page_has_the_theme_button_outside_the_card():
    login = panel._LOGIN_HTML
    assert 'id="login-theme"' in login
    assert 'class="login-theme"' in login
    assert 'aria-pressed="false"' in login
    assert login.index('id="login-theme"') < login.index('<div class="box">')
    assert "safe-area-inset-top" in login
    assert "safe-area-inset-right" in login


def test_login_button_has_both_inline_icons():
    login = panel._LOGIN_HTML
    assert 'class="lt-moon"' in login
    assert 'class="lt-sun"' in login
    assert "<circle cx=\"12\" cy=\"12\" r=\"4\"/>" in login
    assert "[data-theme=\"dark\"] .login-theme .lt-sun { display:block; }" in login
    assert "[data-theme=\"dark\"] .login-theme .lt-moon { display:none; }" in login


def test_login_button_writes_the_panel_theme_key_and_updates_aria():
    login = panel._login_html()
    assert "document.documentElement.setAttribute('data-theme'" in login
    assert "localStorage.setItem('theme'" in login
    assert "localStorage.getItem('theme')" in login, \
        "the head bootstrap still reads the saved mode"
    assert "Switch to dark mode" in login and "Switch to light mode" in login
    assert "b.setAttribute('aria-pressed'" in login
    assert "syncLoginTheme();" in login


def test_login_button_uses_tokens_and_a_visible_focus_ring():
    login = panel._LOGIN_HTML
    start = login.index("  .login-theme {")
    block = login[start:login.index("</style>", start)]
    assert "var(--white)" in block and "var(--gray-200)" in block
    assert "var(--accent)" in block and "var(--ring)" in block
    assert "focus-visible" in block
    assert "box-shadow:0 0 0 3px var(--ring)" in block
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", block)


# ---------------------------------------------------------------- global rules
def test_no_dash_punctuation_in_the_new_content():
    banned = [chr(0x2014), chr(0x2013), "&" + "mdash;", "&" + "ndash;"]
    for rel in ("panel.py", "static_mgmt/management.js",
                "static_mgmt/dash.css", "tests/test_mobile_ui.py"):
        text = _read(*rel.split("/"))
        found = [item for item in banned if item in text]
        assert not found, (rel, found)


def test_terminal_assets_live_in_the_ui_folder_and_are_served_locally():
    for name in ("xterm.js", "xterm.css", "addon-fit.js"):
        assert os.path.isfile(os.path.join(ROOT, "static_mgmt", name)), name
        assert name in panel._STATIC_FILES, name
    assert not os.path.exists(os.path.join(ROOT, "vendor", "xterm", "xterm.js"))
    js = _js()
    assert "assets/xterm" not in js
    assert "//cdn." not in js and "//unpkg." not in js and "//esm.sh" not in js


def test_page_lets_the_keyboard_overlay_the_terminal():
    html = panel._dashboard_html(
        True, "alice", {"username": "alice", "role": "staff"})
    assert "interactive-widget=overlays-content" in html


def test_no_second_terminal_library_is_referenced():
    js = _js()
    assert "/static/xterm.js" in js
    assert "/static/addon-fit.js" in js
    assert "/static/xterm.css" in js
    for name in ("hterm", "wetty", "ttyd", "gotty", "asciinema",
                 "libterm", "terminal-emulator"):
        assert name not in js.lower(), name
