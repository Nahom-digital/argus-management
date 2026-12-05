"""The theme contract: data-style, data-theme, localStorage, and the picker.

The panel has three palettes (brown, mono, neo) and two modes, and every part
of it has to be reachable from the Config page by any signed-in account. These
tests pin the contract so a future stylesheet cannot quietly drop one of the
three, and so the login page cannot drift back into warm literals of its own.
"""
import os
import re

import panel
import panel_users as pu

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC = os.path.join(ROOT, "static_mgmt")


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def _perms(role="admin", **grants):
    perms = dict(pu.all_grants(role == "admin"))
    perms.update({"role": role, "username": "someone", "os_username": None})
    perms.update(grants)
    return perms


def _dashboard():
    me = {"full_name": "", "has_avatar": False, "initials": "SO"}
    return panel._dashboard_html(False, "someone", _perms(), me)


def _head(html):
    return html.split("</head>", 1)[0]


# --------------------------------------------------------------- bootstrap
def test_the_bootstrap_runs_before_any_stylesheet_on_both_pages():
    for page in (_dashboard(), panel._login_html()):
        head = _head(page)
        boot = head.index("localStorage.getItem('mgmt-style')")
        first_sheet = head.index(".css")
        assert boot < first_sheet, "the saved theme must apply before the first paint"


def test_the_bootstrap_validates_the_style_and_survives_blocked_storage():
    boot = panel._THEME_BOOT
    assert "s!=='brown'&&s!=='mono'&&s!=='neo'" in boot
    assert "s='brown'" in boot
    assert "document.documentElement.setAttribute('data-style',s)" in boot
    assert "document.documentElement.setAttribute('data-theme','dark')" in boot
    assert "catch(e){}" in boot, "a blocked localStorage must not stop the page"


def test_both_pages_load_the_theme_sheets_after_the_existing_ones():
    for page in (_dashboard(), panel._login_html()):
        head = _head(page)
        dash = head.index("static/dash.css")
        mono = head.index("static/theme-mono.css")
        neo = head.index("static/theme-neo.css")
        assert dash < mono < neo, "theme overrides must load after dash.css"
    dashboard = _head(_dashboard())
    assert dashboard.index("srvd_net.css") < dashboard.index("theme-mono.css"), \
        "the feature sheets must load before the theme overrides"


def test_both_theme_sheets_are_served():
    for name in ("theme-mono.css", "theme-neo.css"):
        assert panel._STATIC_FILES.get(name) == "text/css", name


def test_the_login_page_has_no_subtitle_and_no_warm_literals():
    login = panel._login_html()
    assert "Authorized access only" not in login
    warm = ("#ede0c8", "#d8c19c", "#fbf2e2", "#20160c", "#fff7ea",
            "#f3e7d2", "#241a0f", "#2a1d0e", "#efe0c6", "#3a2b18")
    found = [value for value in warm if value.lower() in login.lower()]
    assert not found, f"the login page still hardcodes warm values: {found}"
    assert "var(--on-accent)" in login
    assert "var(--white)" in login and "var(--bg)" in login


# ------------------------------------------------------------------- js api
def test_apply_style_validates_and_stores_the_allowlist():
    js = _read("static_mgmt", "management.js")
    assert "const THEME_STYLES=['brown','mono','neo']" in js
    m = re.search(r"function applyStyle\(style\)\{(.*?)\n\}", js, re.S)
    assert m, "applyStyle is gone"
    body = m.group(1)
    assert "THEME_STYLES.indexOf(style)>=0?style:'brown'" in body
    assert "setAttribute('data-style',s)" in body
    assert "localStorage.setItem('mgmt-style',s)" in body
    assert "try{" in body and "catch(e)" in body
    assert "syncThemePicker()" in body


def test_apply_theme_sets_the_mode_the_icon_the_store_and_the_picker():
    js = _read("static_mgmt", "management.js")
    m = re.search(r"function applyTheme\(dark\)\{(.*?)\n\}", js, re.S)
    assert m, "applyTheme is gone"
    body = m.group(1)
    assert "setAttribute('data-theme'" in body
    assert "theme-ic" in body and "#ic-sun" in body and "#ic-moon" in body
    assert "localStorage.setItem('theme'" in body
    assert "try{" in body and "catch(e)" in body
    assert "syncThemePicker()" in body


def test_toggle_theme_keeps_its_behaviour_through_apply_theme():
    js = _read("static_mgmt", "management.js")
    m = re.search(r"function toggleTheme\(\)\{(.*?)\n\}", js, re.S)
    assert m, "toggleTheme is gone"
    body = m.group(1)
    assert "applyTheme(" in body
    assert "currentTheme()!=='dark'" in body


def test_startup_reads_both_keys_inside_one_guard():
    js = _read("static_mgmt", "management.js")
    m = re.search(r"\(function init\(\)\{(.*?)applyStyle\(savedStyle\)", js, re.S)
    assert m, "the startup block is gone"
    body = m.group(1)
    assert "try{" in body and "catch(e){}" in body
    assert "localStorage.getItem('mgmt-style')" in body
    assert "localStorage.getItem('theme')" in body
    assert "localStorage.getItem('theme')==='dark'" in body
    assert "applyStyle(savedStyle)" in js
    assert "applyTheme(savedMode==='dark')" in js


def test_no_unguarded_theme_read_is_left_anywhere():
    js = _read("static_mgmt", "management.js")
    for match in re.finditer(r"localStorage\.getItem\('(?:theme|mgmt-style)'\)", js):
        before = js[max(0, match.start() - 160):match.start()]
        assert "try{" in before or "catch" in before, (
            "a theme read is outside a guard: " + js[match.start():match.start() + 40])
    login = panel._login_html()
    assert "localStorage.getItem('theme')==='dark'" in login
    assert "}catch(e)" in login


# ---------------------------------------------------------------- the picker
def _picker_cards():
    return re.findall(r'data-themepick="([a-z]+)"', panel._config_sub_themes())


def _picker_modes():
    return re.findall(r'data-modepick="([a-z]+)"', panel._config_sub_themes())


def test_the_picker_offers_exactly_the_three_themes():
    assert _picker_cards() == ["brown", "mono", "neo"]
    js = _read("static_mgmt", "management.js")
    allowed = re.search(r"const THEME_STYLES=\[(.*?)\]", js)
    assert allowed
    parsed = [part.strip().strip("'") for part in allowed.group(1).split(",")]
    assert parsed == _picker_cards()


def test_the_picker_offers_both_modes():
    assert _picker_modes() == ["light", "dark"]


def test_every_picker_control_is_a_keyboard_button_with_aria_pressed():
    html = panel._config_sub_themes()
    for tag in re.findall(r"<button[^>]*data-(?:themepick|modepick)[^>]*>", html):
        assert 'type="button"' in tag, tag
        assert "aria-pressed=" in tag, tag
    assert html.count('aria-pressed="true"') == 2, (
        "brown and light are the defaults, so exactly one of each starts pressed")


def test_the_picker_starts_on_brown_and_light():
    html = panel._config_sub_themes()
    assert re.search(r'data-themepick="brown"[^>]*aria-pressed="true"', html)
    assert re.search(r'data-modepick="light"[^>]*aria-pressed="true"', html)


def test_config_offers_themes_to_every_signed_in_account():
    for perms in (_perms("staff"), _perms("admin")):
        html = panel._config_pane_html(perms)
        assert 'data-cfgnav="themes"' in html
        assert 'data-cfgsub="themes"' in html
    assert "themes" in panel._CONFIG_CARD_META
    assert "themes" in panel._CONFIG_SUB_BUILDERS


# ----------------------------------------------------------------- mono css
def test_the_mono_sheet_defines_both_modes_and_no_warm_values():
    css = _read("static_mgmt", "theme-mono.css")
    light = re.search(r'html\[data-style="mono"\]\s*\{(.*?)\n\}', css, re.S)
    dark = re.search(r'html\[data-style="mono"\]\[data-theme="dark"\]\s*\{(.*?)\n\}',
                     css, re.S)
    assert light and dark, "mono needs a light and a dark token block"
    light_body = re.sub(r"\s+", " ", light.group(1))
    dark_body = re.sub(r"\s+", " ", dark.group(1))
    for required in ("--bg: #f4f4f4", "--white: #ffffff", "--black: #0a0a0a",
                     "--gray-200: #dcdcdc", "--accent: #111111",
                     "--on-accent: #ffffff"):
        assert required in light_body, required
    for required in ("--bg: #070707", "--white: #111111", "--black: #f5f5f5",
                     "--gray-200: #2e2e2e", "--accent: #f5f5f5",
                     "--on-accent: #0a0a0a"):
        assert required in dark_body, required
    warm = ("#7a5326", "#cc9a59", "#f7efe0", "#e7d6b8", "#2a1d0e", "#241a0f",
            "#f3e7d2", "#efe0c6", "#3a2b18", "#fff7ea", "#20160c")
    found = [value for value in warm if value in css.lower()]
    assert not found, f"the mono sheet still carries warm values: {found}"


def test_the_accent_foreground_is_a_token_in_both_modes():
    css = _read("static_mgmt", "dash.css")
    root = re.search(r":root\s*\{(.*?)\n  \}", css, re.S)
    dark = re.search(r'\[data-theme="dark"\]\s*\{(.*?)\n  \}', css, re.S)
    assert root and dark
    assert "--on-accent:" in root.group(1)
    assert "--on-accent:" in dark.group(1)
    body = css.replace("--on-accent: #fff7ea", "").replace("--on-accent: #20160c", "")
    assert "#fff7ea" not in body and "#20160c" not in body, (
        "the accent foreground must be controlled by --on-accent, not literals")


def test_the_hero_surfaces_use_the_accent_foreground_token():
    css = _read("static_mgmt", "dash.css")
    for selector in (".tab-btn.active", ".save-btn", ".mgmt-crest", ".log-cat-tab.active"):
        m = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", css)
        assert m, selector
        assert "var(--on-accent)" in m.group(1), selector


def test_the_login_page_gets_the_same_sheets_as_the_dashboard():
    login = panel._login_html()
    dashboard = _dashboard()
    for sheet in ("dash.css", "theme-mono.css", "theme-neo.css"):
        assert sheet in login, sheet
        assert sheet in dashboard, sheet
