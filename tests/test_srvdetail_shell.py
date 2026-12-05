"""Static checks for the shared Server detail shell.

No browser runs here. These are the invariants the four feature files rely on:
the SrvDetail contract is exported, the shell never falls back to a native
dialog, the feature scripts load in one known order, the graph canvas exists,
and every token the shell stylesheet names is defined for both themes.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC = os.path.join(ROOT, "static_mgmt")

CONTRACT = [
    "register", "handles", "mount", "dispatch", "unmount", "refresh",
    "content", "target", "render", "empty", "menu", "closeMenu",
    "props", "propsHtml", "closeProps", "confirm", "toast", "ctx",
    "server", "chart",
]
OPTIONAL = ["loading", "error", "menuOpen", "propsOpen"]
SHARED_CLASSES = ["fb-menu", "fb-menu-item", "fb-props-row", "fb-props-table",
                  "app-modal-overlay", "app-modal"]
SHELL_CLASSES = ["srvd-graph", "srvd-graph-head", "srvd-graph-title",
                 "srvd-graph-now", "srvd-graph-canvas", "srvd-graph-note",
                 "srvd-graph-key", "srvd-content", "srvd-toolbar",
                 "srvd-toolbar-left", "srvd-toolbar-right", "srvd-search",
                 "srvd-btn", "srvd-muted", "srvd-mono", "srvd-nowrap",
                 "srvd-note", "srvd-badge", "srvd-pill", "srvd-section-title",
                 "srvd-row", "srvd-row-actions", "srvd-tap", "srvd-tap-head",
                 "srvd-tap-title", "srvd-tap-grid", "srvd-tap-cell",
                 "srvd-meter", "srvd-table-wrap", "srvd-table",
                 "srvd-props-modal", "srvd-props-sub", "srvd-props-val",
                 "srvd-copy", "srvd-state", "srvd-menu"]
THEME_EXEMPT = {"--font", "--display", "--mono"}
BANNED_COLOURS = ["#c0392b", "#e74c3c", "#27ae60", "#1e8449", "#2980b9",
                  "#e67e22", "rgba(231,76,60", "rgba(39,174,96"]


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _strip_comments(text):
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def _block(text, selector):
    m = re.search(re.escape(selector) + r"\s*\{(.*?)\n\s*\}", text, re.S)
    assert m, f"{selector} block not found in dash.css"
    return set(re.findall(r"(--[a-z0-9-]+)\s*:", m.group(1)))


def test_the_shell_exports_the_whole_contract():
    js = _read("static_mgmt", "srvd_shell.js")
    m = re.search(r"return \{(.*?)\n  \};", js, re.S)
    assert m, "the shell no longer ends with one returned API object"
    exported = set(re.findall(r"^\s*(\w+)\s*:", m.group(1), re.M))
    missing = [name for name in CONTRACT if name not in exported]
    assert not missing, f"the contract lost these members: {missing}"
    for name in OPTIONAL:
        assert name in exported, f"the optional helper {name} is gone"


def test_the_graph_reset_only_names_series_that_exist():
    # The reset list once contained "net" while SERIES did not, so mount threw
    # before it painted anything and every detail window opened blank.
    js = _read("static_mgmt", "srvd_shell.js")
    series = re.search(r"const SERIES = \{(.*?)\};\n", js, re.S)
    assert series, "the shell no longer defines SERIES"
    keys = set(re.findall(r"(\w+)\s*:\s*\[\]", series.group(1)))
    reset = re.search(
        r"(\[[^\]]+\])\.forEach\(function\(name\)\{\s*SERIES\[name\]\.length = 0;", js)
    assert reset, "the mount reset loop changed shape"
    names = set(re.findall(r"'([^']+)'", reset.group(1)))
    assert names <= keys, f"reset names missing from SERIES: {sorted(names - keys)}"


def test_the_shell_never_uses_a_native_dialog():
    js = _read("static_mgmt", "srvd_shell.js")
    for call in ("window.confirm\\s*\\(", "window.alert\\s*\\(",
                 "window.prompt\\s*\\("):
        assert not re.search(call, js), f"native dialog call survived: {call}"
    assert "uiConfirm" in js, "confirm must go through the panel dialog"
    assert "appToast" in js, "toast must go through the panel toast"
    assert "function confirm(" in js and "function toast(" in js


def test_the_feature_scripts_load_in_one_known_order():
    panel = _read("panel.py")
    scripts = re.findall(r"/static/([\w.]+\.js)", panel)
    order = []
    for name in scripts:
        if name not in order:
            order.append(name)
    expected = ["management.js", "srvd_shell.js", "srvd_cpu.js",
                "srvd_mem.js", "srvd_net.js"]
    assert order[:len(expected)] == expected, (
        f"a feature script moved: {order[:len(expected)]}")
    for name in expected[1:]:
        assert f'"{name}": "application/javascript"' in panel, name


def test_the_feature_stylesheets_load_before_their_scripts():
    panel = _read("panel.py")
    sheets = re.findall(r"/static/([\w.]+\.css)", panel)
    order = []
    for name in sheets:
        if name not in order:
            order.append(name)
    expected = ["dash.css", "srvd_shell.css", "srvd_cpu.css",
                "srvd_mem.css", "srvd_net.css"]
    assert order[:len(expected)] == expected, order[:len(expected)]
    for name in expected[1:]:
        assert f'"{name}": "text/css"' in panel, name


def test_the_graph_canvas_has_a_stable_id():
    js = _read("static_mgmt", "srvd_shell.js")
    assert 'id="srv-detail-graph"' in js, "the canvas id moved"
    assert "srvd-graph-canvas" in js
    assert "srv-detail-graph" in js.split("function drawGraph", 1)[1]
    assert "clearInterval(timer)" in js, "the poll must be cleared on teardown"


def test_every_shell_token_exists_in_dash_css_and_in_dark_mode():
    dash = _strip_comments(_read("static_mgmt", "dash.css"))
    shell = _strip_comments(_read("static_mgmt", "srvd_shell.css"))
    defined = set(re.findall(r"^\s*(--[a-z0-9-]+)\s*:", dash, re.M))
    used = set(re.findall(r"var\(\s*(--[a-z0-9-]+)", shell))
    missing = sorted(used - defined)
    assert not missing, f"these tokens are undefined: {missing}"
    dark = _block(dash, '[data-theme="dark"]')
    unthemed = sorted(used - dark - THEME_EXEMPT)
    assert not unthemed, f"no dark counterpart for: {unthemed}"


def test_the_shell_stylesheet_is_token_only():
    shell = _strip_comments(_read("static_mgmt", "srvd_shell.css"))
    literals = sorted(set(re.findall(r"#[0-9a-fA-F]{3,8}\b", shell)))
    assert not literals, f"literal colours cannot follow the theme: {literals}"
    found = [colour for colour in BANNED_COLOURS if colour in shell.lower()]
    assert not found, f"hardcoded status colours are back: {found}"


def test_the_shell_reuses_the_disk_visual_language():
    dash = _strip_comments(_read("static_mgmt", "dash.css"))
    shell = _strip_comments(_read("static_mgmt", "srvd_shell.css"))
    js = _read("static_mgmt", "srvd_shell.js")
    for cls in SHARED_CLASSES:
        assert f".{cls}" in dash, f"the shared class .{cls} is not in dash.css"
    for cls in SHELL_CLASSES:
        assert f".{cls}" in shell, f"the feature views need .{cls} in the shell"
    for text in ("fb-menu srvd-menu", "fb-props-modal", "srvd-props-modal",
                 "fb-props-row", "fb-props-table", "app-modal-overlay"):
        assert text in js, f"the shell stopped reusing {text}"


def test_the_menu_is_reachable_from_the_keyboard():
    js = _read("static_mgmt", "srvd_shell.js")
    mgmt = _read("static_mgmt", "management.js")
    for text in ("ArrowDown", "ArrowUp", "Home", "End"):
        assert text in js, f"the shell menu has no {text} handling"
    for text in ("ArrowDown", "ArrowUp"):
        assert text in mgmt, f"the disk menu has no {text} handling"
    assert "menuOpen" in js and "propsOpen" in js


def test_escape_closes_the_detail_window():
    mgmt = _read("static_mgmt", "management.js")
    m = re.search(r"function detailEscape\(e\)\{(.*?)\n\}", mgmt, re.S)
    assert m, "the one Escape handler is gone"
    body = m.group(1)
    assert "closeServerDetail()" in body, "Escape must close the window"
    assert "closeFbProps(true)" in body and "SrvDetail.propsOpen()" in body
    assert "fbCloseMenu(true)" in body and "SrvDetail.menuOpen()" in body


def test_the_mount_dispatch_and_unmount_calls_are_unchanged():
    mgmt = _read("static_mgmt", "management.js")
    for call in ("if(window.SrvDetail) SrvDetail.mount(kind);",
                 "if(window.SrvDetail&&SrvDetail.dispatch(_srvDetailKind)) return;",
                 "if(window.SrvDetail) SrvDetail.unmount();"):
        assert call in mgmt, f"the contract call was rewritten: {call}"
    assert "function refreshServerDetail()" in mgmt
    assert "SrvDetail.refresh()" in mgmt, (
        "refresh must repaint the body without rebuilding the graph")


def test_the_pinned_file_browser_names_survive():
    mgmt = _read("static_mgmt", "management.js")
    for name in ("openServerDetail", "loadServerDetail", "closeServerDetail",
                 "refreshServerDetail", "browseDir", "fbOpenMenu", "fbShowProps",
                 "closeFbProps", "fbPaste", "fbRename", "fbDelete", "fbCanCut",
                 "fbMkdir"):
        assert f"function {name}(" in mgmt, name
    for name in ("_fbClip", ".fb-menu", ".fb-menu-item", ".fb-props-row",
                 ".fb-props-table"):
        assert name in mgmt or name in _read("static_mgmt", "dash.css"), name


def test_the_properties_drawer_can_scroll_and_copy():
    css = _strip_comments(_read("static_mgmt", "srvd_shell.css"))
    js = _read("static_mgmt", "srvd_shell.js")
    mgmt = _read("static_mgmt", "management.js")
    assert re.search(r"\.srvd-props-modal\s*\{[^}]*max-height", css), (
        "a long drawer must not run past the viewport")
    assert re.search(r"\.srvd-props-modal > \.fb-props-body\s*\{[^}]*overflow:auto",
                     css), "the drawer body must own the scroll"
    assert "opts.sub" in js, "propsHtml must support a subtitle"
    assert "data-copy" in js and "copyVal" in js
    assert "data-copy" in mgmt and "srvd-props-val" in mgmt
    assert "srvd-section-title" in mgmt, "the drawer needs section dividers"


def test_the_table_wrapper_does_not_break_the_sticky_header():
    css = _strip_comments(_read("static_mgmt", "srvd_shell.css"))
    m = re.search(r"\.srvd-table-wrap\s*\{([^}]*)\}", css)
    assert m, "the table wrapper rule is gone"
    body = m.group(1)
    assert "overflow" not in body, (
        "a scroll container here would steal the sticky header from the modal")


def test_motion_is_reduced_when_the_visitor_asks_for_it():
    css = _strip_comments(_read("static_mgmt", "srvd_shell.css"))
    assert "prefers-reduced-motion: reduce" in css
    block = css.split("prefers-reduced-motion: reduce", 1)[1]
    assert "transition:none" in block, "the shell still animates"
