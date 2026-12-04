"""What each role actually sees when the page renders.

Hiding a control is a courtesy, not a boundary (the matrix test covers the
boundary). These assert the courtesy is applied correctly: staff must not be
shown admin machinery, and must be shown their own account.
"""
from pathlib import Path

import pytest

import panel
import panel_users as pu
from fastapi.testclient import TestClient

STAFF = "pytest_render_user"
PASSWORD = "R3nder!Pass"
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def client():
    with TestClient(panel.app, client=("127.0.0.1", 51010)) as c:
        yield c


def _page_as(client, username):
    client.cookies.clear()
    client.cookies.set("session", panel._create_session_token(username))
    r = client.get("/dashboard")
    assert r.status_code == 200, r.status_code
    return r.text


def test_admin_sees_every_config_card(client):
    page = _page_as(client, "admin")
    for key in ("users", "server", "service", "database", "proxy"):
        assert f'data-cfgnav="{key}"' in page, key
    assert 'data-cfgnav="account"' not in page


def test_staff_sees_only_their_account_card_by_default(client, conn):
    pu.delete_user(conn, STAFF)
    pu.create_user(conn, STAFF, PASSWORD, {}, "admin")
    panel._forget_user_epoch(STAFF)
    try:
        page = _page_as(client, STAFF)
        assert 'data-cfgnav="account"' in page
        for key in ("users", "server", "database", "proxy", "service"):
            assert f'data-cfgnav="{key}"' not in page, key
        # The admin machinery must not be in the document at all, not merely
        # hidden: markup that is present can be un-hidden from the console.
        assert "Add a user" not in page
        assert "nu-grants" not in page
    finally:
        pu.delete_user(conn, STAFF)


def test_staff_config_cards_follow_their_grants(client, conn):
    pu.delete_user(conn, STAFF)
    pu.create_user(conn, STAFF, PASSWORD,
                   {"db_read": True, "svc_status": True}, "admin")
    panel._forget_user_epoch(STAFF)
    try:
        page = _page_as(client, STAFF)
        assert 'data-cfgnav="account"' in page
        assert 'data-cfgnav="database"' in page
        assert 'data-cfgnav="service"' in page
        assert 'data-cfgnav="users"' not in page
        assert 'data-cfgnav="proxy"' not in page
    finally:
        pu.delete_user(conn, STAFF)


def test_the_nav_attribute_this_suite_asserts_on_is_real(client):
    """Guards the two tests below from passing vacuously if the markup
    changes: they look for data-nav, so data-nav has to exist."""
    page = _page_as(client, "admin")
    for key in ("server", "config", "terminal", "logs"):
        assert f'data-nav="{key}"' in page, key


def test_logs_and_terminal_tabs_are_absent_without_the_grant(client, conn):
    pu.delete_user(conn, STAFF)
    pu.create_user(conn, STAFF, PASSWORD, {"db_read": True}, "admin")
    panel._forget_user_epoch(STAFF)
    try:
        page = _page_as(client, STAFF)
        assert 'data-nav="logs"' not in page
        assert 'data-nav="terminal"' not in page
        assert 'data-nav="config"' in page
    finally:
        pu.delete_user(conn, STAFF)


def test_logs_tab_appears_once_the_grant_is_given(client, conn):
    pu.delete_user(conn, STAFF)
    pu.create_user(conn, STAFF, PASSWORD, {"logs_access": True}, "admin")
    panel._forget_user_epoch(STAFF)
    try:
        page = _page_as(client, STAFF)
        assert 'data-nav="logs"' in page
    finally:
        pu.delete_user(conn, STAFF)


def test_the_client_perms_blob_carries_every_grant(client):
    page = _page_as(client, "admin")
    for key in pu.GRANT_KEYS:
        assert f'"{key}"' in page, f"{key} missing from window.MGMT_PERMS"


def test_no_em_dash_reaches_the_rendered_page(client):
    page = _page_as(client, "admin")
    for bad in ("—", "–", "&mdash;", "&ndash;"):
        assert bad not in page, f"{bad!r} found in the rendered dashboard"


# ---------------------------------------------------------------- proxy form
def test_the_proxy_form_offers_every_incoming_scheme(client):
    page = _page_as(client, "admin")
    for value in ("http", "https", "tcp", "udp"):
        assert f'name="px-listen" value="{value}"' in page, value


def test_the_proxy_form_always_asks_for_a_listen_port(client):
    """Every incoming scheme asks for a port. Stream hosts always needed one;
    a web host gets the same field, with the scheme default when it is empty."""
    page = _page_as(client, "admin")
    assert 'id="px-listen-port"' in page
    assert 'id="px-listen-port-row" hidden' not in page


def test_the_proxy_form_carries_every_flag_the_renderer_knows(client):
    """The form and nginx_proxy have to agree on the field names, or a toggle
    silently does nothing. Reading the list from the module makes drift a
    failure rather than a surprise."""
    import nginx_proxy
    page = _page_as(client, "admin")
    for flag in nginx_proxy.TLS_FLAGS + nginx_proxy.BEHAVIOUR_FLAGS:
        assert f'data-px="{flag}"' in page, flag


def test_the_proxy_form_does_not_ask_for_a_certificate(client):
    """The certificate pickers are gone, but the HTTPS toggles stay."""
    page = _page_as(client, "admin")
    for el in ("px-cert-pick", "px-cert-path", "px-key-pick", "px-key-path"):
        assert f'id="{el}"' not in page, el
    for flag in ("force_ssl", "http2", "hsts", "hsts_subdomains"):
        assert f'data-px="{flag}"' in page, flag


def test_the_apps_own_assets_always_revalidate(client):
    """The app's js and css are served with no-cache. A cached copy from before
    a release silently pairs with new markup, and that pairing once made the
    Add proxy host button do nothing."""
    for fname in ("management.js", "dash.css"):
        r = client.get(f"/static/{fname}")
        assert r.status_code == 200, fname
        assert r.headers.get("cache-control") == "no-cache", fname


def test_the_proxy_form_has_somewhere_to_put_custom_locations(client):
    page = _page_as(client, "admin")
    assert 'id="px-locations"' in page
    assert 'id="px-add-location"' in page


def test_firewall_settings_are_absent_without_the_grant(client, conn):
    pu.delete_user(conn, STAFF)
    pu.create_user(conn, STAFF, PASSWORD, {"net_proxy": True}, "admin")
    panel._forget_user_epoch(STAFF)
    try:
        page = _page_as(client, STAFF)
        assert 'data-cfgsub="proxy"' in page, "the proxy page itself should be there"
        assert 'id="px-fw-in"' not in page, \
            "firewall settings must not render without firewall_manage"
    finally:
        pu.delete_user(conn, STAFF)


def test_firewall_settings_appear_with_the_grant(client, conn):
    pu.delete_user(conn, STAFF)
    pu.create_user(conn, STAFF, PASSWORD,
                   {"net_proxy": True, "firewall_manage": True}, "admin")
    panel._forget_user_epoch(STAFF)
    try:
        page = _page_as(client, STAFF)
        for el in ("px-fw-in", "px-fw-out", "px-fw-blocks", "px-fw-port"):
            assert f'id="{el}"' in page, el
    finally:
        pu.delete_user(conn, STAFF)


def test_the_proxy_page_is_absent_without_net_proxy(client, conn):
    """The firewall used to be a card inside the proxy page, so this grant on its
    own led to a Config with nothing in it. It has its own page now: no proxy,
    but the firewall the grant names is there."""
    pu.delete_user(conn, STAFF)
    pu.create_user(conn, STAFF, PASSWORD, {"firewall_manage": True}, "admin")
    panel._forget_user_epoch(STAFF)
    try:
        page = _page_as(client, STAFF)
        assert 'data-cfgsub="proxy"' not in page
        assert 'id="proxy-list"' not in page
        assert 'data-cfgsub="firewall"' in page
        assert 'id="px-fw-in"' in page
    finally:
        pu.delete_user(conn, STAFF)


# ---------------------------------------------------------------- device card
def test_the_device_card_is_grouped_for_reading(client):
    """The section used to be one flat key/value grid. It now has an identity
    header and three panels, so the facts keep their context instead of all
    competing for attention. This pins the structure the renderer targets."""
    page = _page_as(client, "admin")
    assert 'class="device-card-head"' in page
    assert "Hardware, network and runtime at a glance." in page
    assert 'class="device-grid" id="device-grid"' in page
    assert "Live hardware" in page

    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    assert "function renderDeviceInfo(d,opts)" in js
    assert "function devIp(" in js
    assert "grid.innerHTML=renderDeviceInfo(d)" in js
    assert "data-copy" in js
    assert "dev-item" not in js
    assert "dev-val" not in js
    start = js.index("function renderDeviceInfo(d,opts)")
    end = js.index("async function loadServerStatic", start)
    block = js[start:end]
    for text in ("Hardware", "Network", "System", "Processor", "Memory",
                 "Temperature", "Battery", "Cores", "Max clock",
                 "Private", "Public", "OS detail", "Kernel", "Process"):
        assert text in block, text
    for cls in ("dev-hero", "dev-groups", "dev-group", "dev-details"):
        assert cls in block, cls
    for helper in ("devFact(", "devIp("):
        assert helper in block, helper
    assert 'class="dev-fact' in js
    assert 'class="dev-ip' in js

    css = (ROOT / "static_mgmt" / "dash.css").read_text(encoding="utf-8")
    for cls in (".device-card-head", ".dev-hero", ".dev-groups",
                ".dev-group", ".dev-details", ".dev-fact", ".dev-ip",
                ".dev-fact.cores", ".dev-fact.clock"):
        assert cls in css, cls
    core_rule_start = css.index(".dev-fact.cores .dev-fact-value")
    core_rule = css[core_rule_start:css.index("}", core_rule_start)]
    assert "font-weight:600" not in core_rule
    assert "font-weight:400" in core_rule


def test_the_live_network_metric_never_moves_its_chart(client):
    """The Server network card updates every second. Its rate string must not
    wrap the header or make the whole card jump when a value gets longer, and
    the clickable hover treatment must not translate the card under the
    pointer."""
    page = _page_as(client, "admin")
    assert 'class="metric-head net-head"' in page
    assert 'class="metric-now net-now" id="m-net-now"' in page
    assert '<span>&darr;0B/s</span><span>&uarr;0B/s</span>' in page

    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    assert "function compactRate(" in js
    assert "compactRate(d.net.rate_in_h)" in js
    assert "netNow.classList.add('net-now')" in js
    assert "netHead.classList.add('net-head')" in js
    assert "netNow.innerHTML=" in js
    assert "netNow.title=" in js
    assert "canvas.clientHeight||70" in js
    assert "canvas.height!==ph" in js
    assert "setTransform(dpr,0,0,dpr,0,0)" in js

    css = (ROOT / "static_mgmt" / "dash.css").read_text(encoding="utf-8")
    for text in (".metric-head.net-head", ".metric-now.net-now",
                 "min-height:30px", "min-height:44px", "height:70px",
                 "white-space:nowrap", "font-variant-numeric:tabular-nums",
                 "text-overflow:ellipsis"):
        assert text in css, text
    start = css.index(".metric-clickable:hover {")
    hover_rule = css[start:css.index("}", start)]
    assert "transform" not in hover_rule


def test_the_network_detail_has_live_per_socket_rates():
    """The overview card shows interface totals; the detail adds a direction for
    each established socket. These names tie the JS renderer to the backend
    fields and to the one-second sampler it relies on."""
    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    start = js.index("function netConnKey(")
    end = js.index("/* A long name must not eat the extension.", start)
    block = js[start:end]
    for text in ("rate_in", "rate_out", "bytes_in", "bytes_out",
                 "Established only", "sampled every second", "sampling…",
                 "?established=1", "setNetEstablishedOnly", "staleCounters",
                 "pre-update process", "sudo systemctl restart argus-management",
                 "netConnKey", "netOrderedConnections", "_netOrder", "_netRows",
                 "paintNetRow", "dataset.netKey", "buildNetDetailView",
                 "new connections are added at the bottom", "net-alerts",
                 "netAssignKeys", "NET_CLOSED_HOLD_MS", "_netClosed",
                 "netAnchorCapture", "netAnchorRestore", "applyNetFilter",
                 "toggleNetPause", "aria-pressed", "Closed sockets stay in place"):
        assert text in block, text
    assert "hasOwnProperty.call(c,'bytes_in')" in block
    assert "Live every 2s" not in block
    assert "net-live" not in block
    assert "_netSamplingKeys" not in block
    assert "samplingHead" not in block
    assert "promoted" not in block
    assert "function renderNetDetail(silent)" in js
    assert "renderNetDetail(true)" in js
    assert "stopNetDetailPoll()" in js
    assert "setInterval(" in js
    assert "function fmtRate(" in js
    poll_start = js.index("function startNetDetailPoll")
    poll_block = js[poll_start:js.index("function stopNetDetailPoll", poll_start)]
    assert "},1000);" in poll_block
    assert "},2000);" not in poll_block

    css = (ROOT / "static_mgmt" / "dash.css").read_text(encoding="utf-8")
    for cls in (".net-tools", ".net-filter", ".net-intro",
                ".net-warn", ".net-warn code", ".net-legend", ".net-rate",
                ".net-tools-left", ".net-tools-right", ".net-search",
                ".net-pause", ".net-newchip", ".net-newtag",
                ".net-row-new", ".net-row-closed", ".net-row-fade"):
        assert cls in css, cls
    assert "font-variant-numeric:tabular-nums" in css
    assert "overflow-anchor:none" in css
    assert ".net-sampling-sep" not in css
    assert ".net-live" not in css


def test_file_browser_actions_are_in_a_right_click_menu():
    """The row keeps only its name, size and format. Copy, paste, cut,
    download, rename, delete and properties all live in one context menu, and
    the server still re-checks every path the menu sends."""
    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    for text in ("fbOnContextMenu", "fbOpenMenu", "fb-menu", "fbPaste",
                 "fbDownload", "fbRename", "fbDelete", "fbShowProps", "fbCanCut",
                 "fbMkdir", "New folder", "/mkdir",
                 "Copy", "Cut", "Paste", "Download folder (.zip)",
                 "Rename", "Delete", "Properties", "disk_manage",
                 "data-deletable", "data-downloadable", "Right-click",
                 "_fbClip"):
        assert text in js, text
    assert "function deleteFile(" not in js, "the old row delete button is gone"
    assert "class=\"fb-dl\"" not in js, "download moved out of the row"

    css = (ROOT / "static_mgmt" / "dash.css").read_text(encoding="utf-8")
    for cls in (".fb-menu", ".fb-menu-item", ".fb-menu-sep", ".fb-clip",
                ".fb-cut", ".fb-hint", ".fb-props-modal", ".fb-props-row"):
        assert cls in css, cls

    sprite = (ROOT / "static_mgmt" / "sprite.html").read_text(encoding="utf-8")
    for icon in ("ic-scissors", "ic-clipboard", "ic-info"):
        assert icon in sprite, icon


def test_the_terminal_has_a_fullscreen_toggle():
    """Fullscreen is an explicit enter/exit control, not F11: the browser
    Fullscreen API is used where available and a fixed-position fallback keeps
    embedded webviews working. Escape exits the fallback."""
    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    for text in ("termToggleFullscreen", "termSyncFullscreenButton",
                 "t-full", "ic-maximize-2", "requestFullscreen",
                 "fullscreenchange", "Exit fullscreen", "term-fs"):
        assert text in js, text
    assert "document.addEventListener('keydown'" in js

    css = (ROOT / "static_mgmt" / "dash.css").read_text(encoding="utf-8")
    for cls in (".term-wrap:fullscreen", ".term-wrap.term-fs",
                "body.term-fs-open", ".term-clear.t-full"):
        assert cls in css, cls
    # The split pane rule outranks :fullscreen and .term-fs, so fullscreen needs
    # its own higher-specificity rules or it stays inside the flex row/column.
    assert ".term-stack.term-split .term-wrap:fullscreen" in css
    assert ".term-stack.term-split .term-wrap.term-fs" in css


def test_the_terminal_has_zoom_resize_layout_and_auto_copy():
    """The terminal screen stays fixed while its contents stretch: zoom,
    independent width and height, aspect presets, horizontal and vertical
    splits, a drag grip, and a copy-on-select path that works on plain HTTP."""
    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    for text in ("management_terminal_view:", "termApplyZoom", "termApplyView",
                 "termSetRatio", "termSetLayout", "termSetExpanded",
                 "termBeginResize", "_copyTermSelection", "termCopySelection",
                 "_lastSelection", "termToggleSelectMode", "coreMouseService",
                 "termEnsureCanvas", "termApplyDisplayBox", "termFillDisplayBox",
                 "termPatchMouseMapping", "t-zoom-in", "t-copy", "t-select",
                 "t-expand", "t-ratio", "data-term-layout",
                 "resize:[tab.term.rows,tab.term.cols]"):
        assert text in js, text
    # The fitted grid is stretched across the whole host, so changing width,
    # height or aspect never leaves a black area beside the terminal.
    assert "const W=host.clientWidth, H=host.clientHeight;" in js

    css = (ROOT / "static_mgmt" / "dash.css").read_text(encoding="utf-8")
    for cls in (".term-canvas", ".term-view-panel", ".term-grip",
                ".term-screen-box", "body.term-expanded",
                "body.mgmt.term-expanded .mgmt-top",
                ".term-stack.term-split-h", ".term-stack.term-split-v",
                ".term-tool"):
        assert cls in css, cls

    page_markup = (ROOT / "panel.py").read_text(encoding="utf-8")
    assert 'id="term-canvas"' in page_markup
    assert 'id="term-grip"' in page_markup


def test_a_single_tab_split_shrinks_the_axis_it_splits():
    """Side by side means less width; stacked means less height. A single tab
    has nothing to split, so the chosen mode only shrinks that one axis."""
    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    start = js.index("function termSetLayout")
    body = js[start:js.index("function termResetView")]
    assert ("layout==='horizontal'" in body
            and "termView.width=72; termView.height=100;" in body)
    assert ("layout==='vertical'" in body
            and "termView.width=100; termView.height=72;" in body)
    # Switching back to single restores both axes.
    assert "termView.width=100; termView.height=100;" in body


def test_manual_reconnect_focuses_only_the_socket_it_replaced():
    """The Reconnect button leaves focus on itself, so typing goes nowhere.
    The replacement socket focuses the terminal once it is really open, and
    auto reconnects never ask for focus."""
    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    reconnect = js[js.index("function termTabReconnect"):
                   js.index("function openRemoteTerminal")]
    assert "tab._focusOnOpen=!!tab.ws;" in reconnect

    opened = js[js.index("ws.onopen=()=>{ if(tab.ws!==ws) return;"):
                 js.index("ws.onmessage=ev=>")]
    assert "if(tab._focusOnOpen)" in opened
    assert "tab.term.focus();" in opened

    auto = js[js.index("function termEnsureConnected"):
              js.index("function termTabConnect")]
    assert "_focusOnOpen" not in auto


def test_the_terminal_grip_is_a_small_corner_handle():
    """The hint bar used to keep the grip clear of text. With it gone, the
    handle has to be small and faint, and still hidden when the view expands."""
    css = (ROOT / "static_mgmt" / "dash.css").read_text(encoding="utf-8")
    line = next(l for l in css.splitlines()
                if l.strip().startswith(".term-grip {"))
    assert "width:10px" in line and "height:10px" in line
    assert "opacity:.35" in line
    assert "body.term-expanded .term-grip" in css
    assert "body.term-fs-open .term-grip" in css


def test_the_network_endpoint_forwards_the_established_filter(client, monkeypatch):
    """The detail view defaults to established sockets; the query has to reach
    System.net_connections or the filter is only cosmetic."""
    import System

    seen = {}

    def fake_connections(established_only=False):
        seen["established_only"] = established_only
        return {"connections": []}

    monkeypatch.setattr(System, "net_connections", fake_connections)
    client.cookies.clear()
    client.cookies.set("session", panel._create_session_token("admin"))
    r = client.get("/api/system/connections?established=1")
    assert r.status_code == 200, r.status_code
    assert seen["established_only"] is True


def test_linked_and_local_telemetry_use_the_same_poll_cadence():
    """A linked server's cards should not be a visibly older sample than its
    own dashboard. Both now poll the shared server-side snapshot every 1.5s."""
    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    assert "setInterval(pollServerStats,1500)" in js
    assert "setInterval(pollRemoteStats,1500)" in js
    assert "setInterval(pollRemoteStats,2000)" not in js


def test_remote_telemetry_paints_every_metric_after_cpu(client):
    """The remote CPU block used to call renderCoreBars() with the local
    function's old signature. The TypeError escaped before memory, network,
    disk and load were painted, which made a connected server look empty.
    The remote chart needs its own container id and the call has to match."""
    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    assert "function renderCoreBars(cores, elementId)" in js
    assert "renderCoreBars(d.cpu_per_core,'r-core-bars')" in js
    assert "renderCoreBars('r-core-bars'" not in js
    start = js.index("async function pollRemoteStats()")
    end = js.index("function fanText(", start)
    block = js[start:end]
    for marker in ("d.ram.percent", "d.net.rate_in", "d.disk.percent",
                   "d.load['1']"):
        assert marker in block, marker


def test_a_linked_panel_with_a_different_version_is_warned_about(client):
    """Versions are compared but never used to block a link. The warning names
    both sides and is shown on the Server page and in Server Configuration."""
    page = _page_as(client, "admin")
    assert 'id="remote-version-warn"' in page
    assert 'id="merge-local-version"' in page

    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    assert "function mergeVersionWarningText(s)" in js
    assert "The client is ${remote}; yours is ${local}. Please match them." in js
    assert "version_mismatch" in js

    css = (ROOT / "static_mgmt" / "dash.css").read_text(encoding="utf-8")
    for cls in (".merge-version-warn", ".remote-version-warn",
                ".save-feedback.warn"):
        assert cls in css, cls


def test_terminal_tabs_and_sockets_are_scoped_and_guarded():
    """One browser key for tabs leaked the previous account's sids after a
    logout/login. A socket superseded by Reconnect or Close must not act on the
    tab, Stay toggled while connecting is sent on open, auto-reconnect resets
    once before the scrollback replay, and closing during CONNECTING still
    kills the shell the server spawned."""
    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    assert "management_terminals:" in js
    assert "function termStoreKey(){ return TERM_STORE_PREFIX+termUserKey(); }" in js
    assert "localStorage.getItem(TERM_STORE_KEY)" not in js
    assert "localStorage.setItem(TERM_STORE_KEY" not in js
    # Every handler of a live socket checks that it still owns the tab.
    assert js.count("if(tab.ws!==ws) return;") >= 3
    assert "_persistDirty" in js
    assert "_needsReset" in js
    assert "_pendingClose" in js
    # Select mode remembers the app's own protocol through xterm's event and
    # keeps the forced NONE out of that memory.
    assert "_mouseSub=core.onProtocolChange" in js
    assert "_forcingNone" in js
    assert "_appMouseProtocol" in js
    assert "term._core.coreMouseService" in js


def test_the_server_rail_is_hidden_until_another_server_exists(client):
    """A one-item rail is a header for a list that should not be there. With
    only this server, the rail is not rendered at all; Config still has the add
    form for admins."""
    page = _page_as(client, "admin")
    assert 'id="srv-rail" hidden' in page
    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    assert "railWrap.hidden=!_srvList.length" in js
    assert "Add another panel in Config, Server Configuration." not in js


def test_a_missing_remote_version_is_not_the_mismatch_banner(client):
    """Only two reported versions can be compared. The old banner fired for a
    healthy link whose reply merely omitted the version field."""
    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    assert "did not report its Argus Management version" not in js
    assert "if(!remote||!local) return '';" in js
    assert "if(s.version_mismatch!==undefined) return s.version_mismatch" in js
    assert "const split=v=>{const parts=String(v).split('+',2)" in js
    assert "The client is ${remote}; yours is ${local}. Please match them." in js


def test_confirmations_use_the_panels_own_dialog(client):
    """No call site may fall back to the browser's blocking confirm/alert/
    prompt. Every one goes through the shared app dialog."""
    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    assert "window.confirm" not in js
    assert "window.alert" not in js
    assert "window.prompt" not in js
    assert "function _appDialogOpen(opts)" in js
    assert "id=\\\"app-dialog\\\"" in js or "id='app-dialog'" in js
    assert "uiPrompt('Replace the private key'" in js
    assert "r.status===502&&d.can_force" in js
    assert "?force=1" in js
    assert 'class="merge-locked"' in js
    assert 'Only that panel can remove the link.' in js
    css = (ROOT / "static_mgmt" / "dash.css").read_text(encoding="utf-8")
    for cls in (".app-dialog", ".app-dialog-mark", ".app-dialog-copy"):
        assert cls in css, cls


def test_custom_locations_read_as_routes_not_settings_boxes(client):
    """The location editor is a route: incoming path, connector, destination,
    then the options that belong to that route only."""
    js = (ROOT / "static_mgmt" / "management.js").read_text(encoding="utf-8")
    for marker in ("px-location-flow", "px-location-step",
                   "px-location-toggle-grid", "function pxSyncLocation(row)",
                   "pxRenumberLocations"):
        assert marker in js, marker
    css = (ROOT / "static_mgmt" / "dash.css").read_text(encoding="utf-8")
    for cls in (".px-location-flow", ".px-location-step",
                ".px-location-connector", ".px-location-toggle"):
        assert cls in css, cls
