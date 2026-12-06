"""Static checks for the live telemetry websockets in the dashboard.

No browser and no database. The socket wiring only exists in the JavaScript, so
these assertions read management.js one function at a time, the way the other
static suites do. The backend contract (envelopes, close codes) is pinned by
tests/test_stats_ws.py; this file pins the browser half: URLs, dispatch, the
shared renderers, the reconnect policy and the HTTP fallback.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _js():
    with open(os.path.join(ROOT, "static_mgmt", "management.js"),
              encoding="utf-8") as fh:
        return fh.read()


def _fn(js, name):
    """The body of one top level function, up to the next declaration."""
    start = js.index("function " + name + "(")
    match = re.search(r"\n(?:async )?function ", js[start + 1:])
    end = start + 1 + match.start() if match else len(js)
    return js[start:end]


def _num(js, name):
    match = re.search(r"\bconst %s\s*=\s*(\d+)\s*;" % name, js)
    assert match, name
    return int(match.group(1))


def test_both_socket_urls_carry_base_and_the_page_scheme():
    js = _js()
    url = _fn(js, "statsUrl")
    # wss on an https page, ws otherwise, exactly like the terminal does it.
    assert re.search(r"location\.protocol\s*===\s*'https:'\s*\?\s*'wss'\s*:\s*'ws'",
                     url)
    assert "location.host" in url
    # BASE is the panel prefix. The server strips it, so the browser must add
    # it or the socket is routed as an unknown path.
    assert re.search(r"BASE\s*\+\s*path", url)

    local = _fn(js, "connectLocalStats")
    assert re.search(r"statsUrl\('/ws/system/stats'\)", local)
    remote = _fn(js, "connectRemoteStats")
    assert re.search(
        r"statsUrl\('/ws/merge-stats\?server='\s*\+\s*encodeURIComponent\(id\)\)",
        remote)


def test_a_frame_is_rendered_by_its_envelope_type():
    js = _js()
    pairs = (
        ("connectLocalStats", "applyServerStatic", "applyLocalStats"),
        ("connectRemoteStats", "applyRemoteStatic", "applyRemoteStats"),
    )
    for name, static_call, stats_call in pairs:
        body = _fn(js, name)
        assert re.search(r"msg\.type\s*===\s*'static'", body), name
        assert re.search(r"msg\.type\s*===\s*'stats'", body), name
        assert re.search(static_call + r"\([^)]*msg\.data\s*\)", body), name
        assert re.search(stats_call + r"\(\s*msg\.data\s*\)", body), name
    # The remote static frame names the server it describes, so a late frame
    # from a previous server is dropped by the renderer too.
    assert re.search(r"applyRemoteStatic\(\s*id\s*,\s*msg\.data\s*\)",
                     _fn(js, "connectRemoteStats"))


def test_one_renderer_serves_both_the_socket_and_the_http_fallback():
    js = _js()
    pairs = (
        ("applyLocalStats", "pollServerStats"),
        ("applyServerStatic", "loadServerStatic"),
        ("applyRemoteStats", "pollRemoteStats"),
        ("applyRemoteStatic", "loadRemoteStatic"),
    )
    for render, http_path in pairs:
        assert js.count("function %s(" % render) == 1, render
        assert render + "(" in _fn(js, http_path), http_path

    assert "m-cpu-now" in _fn(js, "applyLocalStats")
    assert "r-cpu-now" in _fn(js, "applyRemoteStats")
    assert "renderDeviceInfo(d)" in _fn(js, "applyServerStatic")
    assert "renderDeviceInfo(d,{fanControl:remoteHasMetric(id)})" in \
        _fn(js, "applyRemoteStatic")


def test_the_retry_backoff_is_capped_at_fifteen_seconds():
    js = _js()
    match = re.search(r"const STATS_BACKOFF\s*=\s*\[([^\]]*)\]", js)
    assert match
    delays = [int(part) for part in re.findall(r"\d+", match.group(1))]
    assert delays == [1000, 2000, 4000, 8000, 15000]
    assert max(delays) == 15000

    lost = _fn(js, "statsLost")
    assert re.search(r"statsRetry\(st\s*,\s*STATS_BACKOFF\[", lost)
    # The index is clamped, so a long outage cannot walk past the last entry.
    assert re.search(
        r"Math\.min\(st\.attempt-1\s*,\s*STATS_BACKOFF\.length-1\)", lost)
    # The slow probe used once the fallback is running is the only longer wait.
    assert _num(js, "STATS_PROBE_MS") == 30000


def test_a_silent_socket_is_closed_and_lost():
    js = _js()
    assert _num(js, "STATS_WATCHDOG_MS") == 6000
    arm = _fn(js, "statsArmWatchdog")
    assert "setTimeout(" in arm
    assert re.search(r"ws\.close\(\)", arm)
    assert re.search(r"statsLost\(st\s*,\s*\{code:0\}\)", arm)
    # Every accepted frame pushes the deadline out, so a live stream never
    # trips the watchdog and a silent one always does.
    frame = _fn(js, "statsHandleFrame")
    assert re.search(r"statsArmWatchdog\(st\s*,\s*ws\)", frame)
    assert re.search(r"st\.attempt=0", frame)
    for name in ("connectLocalStats", "connectRemoteStats"):
        assert re.search(r"statsArmWatchdog\(st\s*,\s*ws\)", _fn(js, name)), name


def test_a_replaced_socket_cannot_open_a_second_stream():
    js = _js()
    closed = _fn(js, "statsSocketClosed")
    assert re.search(
        r"function statsSocketClosed\(st,ws,ev\)\{\s*if\(st\.ws!==ws\) return;",
        closed)
    frame = _fn(js, "statsHandleFrame")
    assert re.search(
        r"function statsHandleFrame\(st,ws,ev,onFrame\)\{\s*if\(st\.ws!==ws\) return;",
        frame)
    close = _fn(js, "statsCloseSocket")
    # Detach first: a deliberate close must not be read as a lost connection.
    assert close.index("st.ws=null") < close.index("ws.close()")
    assert re.search(r"clearTimeout\(st\.retry\)", close)
    assert re.search(r"clearTimeout\(st\.watchdog\)", close)
    for name in ("connectLocalStats", "connectRemoteStats"):
        body = _fn(js, name)
        assert re.search(
            r"ws\.onclose\s*=\s*function\(ev\)\s*\{\s*statsSocketClosed\(st,ws,ev\);",
            body), name


def test_stopping_a_view_closes_its_socket_and_timers():
    js = _js()
    stop_local = _fn(js, "stopServerPolling")
    assert "statsStop(_localStream)" in stop_local
    assert "stopRemotePolling()" in stop_local
    assert re.search(r"clearInterval\(serverListTimer\)", stop_local)

    stop_remote = _fn(js, "stopRemotePolling")
    assert "statsStop(_remoteStream)" in stop_remote
    assert re.search(r"clearInterval\(remotePollTimer\)", stop_remote)

    stop = _fn(js, "statsStop")
    assert "statsCloseSocket(st)" in stop
    assert re.search(r"st\.attempt=0", stop)

    # A down server must not leave a socket, a retry timer or a poll loop.
    assert "stopRemotePolling()" in _fn(js, "showRemoteDown")

    # Switching views closes the old stream before the new one is opened.
    switch = _fn(js, "selectServer")
    assert switch.index("stopServerPolling()") < switch.index("startServerPolling()")


def test_the_primary_path_uses_the_socket_not_polling():
    js = _js()
    start_local = _fn(js, "startServerPolling")
    assert "connectLocalStats()" in start_local
    for gone in ("setInterval(pollServerStats", "setInterval(loadServerStatic",
                 "loadServerStatic(", "serverStaticTimer"):
        assert gone not in start_local, gone

    start_remote = _fn(js, "startRemotePolling")
    assert re.search(r"connectRemoteStats\(id\)", start_remote)
    for gone in ("setInterval(pollRemoteStats", "setInterval(loadRemoteStatic",
                 "loadRemoteStatic(", "pollRemoteStats("):
        assert gone not in start_remote, gone

    # The old 15s static clock is gone from both views, and the socket's static
    # frame replaces it.
    assert "setInterval(loadServerStatic" not in js
    assert "setInterval(loadRemoteStatic" not in js
    assert "serverStaticTimer" not in js
    assert "remoteStaticTimer" not in js

    # The pollers survive only inside the HTTP fallback.
    assert "setInterval(pollServerStats,1500)" in _fn(js, "startLocalHTTPFallback")
    assert "setInterval(pollRemoteStats,1500)" in _fn(js, "startRemoteHTTPFallback")


def test_a_refused_socket_stops_and_asks_http_once():
    js = _js()
    lost = _fn(js, "statsLost")
    at = lost.index("ev.code===1008")
    # Everything up to the first retry counter update belongs to the refusal.
    branch = lost[at:lost.index("st.attempt++", at)]
    assert re.search(r"\breturn;", branch)
    assert "statsRetry" not in branch
    assert "st.onRefused()" in branch

    local = _fn(js, "localStatsRefused")
    assert "pollServerStats()" in local
    assert "connectLocalStats" not in local
    assert "setInterval" not in local

    remote = _fn(js, "remoteStatsRefused")
    assert "pollRemoteStats()" in remote
    assert re.search(r"_remoteStream\.denied\s*=\s*true", remote)
    # The server-list tick must not reopen a refused stream on its own, so the
    # stop waits for a deliberate switch or the Refresh button.
    assert re.search(r"st\.denied", _fn(js, "connectRemoteStats"))
    assert re.search(r"_remoteStream\.denied", _fn(js, "startRemotePolling"))
    assert re.search(r"_remoteStream\.denied\s*=\s*false", _fn(js, "selectServer"))
    refresh = _fn(js, "refreshRemoteServer")
    assert re.search(r"_remoteStream\.denied\s*=\s*false", refresh)
    assert "connectRemoteStats(_srvActive)" in refresh


def test_six_failed_attempts_start_the_http_fallback():
    js = _js()
    assert _num(js, "STATS_FALLBACK_AFTER") == 6
    lost = _fn(js, "statsLost")
    assert re.search(r"st\.attempt\+\+", lost)
    assert re.search(r"st\.attempt>=STATS_FALLBACK_AFTER", lost)
    assert "st.startHTTP()" in lost
    assert re.search(r"statsRetry\(st\s*,\s*STATS_PROBE_MS\)", lost)

    assert "st.startHTTP=startLocalHTTPFallback" in _fn(js, "connectLocalStats")
    assert "st.startHTTP=startRemoteHTTPFallback" in _fn(js, "connectRemoteStats")
    # The first working frame turns the fallback off again.
    assert "stopLocalHTTPFallback()" in _fn(js, "connectLocalStats")
    assert "stopRemoteHTTPFallback()" in _fn(js, "connectRemoteStats")


def test_a_returning_tab_reconnects_at_once():
    js = _js()
    at = js.index("document.addEventListener('visibilitychange'")
    block = js[at:js.index("function startLocalHTTPFallback()", at)]
    assert "document.hidden" in block
    assert "connectLocalStats" in block
    assert "connectRemoteStats(_srvActive)" in block

    wake_at = js.index("function statsWake(")
    wake = js[wake_at:js.index("document.addEventListener('visibilitychange'", wake_at)]
    assert "WebSocket.CONNECTING" in wake
    assert "WebSocket.OPEN" in wake
    assert re.search(r"clearTimeout\(st\.retry\)", wake)
    assert re.search(r"\bopen\(\)", wake)


def test_a_filtered_remote_payload_never_throws():
    js = _js()
    render = _fn(js, "applyRemoteStats")
    for guard in (
        r"d\.cpu_percent!=null",
        r"d\.ram&&d\.ram\.percent!=null",
        r"if\(d\.net\)",
        r"d\.disk&&d\.disk\.percent!=null",
        r"d\.load&&d\.load\['1'\]!=null",
    ):
        assert re.search(guard, render), guard
    # Swap is only sent with the memory scope and can be missing inside it.
    assert re.search(r"d\.swap&&d\.swap\.total", render)

    # The remote static frame names its server and keeps the focus guards.
    static = _fn(js, "applyRemoteStatic")
    assert re.search(r"_srvActive!==id", static)
    assert "grid.contains(active)" in static
    assert "remoteStaticLoaded=true" in static

    # Same focus guard and loaded flag on the local renderer.
    local_static = _fn(js, "applyServerStatic")
    assert "grid.contains(active)" in local_static
    assert "serverStaticLoaded=true" in local_static
