"""Server-pushed telemetry for the dashboard and linked servers.

The HTTP stats routes stay for compatibility, but the live views use websockets.
These tests pin the envelope contract, the linked-scope filter, the absence of
management log rows, and the access refusals. The hardware sampler is patched so
the result does not depend on the host load.
"""
import asyncio
import json
import threading
import time

import pytest
import websockets
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import panel

STATS = {
    "ts": 123.0,
    "uptime_seconds": 456,
    "cpu_percent": 12.5,
    "cpu_per_core": [10.0, 15.0],
    "processes": 100,
    "power": {"watts": 20},
    "load": [0.1, 0.2, 0.3],
    "ram": {"percent": 40},
    "swap": {"percent": 1},
    "net": {"rate_in": 5, "rate_out": 2},
    "disk": {"percent": 30},
}
STATIC = {"hostname": "pytest-ws", "os": "Linux"}


@pytest.fixture(scope="module")
def client(db):
    with TestClient(panel.app, client=("127.0.0.1", 51065)) as c:
        yield c
    panel._STATS_WS._latest = None


@pytest.fixture(autouse=True)
def fresh_broadcaster():
    panel._STATS_WS._latest = None
    yield
    panel._STATS_WS._latest = None


def _as(client, name="alice"):
    client.cookies.clear()
    client.cookies.set("session", panel._create_session_token(name))


def _patched_hardware(monkeypatch):
    monkeypatch.setattr(panel.System, "live_stats", lambda: dict(STATS))
    monkeypatch.setattr(panel.System, "static_info", lambda: dict(STATIC))


def _next_json(ws, timeout=5.0):
    box = {}

    def run():
        try:
            box["frame"] = ws.receive_json()
        except BaseException as e:  # noqa: BLE001 - re-raised on the test thread
            box["error"] = e

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        pytest.fail("timed out waiting for a websocket frame", pytrace=False)
    if "error" in box:
        raise box["error"]
    return box["frame"]


def _wait_for(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while not predicate() and time.monotonic() < deadline:
        time.sleep(0.01)
    return predicate()


def _verify_as(monkeypatch, claims):
    async def identity():
        return {"key": "local-key", "server_uid": "local-uid"}

    monkeypatch.setattr(panel, "_merge_local_identity", identity)
    monkeypatch.setattr(
        panel.merge_servers, "verify_incoming",
        lambda *args, **kwargs: (dict(claims), None))


def _management_log_count(db):
    conn = db.get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM management_log")
        count = cur.fetchone()[0]
        cur.close()
        return count
    finally:
        db.release_connection(conn)


def test_local_stats_needs_a_session(client):
    client.cookies.clear()
    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect("/ws/system/stats") as ws:
            ws.receive_text()
    assert exc.value.code == 1008


def test_local_socket_pushes_static_then_stats(client, monkeypatch):
    _patched_hardware(monkeypatch)
    _as(client)
    with client.websocket_connect("/ws/system/stats") as ws:
        assert _next_json(ws) == {"type": "static", "data": STATIC}
        frame = _next_json(ws)
        assert frame == {"type": "stats", "data": STATS}

    assert _wait_for(lambda: not panel._STATS_WS._subscribers), \
        "the broadcaster kept a subscriber after the browser left"
    assert _wait_for(lambda: panel._STATS_WS._task is None), \
        "the broadcaster task outlived its last subscriber"


def test_stats_ticks_write_no_management_log(client, db, monkeypatch):
    _patched_hardware(monkeypatch)
    calls = []
    monkeypatch.setattr(panel, "write_log",
                        lambda *args, **kwargs: calls.append((args, kwargs)))
    _as(client)
    before = _management_log_count(db)
    with client.websocket_connect("/ws/system/stats") as ws:
        assert _next_json(ws)["type"] == "static"
        assert _next_json(ws)["type"] == "stats"
        # A second tick shows the sampler itself is not writing either.
        assert _next_json(ws)["type"] == "stats"
    after = _management_log_count(db)
    assert calls == []
    assert after == before


def test_remote_stats_rejects_missing_and_invalid_tokens(client, monkeypatch):
    seen = []

    async def identity():
        return {"key": "local-key", "server_uid": "local-uid"}

    def fake_verify(token, *args, **kwargs):
        seen.append(token)
        return None, {"status": 401, "error": "Invalid server token."}

    monkeypatch.setattr(panel, "_merge_local_identity", identity)
    monkeypatch.setattr(panel.merge_servers, "verify_incoming", fake_verify)
    client.cookies.clear()

    for query, expected in (("", ""), ("?token=bad", "bad")):
        with pytest.raises(WebSocketDisconnect) as exc:
            with client.websocket_connect("/ws/merge/stats" + query) as ws:
                ws.receive_text()
        assert exc.value.code == 1008
        assert seen[-1] == expected


def test_remote_stats_filters_fields_by_scopes(client, monkeypatch):
    _patched_hardware(monkeypatch)
    client.cookies.clear()
    _verify_as(monkeypatch, {"sub": "alice", "role": "staff",
                             "scopes": ["cpu"]})

    with client.websocket_connect("/ws/merge/stats?token=good") as ws:
        assert _next_json(ws) == {"type": "static", "data": STATIC}
        frame = _next_json(ws)
        assert frame["type"] == "stats"
        data = frame["data"]
        assert data["scopes"] == ["cpu"]
        assert data["cpu_percent"] == STATS["cpu_percent"]
        assert data["load"] == STATS["load"]
        for key in ("ram", "swap", "net", "disk"):
            assert key not in data

    # An access-only link with no scopes is still a valid link token. It gets
    # exactly the always-visible fields the HTTP route would return.
    _verify_as(monkeypatch, {"sub": "alice", "role": "staff", "scopes": []})
    with client.websocket_connect("/ws/merge/stats?token=empty") as ws:
        assert _next_json(ws)["type"] == "static"
        frame = _next_json(ws)
        assert frame["data"] == {
            "scopes": [], "ts": STATS["ts"],
            "uptime_seconds": STATS["uptime_seconds"]}


@pytest.mark.parametrize("server,access", [
    ({"id": "srv1", "approved": False}, (True, [])),
    ({"id": "srv1", "approved": True}, (False, [])),
])
def test_proxy_refuses_unapproved_server_or_unlinked_user(
        client, monkeypatch, server, access):
    _patched_hardware(monkeypatch)
    client.cookies.clear()
    issuer = "peer-revoke-test"
    _verify_as(monkeypatch, {"iss": issuer, "sub": "alice",
                             "role": "admin", "scopes": ["cpu"]})
    try:
        with client.websocket_connect("/ws/merge/stats?token=good") as ws:
            assert _next_json(ws)["type"] == "static"
            assert _next_json(ws)["type"] == "stats"
            panel._merge_revoke_bump(issuer)
            with pytest.raises(WebSocketDisconnect):
                for _ in range(6):
                    ws.receive_json()
    finally:
        panel._MERGE_REVOKE_GEN.pop(issuer, None)


@pytest.mark.parametrize("server,access", [
    ({"id": "srv1", "approved": False}, (True, [])),
    ({"id": "srv1", "approved": True}, (False, [])),
])
def test_proxy_refuses_unapproved_server_or_unlinked_user(
        client, monkeypatch, server, access):
    _as(client)
    perms = {"username": "alice", "role": "staff"}
    monkeypatch.setattr(panel, "_resolve_permissions",
                        lambda username: dict(perms))
    monkeypatch.setattr(panel.merge_servers, "access_for_user",
                        lambda username, role, srv: access)

    async def fake_db_run(fn, *args, **kwargs):
        if fn is panel._resolve_permissions:
            return dict(perms)
        if fn is panel.merge_servers.get_server:
            return dict(server) if server else None
        raise AssertionError(f"unexpected DB call: {fn}")

    monkeypatch.setattr(panel.DB, "run", fake_db_run)

    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect("/ws/merge-stats?server=srv1") as ws:
            ws.receive_text()
    assert exc.value.code == 1008


class _FakeRemote:
    def __init__(self, messages=()):
        self.messages = list(messages)
        self.sent = []
        self.closed = False

    async def send(self, data):
        self.sent.append(data)

    async def close(self):
        self.closed = True

    def __aiter__(self):
        return self

    async def __anext__(self):
        if self.messages:
            return self.messages.pop(0)
        await asyncio.Event().wait()


def test_proxy_relays_frames_with_exact_scopes(client, monkeypatch):
    _as(client)
    server = {"id": "srv1", "approved": True, "host": "127.0.0.1",
              "port": 9, "scheme": "http", "base_path": "",
              "server_uid": "issuerK"}
    perms = {"username": "alice", "role": "staff"}
    monkeypatch.setattr(panel, "_resolve_permissions",
                        lambda username: dict(perms))
    monkeypatch.setattr(panel.merge_servers, "access_for_user",
                        lambda username, role, srv: (True, ["cpu", "memory"]))
    tokens = []

    def fake_token(srv, **kwargs):
        tokens.append(kwargs)
        return "peer-token"

    monkeypatch.setattr(panel.merge_servers, "make_server_token", fake_token)

    async def fake_db_run(fn, *args, **kwargs):
        if fn is panel._resolve_permissions:
            return dict(perms)
        if fn is panel.merge_servers.get_server:
            return dict(server)
        raise AssertionError(f"unexpected DB call: {fn}")

    monkeypatch.setattr(panel.DB, "run", fake_db_run)
    remote = _FakeRemote([
        json.dumps({"type": "static", "data": {"hostname": "peer"}}),
        json.dumps({"type": "stats", "data": {"ts": 1.0}}),
    ])
    dials = []

    async def fake_connect(url, **kwargs):
        dials.append((url, kwargs))
        return remote

    monkeypatch.setattr(websockets, "connect", fake_connect)

    with client.websocket_connect("/ws/merge-stats?server=srv1") as ws:
        assert _next_json(ws) == {"type": "static",
                                  "data": {"hostname": "peer"}}
        assert _next_json(ws) == {"type": "stats", "data": {"ts": 1.0}}

    assert tokens == [{"subject": "alice", "role": "staff",
                       "scopes": ["cpu", "memory"], "purpose": "api",
                       "ttl": 120}]
    url, kwargs = dials[0]
    assert url == "ws://127.0.0.1:9/ws/merge/stats"
    auth = kwargs.get("additional_headers") or kwargs.get("extra_headers")
    assert auth == {"Authorization": "Bearer peer-token"}
    assert _wait_for(lambda: remote.closed), "the outbound socket was left open"
