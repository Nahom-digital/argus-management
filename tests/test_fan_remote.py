"""Remote fan control for a linked server.

The local panel checks the fan_control grant before it calls the peer. These
tests cover the receiving half: a link with a real metric scope and the fan
capability may read and change a fan, a read-only link may not, and preparing
the kernel driver stays with an admin token. The hardware calls are patched, so
the test host never touches a real fan.
"""
import pytest
from fastapi.testclient import TestClient

import fan_control
import merge_servers
import panel


@pytest.fixture(scope="module")
def client():
    with TestClient(panel.app, client=("127.0.0.1", 51063)) as c:
        yield c


def _incoming(data):
    async def fake(request, *args, **kwargs):
        return data, None
    return fake


def test_a_link_with_a_metric_scope_can_read_the_fans(client, monkeypatch):
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "admin", "scopes": ["overview"]}))
    r = client.get("/api/merge/fans")
    assert r.status_code == 200, r.text
    body = r.json()
    assert "fans" in body and "driver" in body
    assert body["can_control"] is True
    assert body["can_prepare"] is True


def test_an_access_only_link_cannot_read_or_change_fans(client, monkeypatch):
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "staff", "scopes": []}))
    assert client.get("/api/merge/fans").status_code == 401
    assert client.post("/api/merge/fans/fan1/mode",
                       json={"mode": "manual", "duty": 40}).status_code == 401
    assert client.post("/api/merge/fans/fan1/restart").status_code == 401
    assert client.post("/api/merge/fans/prepare").status_code == 401


def test_a_scoped_link_can_set_a_fan_mode(client, monkeypatch):
    seen = {}

    def fake_set(fan_id, mode, duty=None):
        seen.update(fan_id=fan_id, mode=mode, duty=duty)
        return {"id": fan_id, "label": "CPU fan", "mode": mode,
                "duty": duty, "rpm": 1200}

    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"sub": "alice", "role": "staff",
                                   "scopes": ["cpu"],
                                   "capabilities": ["fan"]}))
    monkeypatch.setattr(fan_control, "set_mode", fake_set)
    r = client.post("/api/merge/fans/fan1/mode",
                    json={"mode": "manual", "duty": 40})
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True
    assert seen == {"fan_id": "fan1", "mode": "manual", "duty": 40}


def test_a_read_scope_without_the_capability_cannot_change_a_fan(client, monkeypatch):
    called = []
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "staff", "scopes": ["cpu"],
                                   "capabilities": []}))
    monkeypatch.setattr(fan_control, "set_mode",
                        lambda *a, **k: called.append(a) or {})
    r = client.post("/api/merge/fans/fan1/mode",
                    json={"mode": "manual", "duty": 40})
    assert r.status_code == 403
    assert called == []


def test_a_bad_mode_never_reaches_the_hardware(client, monkeypatch):
    called = []
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "staff", "scopes": ["cpu"],
                                   "capabilities": ["fan"]}))
    monkeypatch.setattr(fan_control, "set_mode",
                        lambda *a, **k: called.append(a) or {})
    r = client.post("/api/merge/fans/fan1/mode", json={"mode": "turbo"})
    assert r.status_code == 400
    assert called == []


def test_a_scoped_link_can_restart_a_fan(client, monkeypatch):
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "staff", "scopes": ["memory"],
                                   "capabilities": ["fan"]}))
    monkeypatch.setattr(fan_control, "restart",
                        lambda fan_id: {"fan": {"id": fan_id, "label": "CPU fan"},
                                        "spinning": True, "rpm_before": 0,
                                        "rpm_after": 1000})
    r = client.post("/api/merge/fans/fan1/restart")
    assert r.status_code == 200, r.text
    assert r.json()["spinning"] is True


def test_only_an_admin_link_can_prepare_the_driver(client, monkeypatch):
    calls = []
    monkeypatch.setattr(fan_control, "prepare_thinkpad",
                        lambda: calls.append(1) or {"ok": True, "message": "ready"})

    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "staff", "scopes": ["cpu"],
                                   "capabilities": ["fan_prepare"]}))
    r = client.post("/api/merge/fans/prepare")
    assert r.status_code == 403
    assert calls == []

    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "admin", "scopes": ["overview"],
                                   "capabilities": ["fan_prepare"]}))
    r = client.post("/api/merge/fans/prepare")
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True
    assert calls == [1]


def test_a_link_without_the_prepare_capability_is_refused(client, monkeypatch):
    calls = []
    monkeypatch.setattr(fan_control, "prepare_thinkpad",
                        lambda: calls.append(1) or {"ok": True, "message": "ready"})
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "admin", "scopes": ["overview"],
                                   "capabilities": []}))
    r = client.post("/api/merge/fans/prepare")
    assert r.status_code == 403
    assert calls == []


# ---------------------------------------------------------------------------
# Proxy side: this panel asking a peer
# ---------------------------------------------------------------------------
def test_the_proxy_checks_the_local_grant_and_marks_the_capabilities(client, monkeypatch):
    seen = {}

    async def fake_access(request, server_id, required=None, admin_only=False,
                          grant=None):
        seen["grant"] = grant
        return ({"username": "admin", "role": "admin", "fan_control": True},
                {"id": server_id, "name": "Peer box", "host": "peer"},
                ["cpu"], None)

    def fake_call(server, username, role, path, method, body, required, timeout,
                  capabilities=None):
        seen.update(path=path, method=method, capabilities=capabilities)
        return 200, {"fans": [], "driver": {"name": "hwmon"},
                     "temp_c": 40, "can_control": True}, ""

    client.cookies.set("session", panel._create_session_token("admin"))
    monkeypatch.setattr(panel, "_merge_access", fake_access)
    monkeypatch.setattr(merge_servers, "call_for_user", fake_call)

    r = client.get("/api/merge/server/peer1/fans")
    assert r.status_code == 200, r.text
    assert seen == {"grant": None, "path": "/api/merge/fans", "method": "GET",
                    "capabilities": None}
    body = r.json()
    assert body["server_name"] == "Peer box"
    assert body["can_control"] is True

    r = client.post("/api/merge/server/peer1/fans/fan1/mode",
                    json={"mode": "manual", "duty": 40})
    assert r.status_code == 200, r.text
    assert seen["grant"] == "fan_control"
    assert seen["path"] == "/api/merge/fans/fan1/mode"
    assert seen["method"] == "POST"
    assert seen["capabilities"] == ["fan"]


def test_the_proxy_refuses_a_link_with_no_metric_scope(client, monkeypatch):
    async def fake_access(request, server_id, required=None, admin_only=False,
                          grant=None):
        return ({"username": "admin", "role": "admin", "fan_control": True},
                {"id": server_id, "name": "Peer box"}, [], None)

    client.cookies.set("session", panel._create_session_token("admin"))
    monkeypatch.setattr(panel, "_merge_access", fake_access)
    r = client.get("/api/merge/server/peer1/fans")
    assert r.status_code == 403, r.text
