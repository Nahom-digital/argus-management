"""A metric read scope must never be enough to perform a destructive action.

The local panel checks its own grant before it calls a peer. These tests cover
the other half: each receive route also requires an explicit capability claim in
the signed token. A read-only cpu or network token is refused before it reaches
a process, a fan or a forwarding rule.
"""
import pytest
from fastapi.testclient import TestClient

import mem_api
import net_api
import panel
import proc_control
import proc_rules


@pytest.fixture(scope="module")
def client():
    with TestClient(panel.app, client=("127.0.0.1", 51064)) as c:
        yield c


def _incoming(data):
    async def fake(request, *args, **kwargs):
        return data, None
    return fake


@pytest.fixture
def quiet_log(monkeypatch):
    monkeypatch.setattr(panel, "write_log", lambda *a, **k: None)


def _process_kill_ready(monkeypatch):
    monkeypatch.setattr(proc_control, "process_info",
                        lambda pid: {"pid": pid, "name": "sleep", "user": "root"})
    monkeypatch.setattr(proc_control, "kill_process",
                        lambda pid, tree=False, grace=3.0, expected_start=None: {
                            "ok": True, "pid": pid, "tree": tree,
                            "pids": [pid], "forced": [], "signal": "TERM"})


def test_process_kill_requires_the_kill_capability(client, monkeypatch, quiet_log):
    _process_kill_ready(monkeypatch)
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"iss": "peer", "role": "staff",
                                   "scopes": ["cpu"], "capabilities": []}))
    r = client.post("/api/merge/process/kill", json={"pid": 4242})
    assert r.status_code == 403

    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"iss": "peer", "role": "staff",
                                   "scopes": ["cpu"], "capabilities": ["kill"]}))
    r = client.post("/api/merge/process/kill", json={"pid": 4242})
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True


def test_priority_requires_the_priority_capability(client, monkeypatch, quiet_log):
    monkeypatch.setattr(proc_control, "process_info",
                        lambda pid: {"pid": pid, "name": "app",
                                     "exe": "/usr/bin/app", "cmd": "/usr/bin/app",
                                     "nice": 0})
    monkeypatch.setattr(proc_control, "set_priority",
                        lambda pid, level: {"ok": True, "nice": 0,
                                            "level": level})
    monkeypatch.setattr(proc_rules, "set_rule",
                        lambda *a, **k: {"id": 1, "level": "mid"})
    monkeypatch.setattr(proc_control, "_protected_pids", lambda: {1})
    monkeypatch.setattr(proc_control, "validate_pid", lambda pid: int(pid))
    monkeypatch.setattr(proc_control, "level_nice", lambda level: 0)

    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"iss": "peer", "role": "staff",
                                   "scopes": ["cpu"], "capabilities": []}))
    r = client.post("/api/merge/process/priority",
                    json={"pid": 4242, "level": "high"})
    assert r.status_code == 403

    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"iss": "peer", "role": "staff",
                                   "scopes": ["cpu"],
                                   "capabilities": ["priority"]}))
    r = client.post("/api/merge/process/priority",
                    json={"pid": 4242, "level": "high"})
    assert r.status_code == 200, r.text


def test_tree_kill_requires_the_kill_capability(client, monkeypatch, quiet_log):
    called = []

    async def fake_kill(panel_module, body, actor, ip):
        called.append(body)
        return {"ok": True, "pid": body.get("pid")}

    monkeypatch.setattr(mem_api, "_kill_tree", fake_kill)
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"iss": "peer", "role": "staff",
                                   "scopes": ["memory"], "capabilities": []}))
    r = client.post("/api/merge/process/kill-tree",
                    json={"pid": 4242, "confirm": 4242})
    assert r.status_code == 403
    assert called == []

    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"iss": "peer", "role": "staff",
                                   "scopes": ["memory"],
                                   "capabilities": ["kill"]}))
    r = client.post("/api/merge/process/kill-tree",
                    json={"pid": 4242, "confirm": 4242})
    assert r.status_code == 200, r.text
    assert len(called) == 1


def test_network_forward_requires_the_forward_capability(client, monkeypatch, quiet_log):
    called = []
    monkeypatch.setattr(net_api, "_toggle_nginx",
                        lambda name, action: called.append((name, action)) or {
                            "changed": True, "message": "stopped"})
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"iss": "peer", "role": "staff",
                                   "scopes": ["network"], "capabilities": []}))
    r = client.post("/api/merge/connection/forward",
                    json={"kind": "nginx", "name": "site.conf",
                          "action": "stop"})
    assert r.status_code == 403
    assert called == []

    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"iss": "peer", "role": "staff",
                                   "scopes": ["network"],
                                   "capabilities": ["forward"]}))
    r = client.post("/api/merge/connection/forward",
                    json={"kind": "nginx", "name": "site.conf",
                          "action": "stop"})
    assert r.status_code == 200, r.text
    assert called == [("site.conf", "stop")]


def test_network_kill_requires_the_kill_capability(client, monkeypatch, quiet_log):
    async def fake_lookup(key):
        return ({"key": key, "pid": 4242, "process": "sleep",
                 "laddr": "127.0.0.1:1", "raddr": "127.0.0.1:2"}, None)

    called = []
    monkeypatch.setattr(net_api, "_lookup", fake_lookup)
    monkeypatch.setattr(net_api, "_kill_socket",
                        lambda conn: called.append(conn["pid"]) or {
                            "killed": {"pids": [4242]}, "process": "sleep",
                            "pid": 4242})
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"iss": "peer", "role": "staff",
                                   "scopes": ["network"], "capabilities": []}))
    r = client.post("/api/merge/connection/kill", json={"key": "k1"})
    assert r.status_code == 403
    assert called == []

    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"iss": "peer", "role": "staff",
                                   "scopes": ["network"],
                                   "capabilities": ["kill"]}))
    r = client.post("/api/merge/connection/kill", json={"key": "k1"})
    assert r.status_code == 200, r.text
    assert called == [4242]
