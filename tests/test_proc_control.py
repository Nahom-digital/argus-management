"""Process control safety and the CPU process endpoints.

The dangerous part of this feature is the pid. These tests pin the refusal
paths (pid 0, pid 1, the panel itself), the level mapping, the rule cleaning
that happens before a row is written, and the grant checks on every route. A
kill of a real process is never attempted here.

The endpoint tests use TestClient without the lifespan, so they do not need
PostgreSQL: auth, permissions, logging and the linked-server call are all
monkeypatched at the boundary the handler uses.
"""
import os
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

import panel
import proc_control
import proc_rules
import System


# ---------------------------------------------------------------------------
# Level mapping
# ---------------------------------------------------------------------------
def test_level_nice_maps_the_three_levels():
    assert proc_control.level_nice("high") == -10
    assert proc_control.level_nice("mid") == 0
    assert proc_control.level_nice("low") == 10


def test_level_nice_accepts_case_and_spaces_and_nothing_else():
    assert proc_control.level_nice(" HIGH ") == -10
    for bad in ("", None, "urgent", "0", "highish"):
        with pytest.raises(proc_control.ProcError):
            proc_control.level_nice(bad)


@pytest.mark.parametrize("nice,level", [
    (-20, "high"), (-6, "high"), (-5, "high"),
    (-4, "mid"), (0, "mid"), (4, "mid"),
    (5, "low"), (19, "low"),
])
def test_nice_level_rounds_to_the_nearest_level(nice, level):
    assert proc_control.nice_level(nice) == level


def test_nice_level_tolerates_a_missing_value():
    assert proc_control.nice_level(None) == "mid"
    assert proc_control.nice_level("not a number") == "mid"


# ---------------------------------------------------------------------------
# validate_pid: the only gate before a signal
# ---------------------------------------------------------------------------
def test_validate_pid_refuses_the_kernel_and_init():
    for pid in (0, 1, -1):
        with pytest.raises(proc_control.ProcError):
            proc_control.validate_pid(pid)


def test_validate_pid_refuses_the_panel_itself():
    with pytest.raises(proc_control.ProcError):
        proc_control.validate_pid(os.getpid())


def test_validate_pid_refuses_junk_and_dead_pids():
    with pytest.raises(proc_control.ProcError):
        proc_control.validate_pid("not a pid")
    # Above any Linux pid_max, so this can never name a live process.
    with pytest.raises(proc_control.ProcError):
        proc_control.validate_pid(999999999)


def test_validate_pid_accepts_a_real_unrelated_process():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert proc_control.validate_pid(child.pid) == child.pid
    finally:
        child.kill()
        child.wait(timeout=10)


def test_kill_process_refuses_a_protected_pid_before_signalling():
    for pid in (0, 1, os.getpid()):
        with pytest.raises(proc_control.ProcError):
            proc_control.kill_process(pid)


def test_set_priority_refuses_a_protected_pid():
    for pid in (0, 1, os.getpid()):
        with pytest.raises(proc_control.ProcError):
            proc_control.set_priority(pid, "high")


# ---------------------------------------------------------------------------
# Rule cleaning and storage
# ---------------------------------------------------------------------------
class FakeCursor:
    def __init__(self, row=(7, "/usr/bin/example-app",
                         "/usr/bin/example-app --worker",
                         "high", -10, True),
                 rowcount=1):
        self.row = row
        self.rowcount = rowcount
        self.executed = []
        self.closed = False

    def execute(self, sql, params=None):
        self.executed.append((" ".join(sql.split()), params))

    def fetchone(self):
        return self.row

    def close(self):
        self.closed = True


class FakeConnection:
    def __init__(self, cursor):
        self._cursor = cursor

    def cursor(self):
        return self._cursor


class FakeDB:
    def __init__(self, cursor):
        self.cursor = cursor
        self.conn = FakeConnection(cursor)
        self.released = []

    def get_connection(self):
        return self.conn

    def release_connection(self, conn):
        self.released.append(conn)


def test_set_rule_cleans_the_path_and_asks_for_the_right_level(monkeypatch):
    cur = FakeCursor()
    fake = FakeDB(cur)
    monkeypatch.setattr(proc_rules, "DB", fake)
    rule = proc_rules.set_rule("/usr/bin/../bin/example-app", "HIGH",
                               "/usr/bin/example-app --worker",
                               created_by="tester")
    sql, params = cur.executed[0]
    assert "INSERT INTO proc_priority" in sql
    exe, cmd, level, nice, created_by = params
    assert exe == "/usr/bin/example-app"
    assert cmd == "/usr/bin/example-app --worker"
    assert level == "high"
    assert nice == -10
    assert created_by == "tester"
    assert rule == {"id": 7, "match_exe": "/usr/bin/example-app",
                    "match_cmd": "/usr/bin/example-app --worker",
                    "level": "high", "nice": -10, "enabled": True}
    assert fake.released == [fake.conn]
    assert cur.closed


def test_set_rule_refuses_a_relative_or_empty_path():
    for bad in ("", "   ", "usr/bin/nginx", "bin/nginx"):
        with pytest.raises(proc_control.ProcError):
            proc_rules._clean_exe(bad)


def test_set_rule_strips_a_deleted_suffix_without_realpath():
    # A binary that was replaced on disk still shows " (deleted)" in /proc.
    # The rule has to name the path as it was, or the keeper never matches it.
    assert proc_rules._clean_exe("/usr/bin/example-app (deleted)") == "/usr/bin/example-app"


def test_set_rule_needs_a_command_line_and_refuses_a_critical_service(monkeypatch):
    cur = FakeCursor()
    monkeypatch.setattr(proc_rules, "DB", FakeDB(cur))
    with pytest.raises(proc_control.ProcError):
        proc_rules.set_rule("/usr/bin/example-app", "high")
    with pytest.raises(proc_control.ProcError):
        proc_rules.set_rule("/usr/sbin/sshd", "high", "/usr/sbin/sshd -D")
    assert cur.executed == []


def test_critical_services_are_not_prioritizable():
    for exe, cmd in (
            ("/usr/sbin/sshd", "/usr/sbin/sshd -D"),
            ("/usr/sbin/nginx", "nginx: worker process"),
            ("/usr/lib/postgresql/16/bin/postgres", "postgres"),
            ("/usr/lib/systemd/systemd", "/sbin/init"),
    ):
        assert not proc_control.priority_allowed(exe, cmd)
    assert proc_control.priority_allowed("/usr/bin/example-app",
                                         "/usr/bin/example-app --worker")


def test_a_rule_without_a_command_line_never_matches():
    rule = {"match_exe": "/usr/bin/example-app", "match_cmd": ""}
    assert not proc_rules._matches(rule, "/usr/bin/example-app",
                                   "/usr/bin/example-app --worker")


def test_set_rule_refuses_an_unknown_level_before_any_write(monkeypatch):
    cur = FakeCursor()
    monkeypatch.setattr(proc_rules, "DB", FakeDB(cur))
    with pytest.raises(proc_control.ProcError):
        proc_rules.set_rule("/usr/bin/example-app", "urgent",
                            "/usr/bin/example-app --worker")
    assert cur.executed == []


def test_delete_rule_reports_a_missing_row(monkeypatch):
    cur = FakeCursor(rowcount=0)
    monkeypatch.setattr(proc_rules, "DB", FakeDB(cur))
    assert proc_rules.delete_rule(9) is False
    assert "DELETE FROM proc_priority" in cur.executed[0][0]


def test_delete_rule_refuses_a_non_numeric_id():
    with pytest.raises(proc_control.ProcError):
        proc_rules.delete_rule("not-an-id")


# ---------------------------------------------------------------------------
# The list row keeps its old keys and gains the new ones
# ---------------------------------------------------------------------------
class FakeProc:
    def __init__(self, info, cpu):
        self.info = info
        self._cpu = cpu

    def cpu_percent(self, value=None):
        return self._cpu


def test_top_processes_keeps_old_keys_and_adds_the_detail_fields(monkeypatch):
    import psutil

    class MemoryInfo:
        rss = 2048
        vms = 8192

    rows = [
        FakeProc({"pid": 42, "name": "nginx", "username": "www-data",
                  "memory_percent": 1.5, "cmdline": ["nginx", "-g", "daemon off;"],
                  "exe": "/usr/sbin/nginx", "ppid": 1,
                  "create_time": 1700000000.0, "status": "sleeping",
                  "num_threads": 4, "nice": -10, "memory_info": MemoryInfo()},
                 200.0),
        FakeProc({"pid": 43, "name": "bash", "username": "root",
                  "memory_percent": 0.1, "cmdline": ["bash"],
                  "exe": "/usr/bin/bash", "ppid": 42,
                  "create_time": 1700000100.0, "status": "running",
                  "num_threads": 1, "nice": 0, "memory_info": MemoryInfo()},
                 0.0),
    ]
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: iter(rows))
    monkeypatch.setattr(psutil, "cpu_count", lambda logical=True: 4)
    monkeypatch.setattr(System.time, "sleep", lambda seconds: None)

    result = System.top_processes("cpu", limit=10)
    assert result["by"] == "cpu"
    top = result["processes"][0]
    # The old contract: these keys and these units must not move.
    assert top["pid"] == 42
    assert top["name"] == "nginx"
    assert top["user"] == "www-data"
    assert top["cpu"] == 50.0          # 200 percent of one core on 4 cores
    assert top["mem"] == 1.5
    assert top["cmd"] == "nginx -g daemon off;"
    # The new detail fields.
    assert top["ppid"] == 1
    assert top["exe"] == "/usr/sbin/nginx"
    assert top["start"] == 1700000000.0
    assert top["started_h"]
    assert top["state"] == "sleeping"
    assert top["threads"] == 4
    assert top["nice"] == -10
    assert top["rss"] == 2048
    # Sorted by CPU, descending.
    assert [p["pid"] for p in result["processes"]] == [42, 43]


# ---------------------------------------------------------------------------
# Endpoint auth and grants
# ---------------------------------------------------------------------------
def _perms(**grants):
    base = {"role": "staff", "username": "pytest_proc_user"}
    base.update(grants)
    return base


@pytest.fixture
def client(monkeypatch):
    logs = []
    monkeypatch.setattr(panel, "write_log",
                        lambda *a, **k: logs.append((a, k)))
    # No lifespan: this fixture never opens the database pool.
    c = TestClient(panel.app, client=("127.0.0.1", 51077))
    state = {"authed": True, "perms": _perms()}
    monkeypatch.setattr(panel, "_authed", lambda request: state["authed"])
    monkeypatch.setattr(panel, "_admin_name", lambda request: state["perms"]["username"])

    async def fake_perms(request):
        return dict(state["perms"])

    monkeypatch.setattr(panel, "_current_permissions", fake_perms)
    c.app_state = state
    c.app_logs = logs
    return c


LOCAL_CALLS = [
    ("GET", "/api/system/process/detail?pid=0", None),
    ("POST", "/api/system/process/kill", {"pid": 999999999, "confirm": "nginx"}),
    ("GET", "/api/system/process/priority", None),
    ("POST", "/api/system/process/priority", {"pid": 1234, "level": "high"}),
    ("DELETE", "/api/system/process/priority/3", None),
]


def test_every_local_route_requires_a_session(client):
    client.app_state["authed"] = False
    for method, url, body in LOCAL_CALLS:
        r = client.request(method, url, json=body)
        assert r.status_code == 401, (method, url, r.text)


@pytest.mark.parametrize("method,url,body", LOCAL_CALLS)
def test_every_local_route_refuses_a_staff_account_with_no_grant(client, method,
                                                                url, body):
    client.app_state["perms"] = _perms()
    r = client.request(method, url, json=body)
    assert r.status_code == 403, (method, url, r.text)


def test_detail_needs_cpumem_detail_not_proc_kill(client):
    client.app_state["perms"] = _perms(proc_kill=True, proc_priority=True)
    r = client.get("/api/system/process/detail?pid=0")
    assert r.status_code == 403
    client.app_state["perms"] = _perms(cpumem_detail=True)
    # The grant passes and the empty pid is refused before any process is read.
    r = client.get("/api/system/process/detail?pid=0")
    assert r.status_code == 400
    assert "process id" in r.json()["error"]


def test_kill_needs_proc_kill_not_cpumem_detail(client):
    body = {"pid": 999999999, "confirm": "nginx"}
    client.app_state["perms"] = _perms(cpumem_detail=True)
    assert client.post("/api/system/process/kill", json=body).status_code == 403
    client.app_state["perms"] = _perms(proc_kill=True)
    r = client.post("/api/system/process/kill", json=body)
    # This pid is above pid_max, so the guard answers before a signal.
    assert r.status_code == 404
    assert "no longer running" in r.json()["error"]


def test_priority_write_needs_proc_priority(client):
    body = {"pid": 999999999, "level": "high"}
    client.app_state["perms"] = _perms(cpumem_detail=True)
    assert client.post("/api/system/process/priority", json=body).status_code == 403
    assert client.delete("/api/system/process/priority/3").status_code == 403


def test_priority_write_refuses_an_unknown_level_with_the_grant(client):
    client.app_state["perms"] = _perms(proc_priority=True)
    r = client.post("/api/system/process/priority",
                    json={"pid": 999999999, "level": "urgent"})
    assert r.status_code == 400
    assert "high, mid or low" in r.json()["error"]


def test_priority_delete_refuses_a_non_numeric_rule_id_with_the_grant(client):
    client.app_state["perms"] = _perms(proc_priority=True)
    r = client.delete("/api/system/process/priority/not-an-id")
    assert r.status_code == 400
    assert "not a number" in r.json()["error"]


def test_priority_read_needs_the_detail_grant_not_the_write_grant(client,
                                                                 monkeypatch):
    client.app_state["perms"] = _perms(proc_priority=True)
    assert client.get("/api/system/process/priority").status_code == 403
    # No pid lists every saved rule. That is the one read the menu needs to
    # know which rows already have a rule, so keep it offline with a stub.
    monkeypatch.setattr(proc_rules, "list_rules", lambda: [])
    client.app_state["perms"] = _perms(cpumem_detail=True)
    r = client.get("/api/system/process/priority")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["rules"] == []
    assert 1 in body["protected"]
    assert body["levels"] == {"high": -10, "mid": 0, "low": 10}


@pytest.mark.parametrize("grant,url", [
    ("proc_kill", "/api/system/process/kill"),
    ("proc_priority", "/api/system/process/priority"),
])
def test_the_permission_matrix_probe_shape_works(client, grant, url):
    """The matrix in test_permission_matrix.py sends an empty JSON body.

    A holder must reach validation (400) rather than the grant check (403),
    and an account with only the read grant must still be refused. Those two
    probes are the ones that file needs for the new grants.
    """
    client.app_state["perms"] = _perms(**{grant: True})
    assert client.post(url, json={}).status_code == 400
    client.app_state["perms"] = _perms(cpumem_detail=True)
    assert client.post(url, json={}).status_code == 403


# ---------------------------------------------------------------------------
# Linked-server proxy: grant, path and the older-peer message
# ---------------------------------------------------------------------------
def _patch_peer(client, monkeypatch, answer):
    seen = {"access": None, "call": None}

    async def fake_access(request, server_id, required=None, admin_only=False,
                          grant=None):
        seen["access"] = {"server": server_id, "required": required,
                          "grant": grant}
        return ({"username": "pytest_proc_user", "role": "admin"},
                {"id": server_id, "label": "Peer", "server_uid": "peer"},
                ["cpu"], None)

    def fake_call(server, username, role, path, method="GET", body=None,
                  required=None, timeout=10, capabilities=None):
        seen["call"] = {"path": path, "method": method, "body": body,
                        "capabilities": capabilities}
        return answer

    monkeypatch.setattr(panel, "_merge_access", fake_access)
    monkeypatch.setattr(panel.merge_servers, "call_for_user", fake_call)
    return seen


def test_remote_kill_passes_proc_kill_and_forwards_the_pid(client, monkeypatch):
    seen = _patch_peer(client, monkeypatch,
                       (200, {"ok": True, "pid": 4242, "signal": "TERM"}, ""))
    client.app_state["perms"] = _perms(proc_kill=True)
    r = client.post("/api/merge/server/s1/process/kill", json={"pid": 4242})
    assert r.status_code == 200, r.text
    assert seen["access"] == {"server": "s1", "required": "cpu",
                              "grant": "proc_kill"}
    assert seen["call"]["path"] == "/api/merge/process/kill"
    assert seen["call"]["method"] == "POST"
    assert seen["call"]["body"] == {"pid": 4242, "start": None}
    assert seen["call"]["capabilities"] == ["kill"]


def test_remote_priority_passes_proc_priority(client, monkeypatch):
    seen = _patch_peer(client, monkeypatch,
                       (200, {"ok": True, "nice": -10, "rule": {"id": 1}}, ""))
    client.app_state["perms"] = _perms(proc_priority=True)
    r = client.post("/api/merge/server/s1/process/priority",
                    json={"pid": 4242, "level": "high"})
    assert r.status_code == 200, r.text
    assert seen["access"]["grant"] == "proc_priority"
    assert seen["call"]["path"] == "/api/merge/process/priority"
    assert seen["call"]["capabilities"] == ["priority"]


def test_an_older_peer_is_reported_as_a_missing_feature(client, monkeypatch):
    # FastAPI's own 404 body has no "error" key, so this is an unknown path on
    # the peer, not a refusal of one operation.
    _patch_peer(client, monkeypatch, (404, {"detail": "Not Found"}, "HTTP 404"))
    client.app_state["perms"] = _perms(proc_kill=True)
    r = client.post("/api/merge/server/s1/process/kill", json={"pid": 4242})
    assert r.status_code == 501, r.text
    body = r.json()
    assert body["unsupported"] is True
    assert "does not support this action" in body["error"]
    assert "unreachable" not in body["error"]


def test_a_peer_refusal_keeps_its_own_message(client, monkeypatch):
    _patch_peer(client, monkeypatch,
                (403, {"error": "That process is part of the panel."}, "403"))
    client.app_state["perms"] = _perms(proc_kill=True)
    r = client.post("/api/merge/server/s1/process/kill", json={"pid": 4242})
    assert r.status_code == 403
    assert r.json()["error"] == "That process is part of the panel."


def test_remote_read_paths_pass_the_detail_grant(client, monkeypatch):
    seen = _patch_peer(client, monkeypatch,
                       (200, {"pid": 4242, "name": "nginx"}, ""))
    client.app_state["perms"] = _perms(cpumem_detail=True)
    assert client.get("/api/merge/server/s1/process/detail?pid=4242").status_code == 200
    assert seen["access"]["grant"] == "cpumem_detail"
    assert seen["call"]["path"] == "/api/merge/process/detail?pid=4242"
    assert client.get("/api/merge/server/s1/process/priority?pid=4242").status_code == 200
    assert seen["call"]["path"] == "/api/merge/process/priority?pid=4242"
