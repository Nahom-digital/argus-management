"""Live check with two real panels and two throwaway databases.

This is not a pytest file. It starts two uvicorn instances, links panel A to
panel B, approves the request on B, and checks the reported bugs:

  * the version is stored and compared on both sides
  * a stale peer uid is repaired instead of leaving "Invalid server token"
  * a data call also repairs the stale uid
  * the managed panel cannot revoke an allowed manager (409)
  * the manager can remove its own link

Run it only where a local PostgreSQL is available and the .env role may create
databases. It drops and recreates argus_proof_a and argus_proof_b.

    ARGUS_LIVE_CHECK=1 python3 docs/proof/two_panel_check.py
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

if os.environ.get("ARGUS_LIVE_CHECK") != "1":
    raise SystemExit("Set ARGUS_LIVE_CHECK=1 to run this live two-panel check.")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

import DB  # noqa: E402
import panel  # noqa: E402
import panel_users  # noqa: E402

DBS = {"a": "argus_proof_a", "b": "argus_proof_b"}
PORTS = {"a": 8101, "b": 8102}


def psql(sql):
    return subprocess.run(
        ["sudo", "-u", "postgres", "psql", "-v", "ON_ERROR_STOP=1", "-c", sql],
        capture_output=True, text=True)


def call(port, path, method="GET", body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data, method=method)
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Cookie", "session=" + token)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {"error": "non-json"}


for name in DBS.values():
    psql(f"DROP DATABASE IF EXISTS {name}")
    result = psql(f"CREATE DATABASE {name} OWNER {DB.DB_CONFIG['user']}")
    assert result.returncode == 0, result.stderr

# A normal install runs the wizard first. These databases only need the tables
# auth and linked-server calls touch.
for name in DBS.values():
    os.environ["DB_NAME"] = name
    DB.close_pool()
    DB.DB_CONFIG["dbname"] = name
    DB.init_pool()
    conn = DB.get_connection()
    try:
        cur = conn.cursor()
        cur.execute("""CREATE TABLE IF NOT EXISTS system_settings (
            key VARCHAR(40) PRIMARY KEY, value TEXT NOT NULL,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
        cur.execute("""CREATE TABLE IF NOT EXISTS admin (
            id SERIAL PRIMARY KEY, username VARCHAR(100) UNIQUE NOT NULL,
            password_hash TEXT NOT NULL)""")
        cur.execute("""INSERT INTO admin (username, password_hash)
                       VALUES ('admin', 'x') ON CONFLICT DO NOTHING""")
        conn.commit()
        cur.close()
        panel_users.ensure_table(conn)
        DB.set_setting("auth_epoch", "0")
    finally:
        DB.release_connection(conn)
    DB.close_pool()
os.environ["DB_NAME"] = DBS["a"]
DB.DB_CONFIG["dbname"] = DBS["a"]

procs = []
try:
    for key, db in DBS.items():
        env = dict(os.environ)
        env["DB_NAME"] = db
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "panel:app",
             "--host", "127.0.0.1", "--port", str(PORTS[key]),
             "--log-level", "warning"],
            cwd=str(ROOT), env=env, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
        procs.append(proc)
    for port in PORTS.values():
        for _ in range(120):
            try:
                urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/login", timeout=1)
                break
            except Exception:
                time.sleep(0.25)
        else:
            raise SystemExit("a panel did not start")

    token = panel._create_session_token("admin")
    status, identity = call(PORTS["b"], "/api/config/servers", token=token)
    assert status == 200, (status, identity)
    b_key = identity["identity"]["key"]
    print("B identity", identity["identity"]["server_uid"][:12],
          "version", identity["version"])

    status, added = call(PORTS["a"], "/api/config/servers", "POST", {
        "name": "server2", "host": "127.0.0.1", "port": str(PORTS["b"]),
        "path": "", "key": b_key}, token=token)
    assert status == 200, (status, added)
    server_id = added["server"]["id"]
    print("A add result", added["handshake"]["status"],
          "remote_version", added["handshake"].get("remote_version"))

    status, requests = call(
        PORTS["b"], "/api/config/servers/requests", token=token)
    pending = [r for r in requests["requests"] if r["status"] == "pending"]
    assert pending, requests
    manager_uid = pending[0]["server_uid"]
    print("B sees pending request from", pending[0]["hostname"])

    status, allowed = call(
        PORTS["b"], f"/api/config/servers/requests/{manager_uid}",
        "POST", {"action": "allow"}, token=token)
    assert status == 200, (status, allowed)

    status, retried = call(
        PORTS["a"], f"/api/config/servers/{server_id}/retry",
        "POST", token=token)
    assert status == 200, (status, retried)
    result = retried["result"]
    print("A retry result", result.get("status"),
          "remote_version", result.get("remote_version"),
          "version_unknown", result.get("version_unknown"))
    assert result["status"] == "connected", result
    assert result["remote_version"], result
    assert result["version_unknown"] is False, result

    status, listed = call(PORTS["a"], "/api/config/servers", token=token)
    row = [s for s in listed["servers"] if s["id"] == server_id][0]
    assert row["status"] == "connected"
    assert row["remote_version"] == row["local_version"]
    assert row["version_unknown"] is False

    def make_stale(uid):
        os.environ["DB_NAME"] = DBS["a"]
        DB.close_pool()
        DB.DB_CONFIG["dbname"] = DBS["a"]
        DB.init_pool()
        conn = DB.get_connection()
        try:
            cur = conn.cursor()
            cur.execute("UPDATE merge_server SET server_uid=%s WHERE id=%s",
                        (uid, server_id))
            conn.commit()
            cur.close()
        finally:
            DB.release_connection(conn)
        DB.close_pool()

    # The reported "Invalid server token" case: the manager's stored uid goes
    # stale. The status poll must repair it instead of staying Denied.
    make_stale("stale-uid")
    status, repaired = call(
        PORTS["a"], f"/api/config/servers/{server_id}/retry",
        "POST", token=token)
    assert status == 200, (status, repaired)
    print("after stale uid, retry ->", repaired["result"].get("status"),
          "error=", repaired["result"].get("error"))
    assert repaired["result"]["status"] == "connected", repaired
    assert repaired["result"].get("remote_version"), repaired
    status, listed = call(PORTS["a"], "/api/config/servers", token=token)
    row = [s for s in listed["servers"] if s["id"] == server_id][0]
    assert row["status"] == "connected" and not row["last_error"], row

    # A data call must repair the same stale uid, not only the status sweep.
    make_stale("stale-uid-2")
    status, static = call(
        PORTS["a"], f"/api/merge/server/{server_id}/static", token=token)
    print("after stale uid, data call ->", status)
    assert status == 200, (status, static)

    # The managed panel cannot revoke the manager it allowed.
    status, denied = call(
        PORTS["b"], f"/api/config/servers/requests/{manager_uid}",
        "POST", {"action": "deny"}, token=token)
    print("B revoke attempt ->", status, denied.get("error"))
    assert status == 409, (status, denied)

    # The manager can remove its own link.
    status, removed = call(
        PORTS["a"], f"/api/config/servers/{server_id}", "DELETE", token=token)
    assert status == 200, (status, removed)
    print("manager removed its own link ->", status)
    status, requests = call(
        PORTS["b"], "/api/config/servers/requests", token=token)
    assert all(r["server_uid"] != manager_uid for r in requests["requests"])
    print("managed panel cleaned up the old request")

    # The cleanup must also let the manager add the same panel again.
    status, readded = call(PORTS["a"], "/api/config/servers", "POST", {
        "name": "server2", "host": "127.0.0.1", "port": str(PORTS["b"]),
        "path": "", "key": b_key}, token=token)
    assert status == 200, (status, readded)
    print("re-add after removal ->", readded["handshake"]["status"])
    assert readded["handshake"]["status"] == "pending", readded
    print("TWO-PANEL TEST PASSED")
finally:
    for proc in procs:
        proc.terminate()
    for proc in procs:
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
    for name in DBS.values():
        psql(f"DROP DATABASE IF EXISTS {name}")
