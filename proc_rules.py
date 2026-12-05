"""Priority rules that outlive a reboot.

A process priority is a property of a running process, so it disappears the
moment the program exits. This module stores a small rule per program (its
real executable path, optionally a command line prefix) and a keeper thread
reapplies the rule when the program comes back. The panel service starts on
boot, so the keeper runs before the user opens the page.

The rules live in Postgres rather than a JSON file: there can be many, each
needs an owner and an applied timestamp, and two admins editing one blob at the
same time would otherwise overwrite each other.
"""

import logging
import os
import threading
import time

import DB
import proc_control

LEVELS = proc_control.LEVELS
KEEPER_INTERVAL = 4.0

SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS proc_priority (
        id          SERIAL PRIMARY KEY,
        match_exe   TEXT NOT NULL DEFAULT '',
        match_cmd   TEXT NOT NULL DEFAULT '',
        level       VARCHAR(8) NOT NULL DEFAULT 'mid',
        nice        INTEGER NOT NULL DEFAULT 0,
        enabled     BOOLEAN NOT NULL DEFAULT TRUE,
        created_by  VARCHAR(100) NOT NULL DEFAULT '',
        created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
        applied_at  TIMESTAMPTZ
    )
    """,
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_proc_priority_match "
    "ON proc_priority (match_exe, match_cmd)",
)

_keeper_lock = threading.Lock()
_keeper = {"thread": None, "stop": None}
_applied = set()
_applied_lock = threading.Lock()


def _rows(cur):
    names = [c[0] for c in cur.description]
    return [dict(zip(names, row)) for row in cur.fetchall()]


def _clean_exe(value):
    path = str(value or "").strip()
    if not path:
        raise proc_control.ProcError("A priority rule needs the program path.")
    if not path.startswith("/"):
        raise proc_control.ProcError("The program path must be absolute.")
    if len(path) > 4096:
        raise proc_control.ProcError("That program path is too long.")
    deleted = path.endswith(" (deleted)")
    if deleted:
        path = path[:-len(" (deleted)")]
    if not deleted:
        try:
            path = os.path.realpath(path)
        except OSError:
            pass
    return path


def _clean_cmd(value):
    cmd = str(value or "").strip()
    if len(cmd) > 4096:
        raise proc_control.ProcError("That command match is too long.")
    return cmd


def list_rules():
    conn = DB.get_connection()
    try:
        cur = conn.cursor()
        cur.execute("""SELECT id, match_exe, match_cmd, level, nice, enabled,
                              created_by, created_at, applied_at
                       FROM proc_priority ORDER BY id""")
        rows = _rows(cur)
        cur.close()
        return rows
    finally:
        DB.release_connection(conn)


def set_rule(match_exe, level, match_cmd="", created_by=""):
    exe = _clean_exe(match_exe)
    cmd = _clean_cmd(match_cmd)
    if not cmd:
        raise proc_control.ProcError(
            "A saved priority rule needs the program command line.")
    if not proc_control.priority_allowed(exe, cmd):
        raise proc_control.ProcError(
            "That program is part of the system and cannot be reprioritised.")
    nice = proc_control.level_nice(level)
    level = str(level).strip().lower()
    conn = DB.get_connection()
    try:
        cur = conn.cursor()
        cur.execute("""INSERT INTO proc_priority
                         (match_exe, match_cmd, level, nice, enabled, created_by)
                       VALUES (%s, %s, %s, %s, TRUE, %s)
                       ON CONFLICT (match_exe, match_cmd)
                       DO UPDATE SET level = EXCLUDED.level,
                                     nice = EXCLUDED.nice,
                                     enabled = TRUE,
                                     created_by = EXCLUDED.created_by
                       RETURNING id, match_exe, match_cmd, level, nice, enabled""",
                    (exe, cmd, level, nice, str(created_by or "")[:100]))
        row = cur.fetchone()
        cur.close()
        return {"id": row[0], "match_exe": row[1], "match_cmd": row[2],
                "level": row[3], "nice": row[4], "enabled": row[5]}
    finally:
        DB.release_connection(conn)


def delete_rule(rule_id):
    try:
        rule_id = int(rule_id)
    except (TypeError, ValueError):
        raise proc_control.ProcError("That rule id is not a number.")
    conn = DB.get_connection()
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM proc_priority WHERE id = %s", (rule_id,))
        deleted = cur.rowcount
        cur.close()
        return bool(deleted)
    finally:
        DB.release_connection(conn)


def rules_for_exe(exe):
    if not exe:
        return []
    try:
        key = os.path.realpath(exe)
    except OSError:
        key = exe
    conn = DB.get_connection()
    try:
        cur = conn.cursor()
        cur.execute("""SELECT id, level, nice FROM proc_priority
                       WHERE enabled AND (match_exe = %s OR match_exe = %s)
                       ORDER BY id""", (key, exe))
        rows = _rows(cur)
        cur.close()
        return rows
    finally:
        DB.release_connection(conn)


def _matches(rule, exe, cmd):
    if not exe:
        return False
    try:
        real = os.path.realpath(exe)
    except OSError:
        real = exe
    if real != rule["match_exe"] and exe != rule["match_exe"]:
        return False
    needle = rule.get("match_cmd") or ""
    if not needle or not cmd.startswith(needle):
        return False
    if not proc_control.priority_allowed(rule["match_exe"], cmd):
        return False
    return True


def reapply_once():
    """One sweep. Returns counters, never raises for a single process."""
    import psutil

    rules = [r for r in list_rules() if r.get("enabled")]
    result = {"rules": len(rules), "checked": 0, "applied": 0, "failed": 0}
    if not rules:
        return result
    protected = proc_control._protected_pids()
    for proc in psutil.process_iter(["pid", "exe", "cmdline", "nice"]):
        info = proc.info
        pid = info.get("pid")
        if not pid or pid in protected:
            continue
        exe = info.get("exe") or ""
        cmd = " ".join(info.get("cmdline") or [])
        result["checked"] += 1
        for rule in rules:
            if not _matches(rule, exe, cmd):
                continue
            current = info.get("nice")
            if current == rule["nice"]:
                continue
            try:
                os.setpriority(os.PRIO_PROCESS, pid, int(rule["nice"]))
            except (OSError, PermissionError) as e:
                result["failed"] += 1
                key = ("fail", rule["id"], pid)
                with _applied_lock:
                    first = key not in _applied
                    _applied.add(key)
                if first:
                    logging.warning("priority rule %s could not apply to pid %s: %s",
                                    rule["id"], pid, e)
                continue
            result["applied"] += 1
            key = (rule["id"], pid)
            with _applied_lock:
                first = key not in _applied
                _applied.add(key)
            if first:
                logging.info("priority rule %s applied to pid %s (nice %s)",
                             rule["id"], pid, rule["nice"])
                try:
                    conn = DB.get_connection()
                    cur = conn.cursor()
                    cur.execute("UPDATE proc_priority SET applied_at = now() WHERE id = %s",
                                (rule["id"],))
                    cur.close()
                    DB.release_connection(conn)
                except Exception as e:
                    logging.debug("priority applied_at update failed: %s", e)
    return result


def _keeper_loop(stop):
    while not stop.is_set():
        try:
            reapply_once()
        except Exception as e:
            logging.warning("priority keeper pass failed: %s", e)
        stop.wait(KEEPER_INTERVAL)


def start_keeper():
    with _keeper_lock:
        thread = _keeper.get("thread")
        if thread is not None and thread.is_alive():
            return False
        stop = threading.Event()
        thread = threading.Thread(target=_keeper_loop, args=(stop,),
                                  name="argus-proc-priority", daemon=True)
        _keeper["thread"] = thread
        _keeper["stop"] = stop
        thread.start()
        return True


def stop_keeper():
    with _keeper_lock:
        stop = _keeper.get("stop")
        thread = _keeper.get("thread")
        if stop is not None:
            stop.set()
        _keeper["thread"] = None
        _keeper["stop"] = None
    if thread is not None and thread.is_alive():
        thread.join(timeout=2.0)


def keeper_running():
    thread = _keeper.get("thread")
    return bool(thread is not None and thread.is_alive())
