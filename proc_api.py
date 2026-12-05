"""CPU process detail, kill and priority routes.

The CPU card drill-down shows the busiest processes and lets an admin act on
one: read its details, stop it, or change its scheduling priority and keep that
choice across reboots. The destructive part is deliberately thin here: the
safety rules (which pids are untouchable, SIGTERM then SIGKILL, the three nice
levels) live in proc_control, and the saved rules live in proc_rules.

Linked panels call the same work through the /api/merge/process routes. The
receive side trusts the signed token for scope and role; the proxy side checks
the local grant before it asks the peer for anything.
"""

import asyncio
import time

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

import DB
import merge_servers
import proc_control
import proc_rules
import System

router = APIRouter()


def install(app):
    app.include_router(router)


def _p():
    """The panel module, imported inside the handler.

    Routing is installed from panel.py itself, so importing it at module scope
    would be a cycle, and tests monkeypatch its helpers per request.
    """
    import panel
    return panel


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _error(message, status=400, **extra):
    body = {"error": message}
    body.update(extra)
    return JSONResponse(status_code=status, content=body)


def _unsupported():
    # An older peer answers 404 for a path it has never heard of. Saying that
    # plainly is better than reporting the whole server as unreachable.
    return JSONResponse(status_code=501, content={
        "error": "That panel does not support this action yet. Update the panel on that server.",
        "unsupported": True,
        "server_status": "connected",
    })


def _peer_failure(panel, code, data, msg, server):
    """Map a peer answer to this panel's answer.

    A 404 from a peer means two different things: FastAPI's {"detail": ...} is
    an unknown path, so the peer is older than this release, while an {"error"}
    body is our own receive route saying the object is gone. Only the first is
    a missing feature.
    """
    if code == 404 and not (isinstance(data, dict) and data.get("error")):
        return _unsupported()
    if code == 404:
        return JSONResponse(status_code=404, content={
            "error": data.get("error") or msg or "That rule no longer exists.",
            "server_status": "connected",
            "upstream": 404,
        })
    return panel._merge_failure(code, data, msg, server)


def _proc_error(exc):
    message = str(exc) or "That process action was refused."
    status = 404 if "no longer running" in message else 400
    return _error(message, status)


def _rule_id_of(data):
    rule = (data or {}).get("rule") if isinstance(data, dict) else None
    return rule.get("id") if isinstance(rule, dict) else None


# ---------------------------------------------------------------------------
# Blocking work, run with asyncio.to_thread
# ---------------------------------------------------------------------------
def _cpu_machine_percent(pid, sample=0.12):
    """CPU share of the whole machine, the same unit the table uses.

    process_info returns psutil's per-core percentage. A short second sample
    here is enough to turn that into a machine share for the power estimate,
    and the module level psutil cache is already warm from top_processes.
    """
    try:
        import psutil
        proc = psutil.Process(pid)
        proc.cpu_percent(None)
        time.sleep(sample)
        ncpu = psutil.cpu_count() or 1
        return round(proc.cpu_percent(None) / ncpu, 1)
    except Exception:
        return None


def _owned_connections(pid, limit=40):
    """Sockets whose owner pid is this process. Read only, never a control.

    Returns (rows, error). An empty list and an error are different answers:
    the drawer must not say "no connections" when the socket table itself
    could not be read.
    """
    try:
        rows = System.net_connections(limit=300).get("connections") or []
    except Exception as e:
        return [], str(e)
    out = []
    for row in rows:
        if _int(row.get("pid"), -1) != pid:
            continue
        out.append({
            "proto": row.get("proto") or "",
            "laddr": row.get("laddr") or "",
            "raddr": row.get("raddr") or "",
            "status": row.get("status") or "",
            "bytes_in": row.get("bytes_in"),
            "bytes_out": row.get("bytes_out"),
        })
        if len(out) >= limit:
            break
    return out, ""


def _power(cpu_machine):
    """Package watts plus a clearly labelled estimate for one process.

    Per process watts are not measurable on Linux: RAPL counts the package. The
    estimate is the package reading times this process's share of the machine,
    and the response names it as an estimate so the UI cannot present it as a
    measurement.
    """
    watts = None
    source = ""
    try:
        reading = System.power_watts()
        if isinstance(reading, dict):
            watts = reading.get("watts")
            source = reading.get("source") or ""
    except Exception:
        pass
    estimate = None
    if watts is not None and cpu_machine is not None:
        try:
            estimate = round(float(watts) * float(cpu_machine) / 100.0, 2)
        except (TypeError, ValueError):
            estimate = None
    return {"package_watts": watts, "source": source, "estimate_watts": estimate}


def _detail(pid, with_connections=False):
    info = proc_control.process_info(pid)
    cpu_machine = _cpu_machine_percent(info["pid"])
    info["cpu_machine"] = cpu_machine
    info["nice_level"] = proc_control.nice_level(info.get("nice"))
    info["power"] = _power(cpu_machine)
    info["connections_visible"] = bool(with_connections)
    if with_connections:
        info["connections"], info["connections_error"] = _owned_connections(info["pid"])
    else:
        info["connections"], info["connections_error"] = [], ""
    exe = info.get("exe") or ""
    info["rules"] = proc_rules.rules_for_exe(exe) if exe else []
    return info


def _priority_state(pid):
    info = proc_control.process_info(pid)
    exe = info.get("exe") or ""
    rules = proc_rules.rules_for_exe(exe) if exe else []
    return {
        "pid": info.get("pid"),
        "name": info.get("name") or "",
        "user": info.get("user") or "",
        "exe": exe,
        "nice": info.get("nice"),
        "level": proc_control.nice_level(info.get("nice")),
        "rules": rules,
        "levels": dict(proc_control.LEVELS),
        "protected": sorted(proc_control._protected_pids()),
    }


def _all_rules():
    return {
        "rules": proc_rules.list_rules(),
        "levels": dict(proc_control.LEVELS),
        "protected": sorted(proc_control._protected_pids()),
    }


def _apply_priority(pid, level, persist, actor):
    """Apply now, then save the rule. Returns the response body.

    The rule is keyed on the real executable path and the live command line
    read from the process, never on values the browser sent. Shared programs
    such as python3 or bash therefore match only the exact command, and a
    critical service is refused before either the nice change or the rule.
    """
    info = proc_control.process_info(pid)
    exe = (info.get("exe") or "").strip()
    cmd = (info.get("cmd") or "").strip()
    if not proc_control.priority_allowed(exe, cmd):
        raise proc_control.ProcError(
            "That program is part of the system and cannot be reprioritised.")
    applied = proc_control.set_priority(pid, level)
    rule = None
    warning = ""
    if persist is not False:
        if not exe:
            warning = ("The priority is applied now, but no rule was saved because "
                       "the program path of that process is not readable.")
        elif not cmd:
            warning = ("The priority is applied now, but no rule was saved because "
                       "the command line of that process is not readable.")
        else:
            try:
                rule = proc_rules.set_rule(exe, applied["level"], cmd, actor)
            except proc_control.ProcError as e:
                warning = "The priority is applied now, but the rule was not saved: " + str(e)
    applied["rule"] = rule
    applied["warning"] = warning
    applied["name"] = info.get("name") or ""
    applied["exe"] = info.get("exe") or ""
    return applied


def _kill(pid, actor, source="", expected_start=None):
    info = proc_control.process_info(pid)
    result = proc_control.kill_process(pid, tree=False, expected_start=expected_start)
    result["name"] = info.get("name") or ""
    result["user"] = info.get("user") or ""
    result["source"] = source
    return result


# ---------------------------------------------------------------------------
# Local routes
# ---------------------------------------------------------------------------
@router.get("/api/system/process/detail")
async def api_process_detail(request: Request, pid: int = 0):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, denied = await panel._require(request, panel._grant("cpumem_detail"))
    if denied:
        return denied
    if pid <= 0:
        return _error("A process id is required.")
    # Sockets are network data. Do not show them to an account that was never
    # given the network view, even though it may read process details.
    with_connections = bool(perms.get("net_detail"))
    try:
        return await asyncio.to_thread(_detail, pid, with_connections)
    except proc_control.ProcError as e:
        return _proc_error(e)
    except Exception as e:
        return _error("That process could not be read: " + str(e), 500)


@router.post("/api/system/process/kill")
async def api_process_kill(request: Request):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, denied = await panel._require(request, panel._grant("proc_kill"))
    if denied:
        return denied
    body = await panel._json_body(request)
    pid = _int(body.get("pid"), 0)
    confirm = str(body.get("confirm") or "").strip()
    if pid <= 0:
        return _error("A process id is required.")
    try:
        info = await asyncio.to_thread(proc_control.process_info, pid)
    except proc_control.ProcError as e:
        return _proc_error(e)
    name = info.get("name") or ""
    # The dialog names the process, pid and user. Requiring the name back means
    # a stray double click cannot end a different process than the one shown.
    if not confirm or confirm not in (name, str(pid)):
        return _error("Confirm the process name before it is stopped.", need_confirm=name)
    try:
        result = await asyncio.to_thread(_kill, pid, panel._admin_name(request),
                                         "local", body.get("start"))
    except proc_control.ProcError as e:
        panel.write_log("ERROR", "PROCESS", "Kill process refused",
                        actor=panel._admin_name(request), ip=panel._client_ip(request),
                        target=f"{name} ({pid})", detail=str(e), status="refused")
        return _proc_error(e)
    except Exception as e:
        return _error("The process could not be stopped: " + str(e), 500)
    panel.write_log("ACTION", "PROCESS", "Kill process",
                    actor=panel._admin_name(request), ip=panel._client_ip(request),
                    target=f"{name} ({pid})",
                    detail=f"user {info.get('user') or '?'}, signal {result.get('signal')}, "
                           f"forced {result.get('forced') or []}")
    return result


@router.get("/api/system/process/priority")
async def api_process_priority(request: Request, pid: int = 0):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, denied = await panel._require(request, panel._grant("cpumem_detail"))
    if denied:
        return denied
    try:
        if pid <= 0:
            return await asyncio.to_thread(_all_rules)
        return await asyncio.to_thread(_priority_state, pid)
    except proc_control.ProcError as e:
        return _proc_error(e)
    except Exception as e:
        return _error("Priority rules could not be read: " + str(e), 500)


@router.post("/api/system/process/priority")
async def api_process_priority_set(request: Request):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, denied = await panel._require(request, panel._grant("proc_priority"))
    if denied:
        return denied
    body = await panel._json_body(request)
    level = str(body.get("level") or "").strip().lower()
    try:
        # The level is a string check with no syscall, so answer a typo before
        # looking up a pid that may also be gone.
        proc_control.level_nice(level)
        pid = proc_control.validate_pid(_int(body.get("pid"), 0))
    except proc_control.ProcError as e:
        return _proc_error(e)
    try:
        result = await asyncio.to_thread(
            _apply_priority, pid, level, body.get("persist", True),
            panel._admin_name(request))
    except proc_control.ProcError as e:
        return _proc_error(e)
    except Exception as e:
        return _error("The priority could not be changed: " + str(e), 500)
    panel.write_log("ACTION", "PROCESS", "Set process priority",
                    actor=panel._admin_name(request), ip=panel._client_ip(request),
                    target=f"{result.get('name') or ''} ({pid})",
                    detail=f"level {level}, nice {result.get('nice')}, "
                           f"rule {result['rule'].get('id') if result.get('rule') else 'none'}")
    return result


@router.delete("/api/system/process/priority/{rule_id}")
async def api_process_priority_delete(request: Request, rule_id: str):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, denied = await panel._require(request, panel._grant("proc_priority"))
    if denied:
        return denied
    if _int(rule_id, 0) <= 0:
        return _error("That rule id is not a number.")
    try:
        removed = await asyncio.to_thread(proc_rules.delete_rule, rule_id)
    except proc_control.ProcError as e:
        return _proc_error(e)
    except Exception as e:
        return _error("The rule could not be removed: " + str(e), 500)
    if not removed:
        return _error("That priority rule no longer exists.", 404)
    panel.write_log("ACTION", "PROCESS", "Remove priority rule",
                    actor=panel._admin_name(request), ip=panel._client_ip(request),
                    target=f"rule {rule_id}")
    return {"ok": True, "rule_id": _int(rule_id, 0), "removed": True}


# ---------------------------------------------------------------------------
# Linked servers: receive side (this panel is asked by a peer)
# ---------------------------------------------------------------------------
def _peer_actor(data):
    subject = str(data.get("sub") or "").strip()
    host = str(data.get("hostname") or data.get("host") or "").strip()
    if subject and host:
        return f"{subject}@{host}"
    return subject or host or "linked server"


@router.get("/api/merge/process/detail")
async def api_merge_process_detail(request: Request, pid: int = 0):
    panel = _p()
    data, err = await panel._merge_incoming(request, required_scope="cpu")
    if err:
        return err
    if pid <= 0:
        return _error("A process id is required.")
    scopes = set(data.get("scopes") or [])
    try:
        return await asyncio.to_thread(_detail, pid, "network" in scopes)
    except proc_control.ProcError as e:
        return _proc_error(e)
    except Exception as e:
        return _error("That process could not be read: " + str(e), 500)


@router.post("/api/merge/process/kill")
async def api_merge_process_kill(request: Request):
    panel = _p()
    data, err = await panel._merge_incoming(request, required_scope="cpu")
    if err:
        return err
    if not merge_servers.has_capability(data, "kill"):
        return _error("That link cannot control processes.", 403)
    body = await panel._json_body(request)
    pid = _int(body.get("pid"), 0)
    if pid <= 0:
        return _error("A process id is required.")
    actor = _peer_actor(data)
    try:
        info = await asyncio.to_thread(proc_control.process_info, pid)
    except proc_control.ProcError as e:
        return _proc_error(e)
    try:
        result = await asyncio.to_thread(_kill, pid, actor, "linked",
                                         body.get("start"))
    except proc_control.ProcError as e:
        panel.write_log("ERROR", "PROCESS", "Kill process refused",
                        actor=actor, ip=panel._client_ip(request),
                        target=f"{info.get('name') or ''} ({pid})",
                        detail=str(e), status="refused")
        return _proc_error(e)
    except Exception as e:
        return _error("The process could not be stopped: " + str(e), 500)
    panel.write_log("ACTION", "PROCESS", "Kill process for a linked panel",
                    actor=actor, ip=panel._client_ip(request),
                    target=f"{result.get('name') or ''} ({pid})",
                    detail=f"user {result.get('user') or '?'}, signal {result.get('signal')}, "
                           f"forced {result.get('forced') or []}")
    return result


@router.get("/api/merge/process/priority")
async def api_merge_process_priority(request: Request, pid: int = 0):
    panel = _p()
    data, err = await panel._merge_incoming(request, required_scope="cpu")
    if err:
        return err
    try:
        if pid <= 0:
            return await asyncio.to_thread(_all_rules)
        return await asyncio.to_thread(_priority_state, pid)
    except proc_control.ProcError as e:
        return _proc_error(e)
    except Exception as e:
        return _error("Priority rules could not be read: " + str(e), 500)


@router.post("/api/merge/process/priority")
async def api_merge_process_priority_set(request: Request):
    panel = _p()
    data, err = await panel._merge_incoming(request, required_scope="cpu")
    if err:
        return err
    if not merge_servers.has_capability(data, "priority"):
        return _error("That link cannot change process priority.", 403)
    body = await panel._json_body(request)
    level = str(body.get("level") or "").strip().lower()
    try:
        proc_control.level_nice(level)
        pid = proc_control.validate_pid(_int(body.get("pid"), 0))
    except proc_control.ProcError as e:
        return _proc_error(e)
    actor = _peer_actor(data)
    try:
        result = await asyncio.to_thread(
            _apply_priority, pid, level, body.get("persist", True),
            "linked:" + actor[:90])
    except proc_control.ProcError as e:
        return _proc_error(e)
    except Exception as e:
        return _error("The priority could not be changed: " + str(e), 500)
    panel.write_log("ACTION", "PROCESS", "Set process priority for a linked panel",
                    actor=actor, ip=panel._client_ip(request),
                    target=f"{result.get('name') or ''} ({pid})",
                    detail=f"level {level}, nice {result.get('nice')}, "
                           f"rule {result['rule'].get('id') if result.get('rule') else 'none'}")
    return result


@router.delete("/api/merge/process/priority/{rule_id}")
async def api_merge_process_priority_delete(request: Request, rule_id: str):
    panel = _p()
    data, err = await panel._merge_incoming(request, required_scope="cpu")
    if err:
        return err
    if not merge_servers.has_capability(data, "priority"):
        return _error("That link cannot change process priority.", 403)
    actor = _peer_actor(data)
    if _int(rule_id, 0) <= 0:
        return _error("That rule id is not a number.")
    try:
        removed = await asyncio.to_thread(proc_rules.delete_rule, rule_id)
    except proc_control.ProcError as e:
        return _proc_error(e)
    except Exception as e:
        return _error("The rule could not be removed: " + str(e), 500)
    if not removed:
        return _error("That priority rule no longer exists.", 404)
    panel.write_log("ACTION", "PROCESS", "Remove priority rule for a linked panel",
                    actor=actor, ip=panel._client_ip(request),
                    target=f"rule {rule_id}")
    return {"ok": True, "rule_id": _int(rule_id, 0), "removed": True}


# ---------------------------------------------------------------------------
# Linked servers: proxy side (this panel asks a peer)
# ---------------------------------------------------------------------------
@router.get("/api/merge/server/{server_id}/process/detail")
async def api_merge_server_process_detail(request: Request, server_id: str,
                                          pid: int = 0):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, server, scopes, err = await panel._merge_access(
        request, server_id, "cpu", grant="cpumem_detail")
    if err:
        return err
    if pid <= 0:
        return _error("A process id is required.")
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), f"/api/merge/process/detail?pid={int(pid)}",
        "GET", None, None, 20)
    if code != 200:
        return _peer_failure(panel, code, data, msg, server)
    return data


@router.post("/api/merge/server/{server_id}/process/kill")
async def api_merge_server_process_kill(request: Request, server_id: str):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, server, scopes, err = await panel._merge_access(
        request, server_id, "cpu", grant="proc_kill")
    if err:
        return err
    body = await panel._json_body(request)
    pid = _int(body.get("pid"), 0)
    if pid <= 0:
        return _error("A process id is required.")
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), "/api/merge/process/kill", "POST",
        {"pid": pid, "start": body.get("start")}, None, 20,
        capabilities=["kill"])
    if code != 200:
        return _peer_failure(panel, code, data, msg, server)
    panel.write_log("ACTION", "PROCESS", "Kill process on a linked panel",
                    actor=panel._admin_name(request), ip=panel._client_ip(request),
                    target=f"{server.get('label') or server_id}: pid {pid}",
                    detail=f"signal {(data or {}).get('signal')}, "
                           f"forced {(data or {}).get('forced') or []}")
    return data


@router.get("/api/merge/server/{server_id}/process/priority")
async def api_merge_server_process_priority(request: Request, server_id: str,
                                            pid: int = 0):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, server, scopes, err = await panel._merge_access(
        request, server_id, "cpu", grant="cpumem_detail")
    if err:
        return err
    path = "/api/merge/process/priority"
    if pid > 0:
        path += f"?pid={int(pid)}"
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), path, "GET", None, None, 15)
    if code != 200:
        return _peer_failure(panel, code, data, msg, server)
    return data


@router.post("/api/merge/server/{server_id}/process/priority")
async def api_merge_server_process_priority_set(request: Request, server_id: str):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, server, scopes, err = await panel._merge_access(
        request, server_id, "cpu", grant="proc_priority")
    if err:
        return err
    body = await panel._json_body(request)
    pid = _int(body.get("pid"), 0)
    level = str(body.get("level") or "").strip().lower()
    if pid <= 0:
        return _error("A process id is required.")
    try:
        proc_control.level_nice(level)
    except proc_control.ProcError as e:
        return _proc_error(e)
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), "/api/merge/process/priority", "POST",
        {"pid": pid, "level": level, "persist": body.get("persist", True)},
        None, 20, capabilities=["priority"])
    if code != 200:
        return _peer_failure(panel, code, data, msg, server)
    panel.write_log("ACTION", "PROCESS", "Set process priority on a linked panel",
                    actor=panel._admin_name(request), ip=panel._client_ip(request),
                    target=f"{server.get('label') or server_id}: pid {pid}",
                    detail=f"level {level}, rule {_rule_id_of(data) or 'none'}")
    return data


@router.delete("/api/merge/server/{server_id}/process/priority/{rule_id}")
async def api_merge_server_process_priority_delete(request: Request, server_id: str,
                                                   rule_id: str):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, server, scopes, err = await panel._merge_access(
        request, server_id, "cpu", grant="proc_priority")
    if err:
        return err
    if _int(rule_id, 0) <= 0:
        return _error("That rule id is not a number.")
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), f"/api/merge/process/priority/{int(_int(rule_id, 0))}",
        "DELETE", None, None, 15, capabilities=["priority"])
    if code != 200:
        return _peer_failure(panel, code, data, msg, server)
    panel.write_log("ACTION", "PROCESS", "Remove priority rule on a linked panel",
                    actor=panel._admin_name(request), ip=panel._client_ip(request),
                    target=f"{server.get('label') or server_id}: rule {rule_id}")
    return data
