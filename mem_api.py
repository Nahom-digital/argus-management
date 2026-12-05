"""Memory detail routes: a bounded memory map for one process, and a tree kill.

The Memory drill-down is the only view that reads /proc/<pid>/maps and
/proc/<pid>/smaps_rollup, and it is the only one that offers to stop a whole
piece of software rather than one pid. Both live here so the CPU and Network
views cannot grow a second, subtly different version.

The parser is a plain function over file contents, and the reader takes a
/proc root, so a fake tree in a test exercises the same code path as the real
one. Nothing here imports panel at module scope: _p() keeps the import lazy so
there is no cycle, and a test can monkeypatch the panel helpers.

The response is capped on purpose. A large process can map tens of thousands
of regions, and the drawer cannot render them without freezing. The cap covers
the region list; the totals and the per-path aggregate still cover every line.
"""

import asyncio
import os

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

import proc_control

router = APIRouter()

PROC_ROOT = "/proc"
MAX_REGIONS = 400          # region rows handed to the drawer
MAX_PATHS = 120            # distinct paths in the aggregate, largest first
MAX_MAP_BYTES = 8 * 1024 * 1024
MAX_MAP_LINES = 40000
ANONYMOUS = "(anonymous)"


def install(app):
    app.include_router(router)


def _p():
    import panel
    return panel


def _psutil():
    import psutil
    return psutil


# ---------------------------------------------------------------------------
# /proc parsing, kept free of psutil so a fake tree is enough to test it
# ---------------------------------------------------------------------------
def _hex(value):
    try:
        return int(value, 16)
    except (TypeError, ValueError):
        return None


def _map_line(line):
    """One /proc/<pid>/maps line into a region, or None when it is malformed.

    A line is start-end perms offset dev inode [path]. The path may contain
    spaces, so the rest of the line is kept whole. Size in kB comes from the
    address range, because maps does not print one.
    """
    parts = line.split(None, 5)
    if len(parts) < 5:
        return None
    span, perms, offset, dev, inode = parts[:5]
    path = parts[5].strip() if len(parts) > 5 else ""
    if "-" not in span or len(perms) < 4:
        return None
    start_text, _, end_text = span.partition("-")
    start, end = _hex(start_text), _hex(end_text)
    if start is None or end is None or end < start:
        return None
    kb = (end - start) // 1024
    return {
        "range": span,
        "perms": perms,
        "offset": offset,
        "dev": dev,
        "inode": inode,
        "path": path or ANONYMOUS,
        "kb": kb,
        # maps marks a private mapping with a p in the fourth position. A
        # shared mapping is not this process's cost, so it adds nothing here.
        "private_kb": kb if perms[3] == "p" else 0,
    }


def parse_maps(text, max_regions=MAX_REGIONS, max_paths=MAX_PATHS):
    """Parse maps text into a bounded region list and a per-path aggregate.

    The aggregate and the totals are built from every line, so capping the
    list never shrinks the headline numbers.
    """
    regions = []
    by_path = {}
    total_kb = 0
    seen = 0
    capped = False
    for line in (text or "").splitlines():
        if seen >= MAX_MAP_LINES:
            capped = True
            break
        seen += 1
        region = _map_line(line)
        if region is None:
            continue
        total_kb += region["kb"]
        entry = by_path.get(region["path"])
        if entry is None:
            entry = {"path": region["path"], "kb": 0, "private_kb": 0,
                     "regions": 0}
            by_path[region["path"]] = entry
        entry["kb"] += region["kb"]
        entry["private_kb"] += region["private_kb"]
        entry["regions"] += 1
        if len(regions) < max_regions:
            regions.append(region)
    count = sum(entry["regions"] for entry in by_path.values())
    paths = sorted(by_path.values(), key=lambda row: row["kb"], reverse=True)
    return {
        "regions": regions,
        "by_path": paths[:max_paths],
        "path_count": len(paths),
        "paths_truncated": len(paths) > max_paths,
        "region_count": count,
        "map_kb": total_kb,
        "truncated": capped or count > max_regions,
    }


def parse_smaps_rollup(text):
    """smaps_rollup into byte totals.

    PSS is the fair total, because a page shared by five processes is charged
    a fifth here. USS is the private clean and dirty pages together, and swap
    is what the process has pushed out of memory. An unreadable or empty file
    leaves every value as None rather than 0, which would read as "no memory".
    """
    kb = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[0].endswith(":"):
            continue
        try:
            kb[parts[0][:-1]] = int(parts[1])
        except (TypeError, ValueError):
            continue

    def byte_value(name):
        value = kb.get(name)
        return None if value is None else value * 1024

    private = None
    if "Private_Clean" in kb or "Private_Dirty" in kb:
        private = (kb.get("Private_Clean", 0) + kb.get("Private_Dirty", 0)) * 1024
    shared = None
    if "Shared_Clean" in kb or "Shared_Dirty" in kb:
        shared = (kb.get("Shared_Clean", 0) + kb.get("Shared_Dirty", 0)) * 1024
    return {
        "readable": bool(kb),
        "rss": byte_value("Rss"),
        "pss": byte_value("Pss"),
        "uss": private,
        "swap": byte_value("Swap"),
        "private": private,
        "shared": shared,
        "pss_anon": byte_value("Pss_Anon"),
        "pss_file": byte_value("Pss_File"),
        "pss_shmem": byte_value("Pss_Shmem"),
    }


def read_proc_bytes(pid, name, proc_root=PROC_ROOT):
    """Bounded read of one /proc/<pid>/<name> file. Returns (bytes, cut)."""
    try:
        path = os.path.join(str(proc_root), str(int(pid)), str(name))
        with open(path, "rb") as handle:
            raw = handle.read(MAX_MAP_BYTES)
    except (OSError, TypeError, ValueError):
        return b"", False
    return raw, len(raw) >= MAX_MAP_BYTES


def read_proc_text(pid, name, proc_root=PROC_ROOT):
    """A missing file or a permission error comes back as an empty string."""
    raw, _cut = read_proc_bytes(pid, name, proc_root)
    return raw.decode("utf-8", "replace")


def build_maps_report(pid, maps_text="", rollup_text="", basics=None,
                      max_regions=MAX_REGIONS):
    """Assemble the drawer payload from file contents. Pure and testable."""
    report = dict(basics or {})
    parsed = parse_maps(maps_text, max_regions=max_regions)
    totals = parse_smaps_rollup(rollup_text)
    report["pid"] = pid
    report["regions"] = parsed["regions"]
    report["by_path"] = parsed["by_path"]
    report["path_count"] = parsed["path_count"]
    report["paths_truncated"] = parsed["paths_truncated"]
    report["region_count"] = parsed["region_count"]
    report["map_kb"] = parsed["map_kb"]
    report["truncated"] = parsed["truncated"]
    report["maps_readable"] = parsed["region_count"] > 0
    for key in ("pss", "rss", "uss", "swap"):
        if totals.get(key) is not None:
            report[key] = totals[key]
    report["totals"] = {key: totals.get(key) for key in
                        ("rss", "pss", "uss", "swap", "private", "shared",
                         "pss_anon", "pss_file", "pss_shmem")}
    report["totals_source"] = "smaps_rollup" if totals.get("readable") else "psutil"
    return report


def maps_report(pid, proc_root=PROC_ROOT, basics=None, max_regions=MAX_REGIONS):
    """Read the two files under proc_root and build the payload.

    No psutil call lives below this line, so pointing proc_root at a temporary
    folder runs exactly the same parsing the real request runs.
    """
    maps_raw, maps_cut = read_proc_bytes(pid, "maps", proc_root)
    rollup_raw, _rollup_cut = read_proc_bytes(pid, "smaps_rollup", proc_root)
    report = build_maps_report(pid, maps_raw.decode("utf-8", "replace"),
                               rollup_raw.decode("utf-8", "replace"),
                               basics=basics, max_regions=max_regions)
    report["truncated"] = bool(report.get("truncated") or maps_cut)
    return report


def count_children(pid):
    """How many descendants a tree kill would stop, or None when unknown.

    Only public psutil calls. A process that exits between the table and the
    click has no children to count, and None lets the confirmation say the
    count was not available rather than inventing a zero.
    """
    psutil = _psutil()
    try:
        return len(psutil.Process(pid).children(recursive=True))
    except psutil.NoSuchProcess:
        return None
    except psutil.AccessDenied:
        return None
    except OSError:
        return None


def process_maps(pid, proc_root=PROC_ROOT, max_regions=MAX_REGIONS):
    """The validated entry point used by the routes."""
    pid = proc_control.validate_pid(pid)
    basics = proc_control.process_info(pid)
    report = maps_report(pid, proc_root=proc_root, basics=basics,
                         max_regions=max_regions)
    report["children"] = count_children(pid)
    return report


def pid_confirmed(confirm, pid):
    """The browser echoes the pid it showed in the dialog.

    A bare true is deliberately not accepted: it proves only that a dialog was
    open, not which process the person meant.
    """
    try:
        return int(confirm) == int(pid)
    except (TypeError, ValueError):
        return False


def _proc_error(exc):
    text = str(exc) or "That process cannot be read."
    status = 404 if "no longer running" in text.lower() else 400
    return JSONResponse(status_code=status, content={"error": text})


# ---------------------------------------------------------------------------
# Shared action bodies
# ---------------------------------------------------------------------------
async def _kill_tree(panel, body, actor, ip):
    try:
        pid = proc_control.validate_pid((body or {}).get("pid"))
    except proc_control.ProcError as e:
        return _proc_error(e)
    if not pid_confirmed((body or {}).get("confirm"), pid):
        return JSONResponse(status_code=400, content={
            "error": "Echo the process id in confirm to stop that tree."})
    try:
        info = await asyncio.to_thread(proc_control.process_info, pid)
    except proc_control.ProcError as e:
        return _proc_error(e)
    children = await asyncio.to_thread(count_children, pid)
    try:
        report = await asyncio.to_thread(proc_control.kill_process, pid, True,
                                         expected_start=(body or {}).get("start"))
    except proc_control.ProcError as e:
        return _proc_error(e)
    except Exception:
        return JSONResponse(status_code=500, content={
            "error": "The process tree could not be stopped."})
    name = (info.get("name") or "")[:120]
    user = (info.get("user") or "")[:80]
    killed = report.get("pids") or []
    forced = report.get("forced") or []
    panel.write_log(
        "ACTION", "SYSTEM", "Kill the whole software", actor=actor, ip=ip,
        target=f"{name} ({pid})",
        detail=(f"user={user} children={children} pids={len(killed)} "
                f"forced={len(forced)} signal={report.get('signal')}"))
    return {
        "ok": True,
        "pid": pid,
        "name": name,
        "user": user,
        "children": children,
        "killed": killed,
        "forced": forced,
        "signal": report.get("signal"),
    }


def _peer_unsupported(code):
    """A 404 from a linked panel is an older release, not an unreachable box."""
    if code != 404:
        return None
    return JSONResponse(status_code=502, content={
        "error": "That panel does not support this action yet. Update it and try again.",
        "server_status": "connected",
        "upstream": 404})


# ---------------------------------------------------------------------------
# Local routes
# ---------------------------------------------------------------------------
@router.get("/api/system/process/maps")
async def api_process_maps(request: Request, pid: int = 0):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    _, denied = await panel._require(request, panel._grant("cpumem_detail"))
    if denied:
        return denied
    if not pid:
        return JSONResponse(status_code=400, content={"error": "A process id is required."})
    try:
        return await asyncio.to_thread(process_maps, pid)
    except proc_control.ProcError as e:
        return _proc_error(e)
    except Exception:
        return JSONResponse(status_code=500, content={
            "error": "The memory map could not be read."})


@router.post("/api/system/process/kill-tree")
async def api_kill_tree(request: Request):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    _, denied = await panel._require(request, panel._grant("proc_kill"))
    if denied:
        return denied
    body = await panel._json_body(request)
    return await _kill_tree(panel, body, panel._admin_name(request),
                            panel._client_ip(request))


# ---------------------------------------------------------------------------
# Linked servers: this panel is the peer being asked
# ---------------------------------------------------------------------------
@router.get("/api/merge/process/maps")
async def api_merge_process_maps(request: Request, pid: int = 0):
    panel = _p()
    _, err = await panel._merge_incoming(request, required_scope="memory")
    if err:
        return err
    if not pid:
        return JSONResponse(status_code=400, content={"error": "A process id is required."})
    try:
        return await asyncio.to_thread(process_maps, pid)
    except proc_control.ProcError as e:
        return _proc_error(e)
    except Exception:
        return JSONResponse(status_code=500, content={
            "error": "The memory map could not be read."})


@router.post("/api/merge/process/kill-tree")
async def api_merge_kill_tree(request: Request):
    panel = _p()
    data, err = await panel._merge_incoming(request)
    if err:
        return err
    scopes = set(data.get("scopes") or [])
    # The memory window needs the memory scope and the CPU window needs cpu.
    # A tree kill is valid from either view, so either scope earns it.
    if not scopes & {"cpu", "memory"}:
        return JSONResponse(status_code=401, content={
            "error": "That process view is not granted."})
    if not panel.merge_servers.has_capability(data, "kill"):
        return JSONResponse(status_code=403, content={
            "error": "That link cannot control processes."})
    body = await panel._json_body(request)
    actor = f"merge:{str(data.get('iss') or '')[:12]}"
    return await _kill_tree(panel, body, actor, panel._client_ip(request))


# ---------------------------------------------------------------------------
# Linked servers: this panel asking a peer
# ---------------------------------------------------------------------------
@router.get("/api/merge/server/{server_id}/process/maps")
async def api_merge_remote_maps(request: Request, server_id: str, pid: int = 0):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, server, _, err = await panel._merge_access(
        request, server_id, "memory", grant="cpumem_detail")
    if err:
        return err
    if not pid:
        return JSONResponse(status_code=400, content={"error": "A process id is required."})
    code, data, msg = await panel.DB.run_net(
        panel.merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), f"/api/merge/process/maps?pid={int(pid)}", "GET",
        None, None, 12)
    if code != 200:
        unsupported = _peer_unsupported(code)
        if unsupported:
            return unsupported
        return panel._merge_failure(code, data, msg, server)
    return data


@router.post("/api/merge/server/{server_id}/process/kill-tree")
async def api_merge_remote_kill_tree(request: Request, server_id: str):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, server, scopes, err = await panel._merge_access(
        request, server_id, grant="proc_kill")
    if err:
        return err
    if not (set(scopes) & {"cpu", "memory"}):
        return JSONResponse(status_code=403, content={
            "error": "That account has no process access on that server."})
    body = await panel._json_body(request)
    code, data, msg = await panel.DB.run_net(
        panel.merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), "/api/merge/process/kill-tree", "POST",
        {"pid": body.get("pid"), "confirm": body.get("confirm"),
         "start": body.get("start")}, None, 15, capabilities=["kill"])
    if code != 200:
        unsupported = _peer_unsupported(code)
        if unsupported:
            return unsupported
        return panel._merge_failure(code, data, msg, server)
    if isinstance(data, dict) and data.get("ok"):
        panel.write_log(
            "ACTION", "SYSTEM", "Kill the whole software (linked)",
            actor=panel._admin_name(request), ip=panel._client_ip(request),
            target=f"{data.get('name') or ''} ({data.get('pid')})",
            detail=(f"server={server.get('name') or server_id} "
                    f"user={data.get('user')} killed={len(data.get('killed') or [])}"))
    return data
