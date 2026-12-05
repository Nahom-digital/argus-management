"""Network detail routes: per socket detail and Tap, forwarding inventory and
the reversible nginx forward stop and start, kill by socket key, and peer block.

Why a separate module: the routes are network feature code, and panel.py is one
large file that several owners edit. Handlers never import panel at module
scope, so there is no import cycle and tests can monkeypatch panel attributes.

Two rules run through the whole file:

* A browser sends a socket key and nothing else. Every handler re-reads
  System.net_connections and finds the key itself, so a forged pid or endpoint
  cannot name a target the person was never allowed to see.
* Nothing here pretends to have a kernel feature that does not exist. A socket
  has no forwarding flag, so forward stop and start act on a real nginx rule
  that points at the local port. Cloudflare tunnel routes have no reversible
  pause in this release, so they are reported and never toggled.
"""

import asyncio
import ipaddress
import logging
import os
import re

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

import System

router = APIRouter()

TARGET_PORT_RE = re.compile(r":(\d+)(?:[/?]|$)")
TUNNEL_PAUSE_NOTE = (
    "A Cloudflare tunnel route cannot be paused in this release. Removing the "
    "route is the only option today, and that loses the rule.")

# Blocking an edge address would lock the panel out of the machine it is
# showing. These are Cloudflare's published ranges.
_CLOUDFLARE_NETS = tuple(ipaddress.ip_network(cidr) for cidr in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
))


class NetError(Exception):
    """An action that cannot be done, with a message safe to show the user."""


def _p():
    import panel
    return panel


def _error(status, message):
    return JSONResponse(status_code=status, content={"error": message})


def _unsupported_peer():
    return JSONResponse(status_code=501, content={
        "error": "That panel does not support this action yet. Update it to use "
                 "Network actions from this panel.",
        "server_status": "connected"})


def _net_view(perms):
    """Reading the forwarding inventory is useful for both detail holders and
    proxy operators, so either grant opens the read only endpoint."""
    return bool(perms.get("net_detail") or perms.get("net_proxy"))


# ---------------------------------------------------------------------------
# Lookup
# ---------------------------------------------------------------------------
async def _connections(limit=600, established_only=False):
    panel = _p()
    return await panel.DB.run(System.net_connections,
                              established_only=established_only, limit=limit)


async def _lookup(key):
    """(connection row, error response) from the current socket list."""
    if not isinstance(key, str) or not 0 < len(key) <= 300:
        return None, _error(400, "A connection key is required.")
    result = await _connections()
    if not isinstance(result, dict):
        return None, _error(502, "The socket list is unavailable.")
    if result.get("error"):
        return None, _error(502, str(result["error"]))
    for conn in result.get("connections") or []:
        if conn.get("key") == key:
            return conn, None
    return None, _error(404, "That connection is no longer open.")


# ---------------------------------------------------------------------------
# Forwarding inventory
# ---------------------------------------------------------------------------
def _target_port(target):
    found = TARGET_PORT_RE.search(str(target or ""))
    return int(found.group(1)) if found else None


def _nginx_forwards():
    """Every nginx host that forwards to a port on this box.

    The rule's forward_port is the local port it sends traffic to, so a socket
    whose local port matches is the upstream this rule reaches. A hand written
    config has no spec, so the port is read from its proxy_pass target.
    """
    import nginx_proxy
    available, enabled = nginx_proxy._dirs()
    stream = nginx_proxy._stream_dir()
    rules = []
    for host in nginx_proxy.list_hosts():
        filename = host.get("file") or ""
        if not filename:
            continue
        spec = host.get("spec") or {}
        targets = []
        if spec:
            targets.append({"path": "/", "port": spec.get("forward_port")})
            for loc in spec.get("locations") or []:
                targets.append({"path": loc.get("path") or "/",
                                "port": loc.get("forward_port")})
        else:
            targets.append({"path": "/", "port": _target_port(host.get("target"))})
        ports = [{"port": int(t["port"]), "path": t["path"]}
                 for t in targets if t.get("port")]
        in_available = bool(available) and os.path.isfile(
            os.path.join(available, filename))
        in_stream = bool(stream) and os.path.isfile(
            os.path.join(stream, filename))
        can_toggle = bool(in_available and enabled and os.path.isdir(enabled))
        note = ""
        if not can_toggle:
            if in_stream:
                note = ("nginx loads this stream forward straight from its "
                        "stream directory, so there is no enabled symlink to "
                        "remove.")
            elif in_available:
                note = ("This nginx reads conf.d files directly, so a config is "
                        "live as soon as the file exists. Stop it from the "
                        "Proxy page instead.")
            else:
                note = "The panel cannot see where nginx keeps this config."
        rules.append({
            "kind": "nginx",
            "name": filename,
            "domain": host.get("domain") or "",
            "target": host.get("target") or "",
            "enabled": bool(host.get("enabled")),
            "managed": bool(host.get("managed")),
            "layout": "sites" if can_toggle else ("stream" if in_stream else "conf.d"),
            "ports": ports,
            "can_toggle": can_toggle,
            "note": note,
        })
    rules.sort(key=lambda r: (r["domain"] or r["name"]).lower())
    return rules


def _tunnel_forwards():
    panel = _p()
    import cloudflare_tunnel
    conn = panel.DB.get_connection()
    try:
        rows = cloudflare_tunnel.routes(conn)
    finally:
        panel.DB.release_connection(conn)
    rules = []
    for row in rows:
        rules.append({
            "kind": "tunnel",
            "name": row.get("hostname") or "",
            "tunnel": row.get("tunnel") or "",
            "local_host": row.get("local_host") or "",
            "enabled": True,
            "ports": [{"port": int(row.get("local_port") or 0), "path": "/"}],
            "can_toggle": False,
            "note": TUNNEL_PAUSE_NOTE,
        })
    return rules


def _forward_inventory():
    return {"nginx": _nginx_forwards(), "tunnel": _tunnel_forwards(),
            "pause": {"nginx": True, "tunnel": False}}


def _forwards_for_port(port, inventory):
    out = []
    if not port:
        return out
    for rule in (inventory.get("nginx") or []) + (inventory.get("tunnel") or []):
        matched = [p for p in rule.get("ports") or [] if p.get("port") == int(port)]
        if not matched:
            continue
        item = dict(rule)
        item["matched"] = matched
        out.append(item)
    return out


# ---------------------------------------------------------------------------
# Process basics (read only)
# ---------------------------------------------------------------------------
def _process_basics(pid):
    """Read only process facts for the details drawer.

    This deliberately does not go through proc_control.validate_pid, because
    its deny list exists to stop signals, not to hide the panel's own exe or
    start time from a read only drawer.
    """
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return None
    if pid <= 0:
        return None
    import psutil
    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            started = None
            try:
                started = proc.create_time()
            except (psutil.AccessDenied, OSError):
                pass
            out = {"pid": pid, "name": "", "user": "", "exe": "", "cmd": "",
                   "ppid": None, "state": "", "threads": None, "nice": None,
                   "started": started, "started_h": ""}
            for name, reader in (
                    ("name", proc.name),
                    ("user", proc.username),
                    ("exe", proc.exe),
                    ("ppid", proc.ppid),
                    ("state", proc.status),
                    ("threads", proc.num_threads),
                    ("nice", proc.nice),
                    ("cmd", proc.cmdline)):
                try:
                    out[name] = reader()
                except (psutil.AccessDenied, OSError):
                    continue
            if isinstance(out.get("cmd"), (list, tuple)):
                out["cmd"] = " ".join(out["cmd"])
            if started:
                import time as _time
                out["started_h"] = _time.strftime("%Y-%m-%d %H:%M:%S",
                                                  _time.localtime(started))
            return out
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Local endpoints
# ---------------------------------------------------------------------------
async def _detail_payload(conn):
    process = await asyncio.to_thread(_process_basics, conn.get("pid"))
    inventory = await asyncio.to_thread(_forward_inventory)
    return {"connection": conn, "process": process,
            "forwards": _forwards_for_port(conn.get("lport"), inventory)}


@router.get("/api/system/connection/detail")
async def api_connection_detail(request: Request, key: str = ""):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, denied = await panel._require(request, panel._grant("net_detail"))
    if denied:
        return denied
    conn, failed = await _lookup(key)
    if failed:
        return failed
    try:
        return await _detail_payload(conn)
    except Exception:
        logging.exception("connection detail failed")
        return _error(502, "That connection detail could not be read.")


@router.get("/api/system/connection/tap")
async def api_connection_tap(request: Request, key: str = ""):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, denied = await panel._require(request, panel._grant("net_detail"))
    if denied:
        return denied
    conn, failed = await _lookup(key)
    if failed:
        return failed
    try:
        process = await asyncio.to_thread(_process_basics, conn.get("pid"))
        return {"connection": conn, "process": process}
    except Exception:
        logging.exception("connection tap failed")
        return _error(502, "That connection could not be read.")


@router.get("/api/system/forward/state")
async def api_forward_state(request: Request):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, denied = await panel._require(request, _net_view)
    if denied:
        return denied
    try:
        return await asyncio.to_thread(_forward_inventory)
    except Exception:
        logging.exception("forward inventory failed")
        return _error(502, "The forwarding rules could not be read.")


def _toggle_nginx(name, action):
    """Remove or re-create the sites-enabled symlink for one nginx host.

    This is the only reversible stop nginx offers without editing the rule
    itself. A conf.d or stream layout has no enabled directory, so the action
    is refused with the reason instead of writing a half measure.
    """
    import nginx_proxy
    available, enabled = nginx_proxy._dirs()
    filename = os.path.basename(str(name or ""))
    if not filename or filename != str(name or ""):
        raise NetError("That is not an nginx config name.")
    if not available:
        raise NetError("nginx is not installed, or its layout was not recognized.")
    path = os.path.join(available, filename)
    if not os.path.isfile(path):
        stream = nginx_proxy._stream_dir()
        if stream and os.path.isfile(os.path.join(stream, filename)):
            raise NetError(
                "nginx loads this stream forward straight from its stream "
                "directory, so there is no enabled symlink to remove. Use the "
                "Proxy page to change it.")
        raise NetError("That nginx host no longer exists.")
    if not enabled or not os.path.isdir(enabled):
        raise NetError(
            "This nginx reads conf.d files directly, so a config is live as "
            "soon as the file exists. There is no reversible stop for this "
            "layout. Use the Proxy page to change the host.")
    link = os.path.join(enabled, filename)
    if action == "stop":
        if not os.path.lexists(link):
            return {"changed": False, "enabled": False,
                    "message": "That forwarding rule was already stopped."}
        if not os.path.islink(link):
            raise NetError(
                "The enabled entry is a real file, not a symlink, so the panel "
                "will not remove it.")
        os.remove(link)
    else:
        if os.path.lexists(link):
            return {"changed": False, "enabled": True,
                    "message": "That forwarding rule is already running."}
        os.symlink(path, link)
    ok, err = nginx_proxy._reload()
    if not ok:
        # Put the link back so a refused reload cannot leave nginx half changed.
        try:
            if action == "stop":
                os.symlink(path, link)
            elif os.path.islink(link):
                os.remove(link)
        except OSError:
            pass
        raise NetError(f"nginx refused the change: {err}")
    return {"changed": True, "enabled": action != "stop",
            "message": ("Forwarding stopped for " + filename) if action == "stop"
                       else ("Forwarding started for " + filename)}


@router.post("/api/system/connection/forward")
async def api_connection_forward(request: Request):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, denied = await panel._require(request, panel._grant("net_proxy"))
    if denied:
        return denied
    body = await panel._json_body(request)
    kind = str(body.get("kind") or "").strip().lower()
    name = str(body.get("name") or "").strip()
    action = str(body.get("action") or "").strip().lower()
    if action not in ("stop", "start"):
        return _error(400, "Choose stop or start.")
    if kind == "tunnel":
        return _error(400, TUNNEL_PAUSE_NOTE)
    if kind != "nginx":
        return _error(400, "That kind of forwarding is not supported here.")
    if not name:
        return _error(400, "A forwarding rule name is required.")
    actor = panel._admin_name(request)
    try:
        result = await asyncio.to_thread(_toggle_nginx, name, action)
    except NetError as e:
        panel.write_log("WARN", "NETWORK", "Forward rule change refused",
                        actor=actor, ip=panel._client_ip(request), target=name,
                        detail=str(e), status="failed")
        return _error(400, str(e))
    panel.write_log("ACTION", "NETWORK",
                    "Forward rule " + ("stopped" if action == "stop" else "started"),
                    actor=actor, ip=panel._client_ip(request), target=name,
                    detail=result.get("message") or "")
    return result


def _kill_socket(conn):
    import proc_control
    pid = conn.get("pid")
    if not pid:
        raise NetError("That socket has no owning process, so there is nothing "
                       "to stop.")
    try:
        return proc_control.kill_process(int(pid), tree=False)
    except proc_control.ProcError as e:
        raise NetError(str(e))


@router.post("/api/system/connection/kill")
async def api_connection_kill(request: Request):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, denied = await panel._require(request, panel._grant("proc_kill"))
    if denied:
        return denied
    body = await panel._json_body(request)
    conn, failed = await _lookup(body.get("key"))
    if failed:
        return failed
    actor = panel._admin_name(request)
    target = f"{conn.get('process') or 'pid ' + str(conn.get('pid'))}"
    try:
        report = await asyncio.to_thread(_kill_socket, conn)
    except NetError as e:
        panel.write_log("WARN", "NETWORK", "Kill process from Network view",
                        actor=actor, ip=panel._client_ip(request), target=target,
                        detail=str(e), status="failed")
        return _error(400, str(e))
    panel.write_log("ACTION", "NETWORK", "Kill process from Network view",
                    actor=actor, ip=panel._client_ip(request), target=target,
                    detail=(f"{conn.get('laddr')} to {conn.get('raddr')}; "
                            f"{report.get('signal')} sent" )[:400])
    return {"status": "ok", "killed": report, "process": conn.get("process"),
            "pid": conn.get("pid")}


def _peer_ip(conn):
    raddr = str(conn.get("raddr") or "")
    if not raddr:
        raise NetError("That socket has no remote address to block.")
    ip = raddr.rsplit(":", 1)[0]
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise NetError("The remote address of that socket is not a plain IP.")
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or \
            addr.is_unspecified or addr.is_private or addr.is_reserved:
        raise NetError("That peer is on this machine, a private network or not "
                       "routable, so a firewall block would be pointless or harmful.")
    if any(addr in net for net in _CLOUDFLARE_NETS):
        raise NetError("That peer is a Cloudflare edge address. Blocking it "
                       "would cut this panel off from the internet.")
    return str(addr)


def _block_peer(conn, ip, actor):
    panel = _p()
    import firewall
    db = panel.DB
    db_conn = db.get_connection()
    try:
        return firewall.block_ip(
            db_conn, ip,
            reason=f"Blocked from the Network view ({conn.get('laddr')})",
            source="network", created_by=actor)
    finally:
        db.release_connection(db_conn)


@router.post("/api/system/connection/block")
async def api_connection_block(request: Request):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    perms, denied = await panel._require(request, panel._grant("firewall_manage"))
    if denied:
        return denied
    body = await panel._json_body(request)
    conn, failed = await _lookup(body.get("key"))
    if failed:
        return failed
    try:
        ip = _peer_ip(conn)
    except NetError as e:
        return _error(400, str(e))
    actor = panel._admin_name(request)
    try:
        applied, detail = await asyncio.to_thread(_block_peer, conn, ip, actor)
    except ValueError as e:
        return _error(400, str(e))
    panel.write_log("ACTION" if applied else "WARN", "SECURITY",
                    "Block peer from Network view", actor=actor,
                    ip=panel._client_ip(request), target=ip,
                    detail=detail, status="ok" if applied else "failed")
    return {"status": "blocked" if applied else "recorded", "ip": ip,
            "applied": bool(applied), "detail": detail}


# ---------------------------------------------------------------------------
# Linked servers, receive side
# ---------------------------------------------------------------------------
@router.get("/api/merge/connection/detail")
async def api_merge_connection_detail(request: Request, key: str = ""):
    panel = _p()
    data, err = await panel._merge_incoming(request, required_scope="network")
    if err:
        return err
    conn, failed = await _lookup(key)
    if failed:
        return failed
    return await _detail_payload(conn)


@router.get("/api/merge/connection/tap")
async def api_merge_connection_tap(request: Request, key: str = ""):
    panel = _p()
    data, err = await panel._merge_incoming(request, required_scope="network")
    if err:
        return err
    conn, failed = await _lookup(key)
    if failed:
        return failed
    process = await asyncio.to_thread(_process_basics, conn.get("pid"))
    return {"connection": conn, "process": process}


@router.post("/api/merge/connection/forward")
async def api_merge_connection_forward(request: Request):
    panel = _p()
    data, err = await panel._merge_incoming(request, required_scope="network")
    if err:
        return err
    if not panel.merge_servers.has_capability(data, "forward"):
        return _error(403, "That link cannot change forwarding rules.")
    body = await panel._json_body(request)
    kind = str(body.get("kind") or "").strip().lower()
    name = str(body.get("name") or "").strip()
    action = str(body.get("action") or "").strip().lower()
    if action not in ("stop", "start"):
        return _error(400, "Choose stop or start.")
    if kind == "tunnel":
        return _error(400, TUNNEL_PAUSE_NOTE)
    if kind != "nginx" or not name:
        return _error(400, "That forwarding rule is not supported here.")
    actor = f"merge:{str(data.get('iss'))[:12]}"
    try:
        result = await asyncio.to_thread(_toggle_nginx, name, action)
    except NetError as e:
        panel.write_log("WARN", "NETWORK", "Forward rule change refused from a "
                        "linked panel", actor=actor, ip=panel._client_ip(request),
                        target=name, detail=str(e), status="failed")
        return _error(400, str(e))
    panel.write_log("ACTION", "NETWORK",
                    "Forward rule " + ("stopped" if action == "stop" else "started")
                    + " from a linked panel",
                    actor=actor, ip=panel._client_ip(request), target=name,
                    detail=result.get("message") or "")
    return result


@router.post("/api/merge/connection/kill")
async def api_merge_connection_kill(request: Request):
    panel = _p()
    data, err = await panel._merge_incoming(request, required_scope="network")
    if err:
        return err
    if not panel.merge_servers.has_capability(data, "kill"):
        return _error(403, "That link cannot control processes.")
    body = await panel._json_body(request)
    conn, failed = await _lookup(body.get("key"))
    if failed:
        return failed
    actor = f"merge:{str(data.get('iss'))[:12]}"
    try:
        report = await asyncio.to_thread(_kill_socket, conn)
    except NetError as e:
        panel.write_log("WARN", "NETWORK", "Kill process from a linked Network view",
                        actor=actor, ip=panel._client_ip(request),
                        target=str(conn.get("process") or conn.get("pid")),
                        detail=str(e), status="failed")
        return _error(400, str(e))
    panel.write_log("ACTION", "NETWORK", "Kill process from a linked Network view",
                    actor=actor, ip=panel._client_ip(request),
                    target=str(conn.get("process") or conn.get("pid")),
                    detail=(f"{conn.get('laddr')} to {conn.get('raddr')}; "
                            f"{report.get('signal')} sent")[:400])
    return {"status": "ok", "killed": report, "process": conn.get("process"),
            "pid": conn.get("pid")}


# ---------------------------------------------------------------------------
# Linked servers, proxy side
# ---------------------------------------------------------------------------
def _query(path, **params):
    from urllib.parse import urlencode
    clean = {k: v for k, v in params.items() if v not in (None, "")}
    return path + ("?" + urlencode(clean) if clean else "")


async def _call_peer(request, server_id, grant, path, method, body, timeout,
                     capabilities=None):
    panel = _p()
    perms, server, scopes, err = await panel._merge_access(
        request, server_id, "network", grant=grant)
    if err:
        return None, err
    code, data, message = await panel.DB.run_net(
        panel.merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), path, method, body, None, timeout,
        capabilities=capabilities)
    if code == 404:
        return None, _unsupported_peer()
    if code != 200:
        return None, panel._merge_failure(code, data, message, server)
    return data, None


@router.get("/api/merge/server/{server_id}/connection/detail")
async def api_merge_remote_connection_detail(request: Request, server_id: str,
                                             key: str = ""):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    data, failed = await _call_peer(
        request, server_id, "net_detail",
        _query("/api/merge/connection/detail", key=key), "GET", None, 12)
    return failed or data


@router.get("/api/merge/server/{server_id}/connection/tap")
async def api_merge_remote_connection_tap(request: Request, server_id: str,
                                          key: str = ""):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    data, failed = await _call_peer(
        request, server_id, "net_detail",
        _query("/api/merge/connection/tap", key=key), "GET", None, 12)
    return failed or data


@router.post("/api/merge/server/{server_id}/connection/forward")
async def api_merge_remote_connection_forward(request: Request, server_id: str):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    body = await panel._json_body(request)
    payload = {"kind": body.get("kind") or "", "name": body.get("name") or "",
               "action": body.get("action") or ""}
    data, failed = await _call_peer(
        request, server_id, "net_proxy", "/api/merge/connection/forward",
        "POST", payload, 30, capabilities=["forward"])
    return failed or data


@router.post("/api/merge/server/{server_id}/connection/kill")
async def api_merge_remote_connection_kill(request: Request, server_id: str):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    body = await panel._json_body(request)
    data, failed = await _call_peer(
        request, server_id, "proc_kill", "/api/merge/connection/kill",
        "POST", {"key": body.get("key") or ""}, 30, capabilities=["kill"])
    return failed or data


def install(app):
    app.include_router(router)
