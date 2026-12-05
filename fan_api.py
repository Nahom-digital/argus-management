"""Fan control across a linked server.

The local fan routes live in panel.py because they predate the feature modules.
This module adds the remote half: a linked panel can read, set and restart the
fans of a server it manages. The local proxy checks the fan_control grant
before it asks, and the receiving panel checks that the link carries at least
one metric scope. Preparing the ThinkPad driver stays admin only on both sides.

Reading fans is open to every signed-in account locally. Over a link, an access
row with no metric scopes only shows the hardware overview, so it must not be
able to change a fan. That is why the receive routes require a real scope even
though they do not name one in particular.
"""

import asyncio
import logging
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

import DB
import System
import fan_control
import merge_servers

router = APIRouter()

# Admin links carry overview. Staff links carry one or more of the four metric
# scopes. A link with none of these is an access-only row and cannot touch fans.
FAN_SCOPES = frozenset({"overview", "cpu", "memory", "network", "disk"})


def install(app):
    app.include_router(router)


def _p():
    import panel
    return panel


def _scopes(data):
    return set((data or {}).get("scopes") or [])


def _has_scope(data):
    return bool(_scopes(data) & FAN_SCOPES)


def _peer_actor(data):
    subject = str((data or {}).get("sub") or "").strip()
    host = str((data or {}).get("hostname") or (data or {}).get("host") or "").strip()
    if subject and host:
        return f"{subject}@{host}"
    return subject or host or "linked server"


def _server_label(server, server_id):
    return str((server or {}).get("name") or (server or {}).get("host")
               or server_id or "Linked server")


def _unsupported():
    return JSONResponse(status_code=502, content={
        "error": "That panel does not support remote fan control yet. "
                 "Update it and try again.",
        "unsupported": True,
        "server_status": "connected",
    })


async def _payload(can_prepare):
    data = await asyncio.to_thread(fan_control.fans)
    temp = await asyncio.to_thread(System.cpu_temp)
    data["temp_c"] = round(temp["c"], 1) if temp else None
    # The proxy replaces both flags with the caller's local grants. On the
    # receive side a valid request is allowed to control, and only an admin
    # token may prepare the kernel driver.
    data["can_control"] = True
    data["can_prepare"] = bool(can_prepare)
    return data


def _fan_error(exc):
    return JSONResponse(status_code=400, content={"ok": False, "error": str(exc)})


def _fan_failure():
    return JSONResponse(status_code=500, content={
        "ok": False, "error": "Could not change the fan speed."})


# ---------------------------------------------------------------------------
# Receive side: this panel is the one with the hardware
# ---------------------------------------------------------------------------
@router.get("/api/merge/fans")
async def api_merge_fans(request: Request):
    panel = _p()
    data, err = await panel._merge_incoming(request)
    if err:
        return err
    if not _has_scope(data):
        return JSONResponse(status_code=401, content={
            "error": "That link has no hardware access on this server."})
    try:
        return await _payload(data.get("role") == "admin")
    except Exception:
        logging.exception("remote fan discovery failed")
        return JSONResponse(status_code=500, content={"error": "Could not read the fans."})


@router.post("/api/merge/fans/{fan_id}/mode")
async def api_merge_fan_mode(request: Request, fan_id: str):
    panel = _p()
    data, err = await panel._merge_incoming(request)
    if err:
        return err
    if not _has_scope(data):
        return JSONResponse(status_code=401, content={
            "error": "That link has no hardware access on this server."})
    if not merge_servers.has_capability(data, "fan"):
        return JSONResponse(status_code=403, content={
            "error": "That link cannot change fan speeds."})
    body = await panel._json_body(request)
    mode = str(body.get("mode", "")).lower()
    if mode not in ("auto", "manual"):
        return JSONResponse(status_code=400, content={
            "ok": False, "error": "Mode must be auto or manual."})
    try:
        fan = await asyncio.to_thread(fan_control.set_mode, fan_id, mode,
                                      body.get("duty"))
    except fan_control.FanError as e:
        return _fan_error(e)
    except Exception:
        logging.exception("remote fan mode change failed")
        return _fan_failure()
    panel.write_log("ACTION", "FAN", "Set fan mode for a linked panel",
                    actor=_peer_actor(data), ip=panel._client_ip(request),
                    target=fan.get("label", fan_id),
                    detail=f"{mode} {body.get('duty', '')}".strip())
    return {"ok": True, "fan": fan}


@router.post("/api/merge/fans/{fan_id}/restart")
async def api_merge_fan_restart(request: Request, fan_id: str):
    panel = _p()
    data, err = await panel._merge_incoming(request)
    if err:
        return err
    if not _has_scope(data):
        return JSONResponse(status_code=401, content={
            "error": "That link has no hardware access on this server."})
    if not merge_servers.has_capability(data, "fan"):
        return JSONResponse(status_code=403, content={
            "error": "That link cannot change fan speeds."})
    try:
        result = await asyncio.to_thread(fan_control.restart, fan_id)
    except fan_control.FanError as e:
        return _fan_error(e)
    except Exception:
        logging.exception("remote fan restart failed")
        return JSONResponse(status_code=500, content={
            "ok": False, "error": "Could not restart the fan."})
    panel.write_log("ACTION" if result.get("spinning") else "ERROR", "FAN",
                    "Restart fan for a linked panel", actor=_peer_actor(data),
                    ip=panel._client_ip(request),
                    target=result.get("fan", {}).get("label", fan_id),
                    detail=f"rpm {result.get('rpm_before')} -> {result.get('rpm_after')}")
    return result


@router.post("/api/merge/fans/prepare")
async def api_merge_fans_prepare(request: Request):
    panel = _p()
    data, err = await panel._merge_incoming(request)
    if err:
        return err
    if not _has_scope(data):
        return JSONResponse(status_code=401, content={
            "error": "That link has no hardware access on this server."})
    if not merge_servers.has_capability(data, "fan_prepare"):
        return JSONResponse(status_code=403, content={
            "error": "That link cannot prepare the fan driver."})
    if data.get("role") != "admin":
        return JSONResponse(status_code=403, content={
            "ok": False, "error": "Only an admin link can prepare the fan driver."})
    try:
        result = await asyncio.to_thread(fan_control.prepare_thinkpad)
    except fan_control.FanError as e:
        return _fan_error(e)
    except Exception:
        logging.exception("remote fan driver preparation failed")
        return JSONResponse(status_code=500, content={
            "ok": False, "error": "Could not enable fan control."})
    panel.write_log("ACTION" if result.get("ok") else "ERROR", "FAN",
                    "Enable fan control for a linked panel",
                    actor=_peer_actor(data), ip=panel._client_ip(request),
                    detail=result.get("message", ""))
    return result


# ---------------------------------------------------------------------------
# Proxy side: this panel is asking the peer
# ---------------------------------------------------------------------------
async def _peer_call(request, server_id, path, method, body, grant, admin_only,
                     timeout, capabilities=None):
    panel = _p()
    perms, server, scopes, err = await panel._merge_access(
        request, server_id, admin_only=admin_only, grant=grant)
    if err:
        return None, None, err
    if not (set(scopes) & FAN_SCOPES):
        return None, None, JSONResponse(status_code=403, content={
            "error": "That account has no hardware access on that server."})
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), path, method, body, None, timeout,
        capabilities=capabilities)
    if code == 404:
        return None, None, _unsupported()
    if code != 200:
        return None, None, panel._merge_failure(code, data, msg, server)
    return data, server, None


@router.get("/api/merge/server/{server_id}/fans")
async def api_remote_fans(request: Request, server_id: str):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    data, server, err = await _peer_call(
        request, server_id, "/api/merge/fans", "GET", None, None, False, 10)
    if err:
        return err
    perms = await panel._current_permissions(request)
    if isinstance(data, dict):
        data["can_control"] = bool(perms.get("fan_control"))
        data["can_prepare"] = panel._is_admin(perms)
        data["server_name"] = _server_label(server, server_id)
    return data


@router.post("/api/merge/server/{server_id}/fans/{fan_id}/mode")
async def api_remote_fan_mode(request: Request, server_id: str, fan_id: str):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    body = await panel._json_body(request)
    payload = {"mode": str(body.get("mode") or "").lower()}
    if "duty" in body:
        payload["duty"] = body.get("duty")
    data, server, err = await _peer_call(
        request, server_id,
        f"/api/merge/fans/{quote(fan_id, safe='')}/mode", "POST", payload,
        "fan_control", False, 20, capabilities=["fan"])
    if err:
        return err
    if isinstance(data, dict) and data.get("ok"):
        panel.write_log("ACTION", "FAN", "Set fan mode on a linked server",
                        actor=panel._admin_name(request),
                        ip=panel._client_ip(request),
                        target=f"{_server_label(server, server_id)} {fan_id}",
                        detail=f"{payload['mode']} {payload.get('duty', '')}".strip())
    return data


@router.post("/api/merge/server/{server_id}/fans/{fan_id}/restart")
async def api_remote_fan_restart(request: Request, server_id: str, fan_id: str):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    data, server, err = await _peer_call(
        request, server_id,
        f"/api/merge/fans/{quote(fan_id, safe='')}/restart", "POST", {},
        "fan_control", False, 20, capabilities=["fan"])
    if err:
        return err
    if isinstance(data, dict):
        panel.write_log("ACTION" if data.get("spinning") else "ERROR", "FAN",
                        "Restart fan on a linked server",
                        actor=panel._admin_name(request),
                        ip=panel._client_ip(request),
                        target=f"{_server_label(server, server_id)} {fan_id}",
                        detail=f"rpm {data.get('rpm_before')} -> {data.get('rpm_after')}")
    return data


@router.post("/api/merge/server/{server_id}/fans/prepare")
async def api_remote_fans_prepare(request: Request, server_id: str):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    data, server, err = await _peer_call(
        request, server_id, "/api/merge/fans/prepare", "POST", {},
        None, True, 30, capabilities=["fan_prepare"])
    if err:
        return err
    if isinstance(data, dict):
        panel.write_log("ACTION" if data.get("ok") else "ERROR", "FAN",
                        "Enable fan control on a linked server",
                        actor=panel._admin_name(request),
                        ip=panel._client_ip(request),
                        target=_server_label(server, server_id),
                        detail=data.get("message", ""))
    return data
