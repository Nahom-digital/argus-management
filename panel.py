#!/usr/bin/env python3
# Management.py, standalone Server Management panel (systemd service: management).
#
# A self-contained FastAPI control panel that runs ALONGSIDE (and independently of)
# Main.py, reusing the existing infrastructure of the MainApp box:
#
#   * System.py   -> live server telemetry, PTY terminal, process/connection views
#   * DB.py       -> the elink Postgres pool + credentials (.env) and the shared
#                    `admin` table, so login uses the SAME username/password as Main.py
#   * .session_secret -> the SAME HMAC key, so the session cookie format is identical
#   * vendor/fonts + static_mgmt/xterm + the Main.py CSS design system so
#                    the Server / Terminal / Logs UI looks & behaves exactly like Main.py
#
# It adds: a structured `management_log` table, systemd service control, and a Logs
# view that captures SSH activity AND every action/data movement done by any user
# (logins, service control, terminal commands, security actions, HTTP access).
#
# Separate Desktop and Mobile shells are served (own chrome each) over one shared
# component set + JS, so the mobile experience mirrors the desktop one.
#
# Security model mirrors Main.py: public edge listener behind Cloudflare, a
# Cloudflare-only ingress gate, signed session-cookie gating on every route.
# NOTHING related to WELINKP2P / the trading bot is referenced here.

import os
import re
import datetime
import time
import json
import html
import hmac
import base64
import hashlib
import secrets
import asyncio
import logging
import subprocess
import tempfile
import threading
import functools
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import (HTMLResponse, JSONResponse, RedirectResponse,
                               Response, FileResponse, StreamingResponse)
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.background import BackgroundTask
import uvicorn

import DB
import System
import fan_control
import recovery
import panel_users
import ssh_vault
import vault
import cloudflare_tunnel
import firewall
import proc_api
import mem_api
import net_api
import fan_api
import proc_control
import proc_rules
import mail
import mailcow
import identity
import telegram_bot
import branding
import provision
import web_guard
import nginx_proxy
import merge_servers
from psycopg2 import sql as pg_sql

_PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
_STATIC_DIR = os.path.join(_PROJECT_DIR, "static_mgmt")

# Public path this panel is published under. MainApp owns the domain root
# (webview, webhook, bot admin), so nginx routes only <MGMT_BASE>/… here and
# strips the prefix before proxying, the routes below stay mounted at "/".
# Everything the browser is *told* to fetch (assets, API calls, redirects,
# websocket) must carry the prefix back, which is what this constant is for.
# Set MGMT_BASE="" to serve at the domain root again (must match nginx).
MGMT_BASE = os.environ.get("MGMT_BASE", "/management").rstrip("/")
_COOKIE_PATH = MGMT_BASE + "/"

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [management] %(levelname)s %(message)s")

# What host/port uvicorn actually bound (filled in __main__), so the Config tab
# can show "currently serving on …" and flag a pending restart.
SERVER_RUNTIME = {"host": None, "port": None}

# ---------------------------------------------------------------------------
# Session token, the same scheme Main.py uses, signed with the SAME secret.
# ---------------------------------------------------------------------------
def _load_jwt_secret() -> str:
    path = os.path.join(_PROJECT_DIR, ".session_secret")
    s = ""
    try:
        with open(path) as f:
            s = f.read().strip()
    except OSError:
        pass
    if s:
        try:
            os.chmod(path, 0o600)
        except OSError:
            # A read-only filesystem must not take the panel down; the secret
            # is still usable, only its mode cannot be tightened right now.
            pass
        return s
    s = os.urandom(32).hex()
    try:
        flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC
        if hasattr(os, "O_NOFOLLOW"):
            # Never truncate a symlink target planted in the install directory.
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(s)
    except OSError as e:
        # An unwritable install directory must not stop the panel from starting.
        # The in-memory secret only means sessions do not survive a restart.
        logging.error(f"could not persist the session secret: {e}")
    return s

_JWT_SECRET = _load_jwt_secret()

# --- session invalidation epoch --------------------------------------------- #
# Sessions are stateless signed tokens, so there is no server-side record to
# delete when a password changes. Instead every token records the auth epoch it
# was minted under; bumping the stored epoch retires every token in circulation
# at once. That is what makes "reset the password" actually evict an intruder.
#
# Both epochs are mirrored in memory and read on every request without touching
# the database. The lifespan primes them before the app serves anything, then a
# background task refreshes them every _EPOCH_TTL seconds. 5 seconds is tighter
# than the old 15s/10s cache windows, so a change made by another process is
# revoked at least as quickly as before. Changes made by this process update
# the cache immediately in _bump_auth_epoch/_forget_user_epoch.
_EPOCH_TTL = 5.0
_EPOCH_LOCK = threading.Lock()
_EPOCH_CACHE = {"value": 0, "ready": False}
_USER_EPOCH_CACHE = {}
_EPOCH_GENERATION = 0

def _auth_epoch() -> int:
    """Memory only: this runs for every request and must never do I/O."""
    return int(_EPOCH_CACHE["value"] or 0)

def _read_user_epochs():
    conn = DB.get_connection()
    try:
        # Includes tombstoned names. Reading only panel_user would drop a
        # deleted account and make its epoch look like 0 again on the next
        # refresh, revalidating a token that was just revoked.
        return panel_users.epoch_map(conn)
    finally:
        DB.release_connection(conn)

def _refresh_epoch_cache() -> int:
    """One DB round trip for both epoch sources. Startup and the background
    refresher call this; request handlers never do. A local bump wins over a
    slower refresh that read the database before that bump."""
    global _EPOCH_CACHE, _USER_EPOCH_CACHE
    generation = _EPOCH_GENERATION
    value = int(DB.get_setting("auth_epoch", "0") or 0)
    users = _read_user_epochs()
    with _EPOCH_LOCK:
        if generation != _EPOCH_GENERATION:
            return value
        # Swap complete objects rather than mutating the ones request threads
        # are reading. A reader sees either the old pair or the new pair.
        _EPOCH_CACHE = {"value": value, "ready": True}
        _USER_EPOCH_CACHE = dict(users)
    return value

def _prime_epoch_cache() -> bool:
    """Cold start: load before the app serves. If the database is unavailable,
    fail closed (auth is refused until a refresh succeeds) and let the
    background task retry rather than doing a blocking lookup per request."""
    global _EPOCH_CACHE, _USER_EPOCH_CACHE
    try:
        _refresh_epoch_cache()
        return True
    except Exception as e:
        with _EPOCH_LOCK:
            _EPOCH_CACHE = {"value": 0, "ready": False}
            _USER_EPOCH_CACHE = {}
        logging.error(f"session epoch cache could not be primed; failing closed: {e}")
        return False

async def _epoch_refresh_loop():
    while True:
        try:
            await asyncio.sleep(_EPOCH_TTL)
        except asyncio.CancelledError:
            return
        try:
            await DB.run(_refresh_epoch_cache)
        except asyncio.CancelledError:
            return
        except Exception as e:
            logging.warning(f"session epoch refresh failed: {e}")

def _bump_auth_epoch() -> int:
    global _EPOCH_GENERATION, _EPOCH_CACHE
    with _EPOCH_LOCK:
        nxt = int(_EPOCH_CACHE["value"] or 0) + 1
    DB.set_setting("auth_epoch", nxt)
    with _EPOCH_LOCK:
        _EPOCH_GENERATION += 1
        _EPOCH_CACHE = {"value": nxt, "ready": True}
    return nxt

# The epoch above is global: bumping it signs out everybody, which is right for
# the admin changing their own password and wrong for the admin resetting one
# staff member's. So each staff row carries its own epoch too, and a token is
# valid only while both still match. The whole table is cached in memory and
# refreshed with the global epoch.
def _user_epoch(username: str) -> int:
    """Memory only: see _auth_epoch."""
    if not username:
        return 0
    return int(_USER_EPOCH_CACHE.get(username, 0) or 0)

def _forget_user_epoch(username: str) -> None:
    """Refresh one account after an admin changed it, so a reset or narrowed
    grant set takes effect on its very next request instead of at the next
    background sweep."""
    global _EPOCH_GENERATION, _USER_EPOCH_CACHE
    if not username:
        return
    try:
        conn = DB.get_connection()
        try:
            value = panel_users.auth_epoch_for(conn, username)
        finally:
            DB.release_connection(conn)
    except Exception as e:
        logging.warning(f"could not refresh session epoch for {username}: {e}")
        return
    with _EPOCH_LOCK:
        _EPOCH_GENERATION += 1
        users = dict(_USER_EPOCH_CACHE)
        users[username] = int(value or 0)
        _USER_EPOCH_CACHE = users

# How long a signed session cookie is good for. Stated once so the cookie, the
# token claim and the row in the sessions log cannot disagree about when a
# session ends.
SESSION_TTL = 86400

def _create_session_token(username: str = "admin", sid: str = None) -> str:
    if sid is None:
        sid = secrets.token_hex(16)
    payload = json.dumps({"exp": int(time.time()) + SESSION_TTL,
                          "username": username, "sid": sid,
                          "ae": _auth_epoch(), "ue": _user_epoch(username)}).encode()
    sig = hmac.new(_JWT_SECRET.encode(), payload, hashlib.sha256).hexdigest()
    # Strip the base64 padding. The cookie value then contains no "=", so
    # Starlette does not wrap it in quotes and every client reads back the same
    # string. _get_token_data puts the padding back, so old tokens still work.
    return base64.urlsafe_b64encode(payload).decode().rstrip("=") + "." + sig

def _get_token_data(token: str):
    try:
        b64, sig = token.split(".", 1)
        b64 += "=" * (-len(b64) % 4)
        payload = base64.urlsafe_b64decode(b64)
        expected = hmac.new(_JWT_SECRET.encode(), payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(payload)
        if data.get("exp", 0) <= int(time.time()):
            return None
        # If the epoch cache could not be primed (database down at startup),
        # refuse every session until a refresh succeeds instead of treating an
        # unknown epoch as zero and accepting stale tokens.
        if not _EPOCH_CACHE.get("ready"):
            return None
        # Tokens minted before the current epoch were revoked by a password change.
        if int(data.get("ae", 0)) != _auth_epoch():
            return None
        # And tokens minted before this identity's own epoch were revoked by an
        # admin resetting that one account, without disturbing anybody else.
        if int(data.get("ue", 0)) != _user_epoch(data.get("username", "")):
            return None
        return data
    except Exception:
        return None

def _authed(request: Request) -> bool:
    return _get_token_data(request.cookies.get("session", "")) is not None

def _admin_name(request: Request) -> str:
    data = _get_token_data(request.cookies.get("session", ""))
    return (data or {}).get("username", "") if data else ""

# ---------------------------------------------------------------------------
# Cloudflare-only ingress gate (mirrors Main.py).  Source: cloudflare.com/ips/
# ---------------------------------------------------------------------------
_CLOUDFLARE_CIDRS = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)
_CLOUDFLARE_NETS = tuple(ipaddress.ip_network(c) for c in _CLOUDFLARE_CIDRS)
_LOCAL_NETS = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))
_CF_GATE_ON = True

def _is_cloudflare_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _CLOUDFLARE_NETS)

def _is_local_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _LOCAL_NETS)

def _ingress_allowed(ip: str) -> bool:
    if not _CF_GATE_ON:
        return True
    return _is_local_ip(ip) or _is_cloudflare_ip(ip)

def _hop_ip(request: Request) -> str:
    """Who connected to our edge, as the ingress gate has to judge it.

    nginx fronts this panel on loopback, so the socket peer is 127.0.0.1 and the
    peer nginx itself saw is in X-Real-IP, trustworthy only because it arrived
    over loopback. This is the value the Cloudflare gate rules on, so nothing
    softer than X-Real-IP belongs here. X-Forwarded-For in particular is a list
    any caller may prepend to, and honouring it here would let a stranger name
    their own hop and talk their way past the gate.
    """
    peer = request.client.host if request.client else ""
    if _is_local_ip(peer):
        real = request.headers.get("x-real-ip", "").strip()
        if real:
            return real
    return peer

def _client_ip(request: Request) -> str:
    """The visitor, for logging and for login blocking.

    Behind Cloudflare the hop is an edge address and the visitor is named in
    CF-Connecting-IP. Behind a plain proxy the hop is already the visitor.
    X-Forwarded-For is the last resort and is read only from a local hop,
    because getting this wrong is no longer cosmetic: with login blocking wired
    up, a deployment whose proxy sends nothing else would file every visitor
    under 127.0.0.1 and let one stranger's five failures lock everybody out.
    The rightmost entry is taken, not the leftmost: a proxy appends the address
    it saw to the end of the list, while a caller can prepend whatever it likes
    to the front. Reading the first entry lets a stranger pick their own block
    bucket and get unlimited password attempts.
    """
    hop = _hop_ip(request)
    if _is_cloudflare_ip(hop):
        cf = request.headers.get("cf-connecting-ip", "").strip()
        if cf:
            return cf
    if _is_local_ip(hop):
        seen = [p.strip() for p in
                request.headers.get("x-forwarded-for", "").split(",")]
        seen = [p for p in seen if p]
        if seen:
            return seen[-1]
    return hop

def _client_ip_ws(websocket: WebSocket) -> str:
    try:
        peer = websocket.client.host if websocket.client else "?"
        if _is_local_ip(peer):
            real = (websocket.headers.get("cf-connecting-ip", "")
                    or websocket.headers.get("x-real-ip", "")).strip()
            if real:
                return real
        return peer
    except Exception:
        return "?"

def _is_https(request: Request) -> bool:
    return request.headers.get("x-forwarded-proto", request.url.scheme) == "https"

# Only the endpoints another panel calls are exempt from the edge gate. The
# Server-page endpoints under /api/merge/server/ are browser routes and stay
# behind it: they authenticate with the ordinary session cookie.
_MERGE_REMOTE_PATHS = frozenset({
    "/api/merge/handshake", "/api/merge/status", "/api/merge/static",
    "/api/merge/stats", "/api/merge/processes", "/api/merge/connections",
    "/api/merge/files", "/api/merge/download", "/api/merge/archive",
    "/api/merge/properties", "/api/merge/rename", "/api/merge/transfer",
    "/api/merge/mkdir", "/api/merge/delete", "/api/merge/upload", "/api/merge/unlink",
    "/api/merge/fans", "/api/merge/fans/prepare",
    "/api/merge/process/detail", "/api/merge/process/kill",
    "/api/merge/process/priority", "/api/merge/process/maps",
    "/api/merge/process/kill-tree",
})
# Dynamic receive paths such as /api/merge/fans/<id>/mode. They are looked up
# by prefix so a valid fan id can never turn into a 403 at the edge gate.
_MERGE_REMOTE_PREFIXES = (
    "/api/merge/fans/", "/api/merge/process/", "/api/merge/connection/",
)

class _CloudflareOnly(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        # Panel-to-panel traffic authenticates with its own short-lived JWT,
        # not a browser session, and may arrive directly from a private LAN
        # address rather than through Cloudflare. Those paths do their own
        # signature and approval checks in the route, so the edge gate does not
        # get to refuse them before they can be verified.
        if request.url.path in _MERGE_REMOTE_PATHS or any(
                request.url.path.startswith(p) for p in _MERGE_REMOTE_PREFIXES):
            return await call_next(request)
        if not _ingress_allowed(_hop_ip(request)):
            return Response(status_code=403)
        return await call_next(request)

class _SameSiteGuard(BaseHTTPMiddleware):
    """Reject browser writes that did not come from this panel's own origin.

    The session cookie is SameSite=Lax, which already stops a plain cross-site
    form. This adds the other half: a same-site sibling or any page that can
    send a request with the cookie still attached must not reach a state
    changing API. Non-browser callers (linked panels, curl) send no Origin and
    keep working; they authenticate with a signed token or a session they were
    given directly.
    """
    UNSAFE = ("POST", "PUT", "PATCH", "DELETE")

    async def dispatch(self, request, call_next):
        if request.method not in self.UNSAFE or not request.url.path.startswith("/api/"):
            return await call_next(request)
        value = request.headers.get("origin") or request.headers.get("referer")
        if value:
            from urllib.parse import urlsplit
            host = (request.headers.get("host") or request.url.netloc).lower()
            try:
                seen = urlsplit(value).netloc.lower()
            except ValueError:
                seen = ""
            if not seen or seen != host:
                return JSONResponse(status_code=403, content={
                    "error": "That request did not come from this panel."})
        return await call_next(request)


class _BasePathStrip:
    """Accept <MGMT_BASE>/… as well as /… .

    Every route below is registered at a bare path because nginx strips the
    public prefix before proxying. Reached directly, no proxy, or a proxy that
    forwards the prefix intact, the browser asks for "<MGMT_BASE>/login" and
    "<MGMT_BASE>/static/dash.css", which 404 and leave the page unstyled. Taking
    a leading MGMT_BASE off the path here makes both shapes route identically,
    so the panel is no longer dependent on someone else rewriting URLs for it.

    Plain ASGI rather than BaseHTTPMiddleware so the terminal's websocket
    handshake gets the same treatment as HTTP requests.
    """

    def __init__(self, app, base=""):
        self.app = app
        self.base = (base or "").rstrip("/")

    async def __call__(self, scope, receive, send):
        if self.base and scope.get("type") in ("http", "websocket"):
            path = scope.get("path", "")
            if path == self.base or path.startswith(self.base + "/"):
                scope = dict(scope)
                scope["path"] = path[len(self.base):] or "/"
                raw = scope.get("raw_path")
                if raw:
                    # raw_path carries the query string in some servers; only
                    # the prefix comes off, the rest is left untouched.
                    prefix = self.base.encode()
                    if raw.startswith(prefix):
                        scope["raw_path"] = raw[len(prefix):] or b"/"
        await self.app(scope, receive, send)

# Paths that would drown the access log without telling anyone anything: the
# stylesheet, the fonts, the terminal bundle. A request for a font is not an
# event worth a row, and one page load makes a dozen of them.
_ACCESS_LOG_SKIP = ("/static/", "/assets/", "/favicon", "/ws/")

def _record_access(ip, method, path, query, status, duration_ms, ua, referer, user):
    """One row in the access log.

    The response body is deliberately not captured. Storing it would put every
    answer this panel ever gave, including admin-only ones, in a table any
    account with the Logs grant can read, and would grow without bound. The
    entry viewer already says "no response body captured" when there is none.
    """
    try:
        DB.log_http_request(ip, method, path, query, status, duration_ms,
                            ua[:400], (referer or "")[:400], user or None)
    except Exception as e:
        logging.warning(f"access log write failed: {e}")

class _AccessLog(BaseHTTPMiddleware):
    """Records every request that got past the ingress gate.

    The table and its reader already existed; nothing ever wrote to it, so the
    Access Log section of the Logs tab had been permanently empty. Logging must
    never change the outcome of a request, so every failure here is swallowed.
    """
    async def dispatch(self, request, call_next):
        started = time.monotonic()
        response = await call_next(request)
        path = request.url.path
        if any(path.startswith(skip) for skip in _ACCESS_LOG_SKIP):
            return response
        duration = int((time.monotonic() - started) * 1000)
        try:
            user = _admin_name(request) if _authed(request) else ""
        except Exception:
            user = ""
        asyncio.create_task(DB.run(
            _record_access, _client_ip(request), request.method, path,
            request.url.query, response.status_code, duration,
            request.headers.get("user-agent", ""),
            request.headers.get("referer", ""), user))
        return response

class _SecurityHeaders(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)
        h = response.headers
        h["X-Content-Type-Options"] = "nosniff"
        h["Referrer-Policy"] = "same-origin"
        h["Permissions-Policy"] = "geolocation=(), camera=(), microphone=(), payment=()"
        h["X-Frame-Options"] = "DENY"
        # A route that already set its own policy wanted a stricter one than the
        # page policy below, and this used to overwrite it. Uploaded pictures are
        # served with default-src 'none', which the app policy would have widened
        # back to script-src 'self' 'unsafe-inline' on the way out.
        if "content-security-policy" not in h:
            h["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
                "font-src 'self'; connect-src 'self' ws: wss:; "
                "frame-ancestors 'none'; base-uri 'self'; object-src 'none'"
            )
        if _is_https(request):
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

# ---------------------------------------------------------------------------
# management_log, structured event/audit table owned by this panel.
# ---------------------------------------------------------------------------
LOG_LEVELS = ("INFO", "WARN", "ERROR", "ACTION")
LOG_CATEGORIES = ("AUTH", "SERVICE", "TERMINAL", "SYSTEM", "SECURITY",
                  "PROCESS", "NETWORK", "FAN")

def ensure_management_log():
    conn = DB.get_connection()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS management_log (
            id        BIGSERIAL PRIMARY KEY,
            ts        TIMESTAMPTZ NOT NULL DEFAULT now(),
            level     VARCHAR(10)  NOT NULL DEFAULT 'INFO',
            category  VARCHAR(32)  NOT NULL DEFAULT 'SYSTEM',
            actor     VARCHAR(100) NOT NULL DEFAULT '',
            ip        VARCHAR(64)  NOT NULL DEFAULT '',
            action    VARCHAR(200) NOT NULL DEFAULT '',
            target    VARCHAR(200) NOT NULL DEFAULT '',
            detail    TEXT         NOT NULL DEFAULT '',
            status    VARCHAR(20)  NOT NULL DEFAULT 'ok'
        )
    """)
    cur.execute("CREATE INDEX IF NOT EXISTS idx_mgmt_log_ts ON management_log (ts DESC)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_mgmt_log_cat ON management_log (category)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_mgmt_log_level ON management_log (level)")
    conn.commit()
    cur.close()
    DB.release_connection(conn)

def write_log(level, category, action, actor="", ip="", target="", detail="", status="ok"):
    try:
        conn = DB.get_connection()
        cur = conn.cursor()
        cur.execute(
            """INSERT INTO management_log (level, category, actor, ip, action, target, detail, status)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
            (str(level)[:10], str(category)[:32], str(actor)[:100], str(ip)[:64],
             str(action)[:200], str(target)[:200], str(detail)[:8000], str(status)[:20]))
        conn.commit()
        cur.close()
        DB.release_connection(conn)
    except Exception as e:
        logging.warning(f"management_log write failed: {e}")

def query_logs(level="", category="", q="", limit=200):
    conn = DB.get_connection()
    cur = conn.cursor()
    where, params = [], []
    if level and level.upper() in LOG_LEVELS:
        where.append("level = %s"); params.append(level.upper())
    if category and category.upper() in LOG_CATEGORIES:
        where.append("category = %s"); params.append(category.upper())
    if q:
        where.append("(action ILIKE %s OR detail ILIKE %s OR target ILIKE %s OR actor ILIKE %s)")
        like = f"%{q}%"; params += [like, like, like, like]
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    limit = max(1, min(int(limit or 200), 1000))
    cur.execute(
        f"""SELECT id, ts, level, category, actor, ip, action, target, detail, status
            FROM management_log {clause} ORDER BY ts DESC, id DESC LIMIT {limit}""", params)
    rows = cur.fetchall()
    cur.close()
    DB.release_connection(conn)
    return [{
        "id": r[0], "ts": r[1].strftime("%Y-%m-%d %H:%M:%S") if r[1] else "",
        "level": r[2], "category": r[3], "actor": r[4], "ip": r[5],
        "action": r[6], "target": r[7], "detail": r[8], "status": r[9],
    } for r in rows]

def log_counts():
    conn = DB.get_connection()
    cur = conn.cursor()
    cur.execute("SELECT level, COUNT(*) FROM management_log GROUP BY level")
    by_level = {lvl: 0 for lvl in LOG_LEVELS}
    for lvl, n in cur.fetchall():
        by_level[lvl] = n
    cur.execute("SELECT COUNT(*) FROM management_log")
    total = cur.fetchone()[0]
    cur.close()
    DB.release_connection(conn)
    return {"total": total, "by_level": by_level}

# ---------------------------------------------------------------------------
# systemd service control.
# ---------------------------------------------------------------------------
_SVC_NAME_RE = re.compile(r"^[A-Za-z0-9@._\-]+$")
_SVC_ACTIONS = {"start", "stop", "restart", "enable", "disable"}

def _norm_service(name: str) -> str:
    name = (name or "").strip()
    if not _SVC_NAME_RE.fullmatch(name):
        return ""
    if not name.endswith(".service"):
        name += ".service"
    return name

def list_services():
    try:
        proc = subprocess.run(
            ["systemctl", "list-units", "--type=service", "--all",
             "--no-legend", "--no-pager", "--plain"],
            capture_output=True, text=True, timeout=20)
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}", "services": []}
    services = []
    for line in proc.stdout.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        unit, load, active, sub = parts[0], parts[1], parts[2], parts[3]
        desc = parts[4] if len(parts) > 4 else ""
        services.append({
            "name": unit, "short": unit[:-8] if unit.endswith(".service") else unit,
            "load": load, "active": active, "sub": sub, "description": desc,
        })
    services.sort(key=lambda s: (s["active"] != "active", s["name"].lower()))
    return {"services": services}

def service_detail(name: str):
    unit = _norm_service(name)
    if not unit:
        return {"error": "invalid service name"}
    def _run(args):
        try:
            return subprocess.run(args, capture_output=True, text=True, timeout=15).stdout.strip()
        except Exception:
            return ""
    try:
        status = subprocess.run(["systemctl", "status", unit, "--no-pager", "-n", "40"],
                                capture_output=True, text=True, timeout=15).stdout
    except Exception as e:
        status = f"{type(e).__name__}: {e}"
    return {"name": unit, "active": _run(["systemctl", "is-active", unit]),
            "enabled": _run(["systemctl", "is-enabled", unit]), "status": status}

def control_service(name: str, action: str):
    unit = _norm_service(name)
    if not unit:
        return False, "invalid service name"
    if action not in _SVC_ACTIONS:
        return False, "invalid action"
    try:
        proc = subprocess.run(["systemctl", action, unit], capture_output=True, text=True, timeout=30)
        if proc.returncode == 0:
            return True, (proc.stdout or proc.stderr or "ok").strip()
        return False, (proc.stderr or proc.stdout or "failed").strip()
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"

# ---------------------------------------------------------------------------
# SSH journald parser (ported from Main.py). Persists to the shared ssh_log
# table so history survives journald rotation; merges stored + live events.
# ---------------------------------------------------------------------------
_ACCEPTED_RE   = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+) port (?P<port>\d+)")
_FAILED_RE     = re.compile(r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+) port (?P<port>\d+)")
_INVALID_RE    = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+) port (?P<port>\d+)")
_DISCONNECT_RE = re.compile(r"Disconnected from (?:authenticating |invalid )?user (?P<user>\S+) (?P<ip>[\d.a-fA-F:]+) port (?P<port>\d+)")
_CLOSED_RE     = re.compile(r"Connection closed by (?:authenticating |invalid )?user (?P<user>\S+) (?P<ip>[\d.a-fA-F:]+) port (?P<port>\d+)")
_SESSION_RE    = re.compile(r"session (?P<state>opened|closed) for user (?P<user>\S+)")
_FINGERPRINT_RE = re.compile(r"(?P<ip>[\d.a-fA-F:]+).*?key (?P<type>[\w-]+) (?P<fp>SHA256:\S+)")
_TIMEOUT_RE    = re.compile(r"Timeout before authentication.*?from (?P<ip>[\d.a-fA-F:]+)")

def _autoblock_ssh_offenders():
    """Block addresses that have failed SSH too many times, right after fresh
    events land. Runs on the log-reading path rather than on a timer, so it has
    no background loop to keep alive, and it never raises: failing to block is
    not a reason to fail the log view the operator is looking at."""
    try:
        conn = DB.get_connection()
        try:
            newly = firewall.enforce_ssh_autoblock(conn)
        finally:
            DB.release_connection(conn)
        for entry in newly:
            write_log(
                "WARN", "SECURITY", "Auto-blocked SSH attacker", actor="system",
                target=entry["ip"],
                detail=(f"{entry['failures']} failed attempts within "
                        f"{firewall.SSH_FAIL_WINDOW_MINUTES} minutes; "
                        f"firewall: {entry['detail'] or 'applied'}"),
                status="ok" if entry["applied"] else "failed",
            )
    except Exception as e:
        logging.error(f"SSH auto-block failed: {e}")


def _parse_ssh_journal(since: str = None, limit: int = 500) -> dict:
    cmd = ["journalctl", "-u", "ssh", "--no-pager", "-o", "short-iso", "--reverse"]
    if since:
        cmd += ["--since", since]
    cmd += ["-n", str(min(limit * 4, 4000))]
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=10).decode(errors="replace")
    except Exception:
        out = ""
    events, sessions_current = [], {}
    for line in out.splitlines():
        parts = line.split(" ", 3)
        if len(parts) < 4:
            continue
        ts_raw, _host, proc_msg = parts[0], parts[1], parts[3]
        pid_m = re.search(r"\[(\d+)\]", parts[2])
        pid = int(pid_m.group(1)) if pid_m else None
        msg = proc_msg
        ev = {"ts": ts_raw, "pid": pid, "ip": None, "user": None,
              "port": None, "event": None, "method": None, "fingerprint": None}
        m = _ACCEPTED_RE.search(msg)
        if m:
            ev.update(event="ACCEPTED", ip=m.group("ip"), user=m.group("user"),
                      port=int(m.group("port")), method=m.group("method")); events.append(ev); continue
        m = _FAILED_RE.search(msg)
        if m:
            ev.update(event="FAILED", ip=m.group("ip"), user=m.group("user"),
                      port=int(m.group("port")), method=m.group("method")); events.append(ev); continue
        m = _INVALID_RE.search(msg)
        if m:
            ev.update(event="INVALID_USER", ip=m.group("ip"), user=m.group("user"),
                      port=int(m.group("port"))); events.append(ev); continue
        m = _FINGERPRINT_RE.search(msg)
        if m:
            ev.update(event="FINGERPRINT", ip=m.group("ip"),
                      fingerprint=f"{m.group('type')} {m.group('fp')}"); events.append(ev); continue
        m = _SESSION_RE.search(msg)
        if m:
            state = m.group("state")
            ev.update(event="SESSION_" + state.upper(), user=m.group("user"))
            if state == "opened" and pid:
                sessions_current[pid] = ev
            elif state == "closed" and pid:
                sessions_current.pop(pid, None)
            events.append(ev); continue
        m = _DISCONNECT_RE.search(msg) or _CLOSED_RE.search(msg)
        if m:
            ev.update(event="DISCONNECTED", ip=m.group("ip"), user=m.group("user"),
                      port=int(m.group("port"))); events.append(ev); continue
        m = _TIMEOUT_RE.search(msg)
        if m:
            ev.update(event="TIMEOUT", ip=m.group("ip")); events.append(ev)
    try:
        DB.persist_ssh_events(events)
        _autoblock_ssh_offenders()
        stored = DB.get_persisted_ssh(limit=max(limit * 4, 4000))
        seen, merged = set(), []
        for e in events + stored:
            key = (e.get("ts"), e.get("event"), e.get("ip"), e.get("user"),
                   e.get("port"), e.get("fingerprint"), e.get("pid"))
            if key in seen:
                continue
            seen.add(key); merged.append(e)
        merged.sort(key=lambda x: str(x.get("ts") or ""), reverse=True)
        events = merged
    except Exception as _e:
        logging.error(f"SSH persist/merge failed: {_e}")
    accepted = [e for e in events if e["event"] == "ACCEPTED"]
    failed = [e for e in events if e["event"] == "FAILED"]
    fingerprints = [e for e in events if e["event"] == "FINGERPRINT"]
    current = _get_current_ssh_sessions()
    ip_stats = {}
    for e in events:
        ip = e.get("ip")
        if not ip:
            continue
        s = ip_stats.setdefault(ip, {"ip": ip, "attempts": 0, "success": 0, "last_seen": e["ts"]})
        s["attempts"] += 1
        if e["event"] == "ACCEPTED":
            s["success"] += 1
        if e["ts"] > s["last_seen"]:
            s["last_seen"] = e["ts"]
    return {
        "events": events[:limit], "accepted": accepted, "failed": failed,
        "fingerprints": fingerprints, "current_sessions": current,
        "ip_stats": sorted(ip_stats.values(), key=lambda x: x["attempts"], reverse=True)[:30],
        "summary": {
            "total_events": len(events), "accepted_count": len(accepted),
            "failed_count": len(failed), "unique_ips": len(ip_stats),
            "attacker_ips": len([v for v in ip_stats.values() if v["success"] == 0]),
        },
    }

def _get_current_ssh_sessions() -> list:
    sessions = []
    try:
        out = subprocess.check_output(["ss", "-tnp"], stderr=subprocess.DEVNULL, timeout=5).decode(errors="replace")
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue
            state, laddr, raddr = parts[0], parts[3], parts[4]
            if ":22" not in laddr or state != "ESTAB":
                continue
            proc_info = parts[5] if len(parts) > 5 else ""
            pid_m = re.search(r"pid=(\d+)", proc_info)
            proc_m = re.search(r'"([^"]+)"', proc_info)
            sessions.append({"local": laddr, "remote": raddr,
                             "pid": pid_m.group(1) if pid_m else None,
                             "process": proc_m.group(1) if proc_m else "sshd"})
    except Exception:
        pass
    return sessions

# ---------------------------------------------------------------------------
# Management bind config, kept in its OWN system_settings keys so it never
# clashes with Main.py's server_host/server_port.
# ---------------------------------------------------------------------------
def get_mgmt_config():
    host = DB.get_setting("management_host", "0.0.0.0") or "0.0.0.0"
    raw = DB.get_setting("management_port", "80")
    try:
        port = int(raw)
    except (TypeError, ValueError):
        port = 80
    return host, port

def mgmt_config_view():
    host, port = get_mgmt_config()
    return {"host": host, "port": port, "default_host": "0.0.0.0", "default_port": 80,
            "public_host": getattr(System, "PUBLIC_HOST", ""),
            "running_host": SERVER_RUNTIME["host"], "running_port": SERVER_RUNTIME["port"],
            "scheme": "http"}

def set_mgmt_config(host, port):
    host = (host or "").strip()
    if not host or not System._valid_host(host):
        raise ValueError(f"Invalid host: {host}")
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise ValueError("Port must be a number")
    if not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535")
    DB.set_setting("management_host", host)
    DB.set_setting("management_port", port)
    return host, port

# ===========================================================================
# Front-end, reuses Main.py's CSS design system + icon sprite from static_mgmt.
# ===========================================================================
def _read_static(name: str) -> str:
    try:
        with open(os.path.join(_STATIC_DIR, name), encoding="utf-8") as f:
            return f.read()
    except Exception as e:
        logging.error(f"static read {name} failed: {e}")
        return ""

_ICON_SPRITE = _read_static("sprite.html")

# Runs before any stylesheet, so the saved look is already on <html> when the
# first paint happens. A blocked localStorage must not stop the page loading,
# so every read is inside one try/catch.
_THEME_BOOT = (
    "(function(){try{"
    "var s=localStorage.getItem('mgmt-style');"
    "if(s!=='brown'&&s!=='mono'&&s!=='neo') s='brown';"
    "document.documentElement.setAttribute('data-style',s);"
    "if(localStorage.getItem('theme')==='dark') document.documentElement.setAttribute('data-theme','dark');"
    "}catch(e){}})();"
)

_NAV = [("server", "Server", "ic-server"), ("config", "Config", "ic-settings"),
        ("terminal", "Terminal", "ic-monitor"), ("mail", "Mail", "ic-mail"),
        ("logs", "Logs", "ic-shield-alert")]

def _visible_nav(perms: dict):
    """Which top-level tabs this identity gets. Config is always present,
    because every signed-in person has an account page to look at; what it
    contains is decided by _config_cards()."""
    out = []
    for k, label, ic in _NAV:
        if k == "terminal" and perms.get("terminal", "none") == "none":
            continue
        if k == "logs" and not perms.get("logs_access"):
            continue
        out.append((k, label, ic))
    return out

def _config_cards(perms: dict):
    """Which Config sub-pages this identity may open, in display order.

    One card per grant, which is the whole point: a staff member granted only
    Cloudflare tunnels opens Config and finds Cloudflare Tunnel, not somebody
    else's idea of where tunnels live. Proxy, Cloudflare and the firewall used to
    share the proxy page, so two of the three grants led to an empty Config.

    Staff always get their own account card. The admin gets everything.
    """
    if perms.get("role") == "admin":
        return ["users", "server", "service", "database", "proxy", "tunnel",
                "firewall", "telegram", "themes"]
    # Themes is appearance only, so every signed-in account gets it, staff or
    # admin, with or without any other grant.
    cards = ["account", "themes"]
    for grant, key in (("svc_status", "service"), ("db_read", "database"),
                       ("net_proxy", "proxy"), ("tunnel_manage", "tunnel"),
                       ("firewall_manage", "firewall"),
                       ("telegram_manage", "telegram")):
        if perms.get(grant):
            cards.append(key)
    return cards

_CONFIG_CARD_META = {
    "account":  ("My Account", "ic-users",
                 "Your username, what you are allowed to do, and your password."),
    "users":    ("User Management", "ic-users",
                 "Create staff accounts, edit what they may do, and reset their passwords."),
    "server":   ("Server Configuration", "ic-server",
                 "Where this panel listens, and SSH access to the box."),
    "service":  ("Service", "ic-sliders-horizontal",
                 "Start, stop and inspect systemd services."),
    "database": ("Database", "ic-database",
                 "Browse and edit the tables this panel uses."),
    "proxy":    ("Proxy", "ic-globe",
                 "Reverse proxy hosts served by nginx."),
    "tunnel":   ("Cloudflare Tunnel", "ic-cloud",
                 "Publish a name on the internet without opening a port."),
    "firewall": ("Firewall", "ic-shield-alert",
                 "Which ports this server accepts, and which addresses are blocked."),
    "telegram": ("Telegram Bot", "ic-send",
                 "Run this panel from a chat, and decide who is allowed to."),
    "themes":   ("Themes", "ic-sparkles",
                 "Pick the colour theme and switch between light and dark."),
}

_CONFIG_BACK = (
    '<button class="db-action-btn config-back" onclick="configBack()">'
    '<svg class="ic"><use href="#ic-chevron-left"/></svg>Back</button>'
)

def _config_sub_users():
    return f"""
  <div class="config-sub" data-cfgsub="users" hidden>
    {_CONFIG_BACK}
    <div class="mgmt-h2">User Management</div>
    <div class="cfg-card">
      <div class="device-title">Staff accounts</div>
      <div class="settings-subtitle" style="margin:6px 0 14px;">Accounts you create for people who should not have the full admin login.</div>
      <div id="user-list"><div class="empty-state">Loading&hellip;</div></div>
    </div>
    <div class="cfg-card cfg-card-wide" style="margin-top:18px;" id="nu-card">
      <div class="device-title" id="nu-card-title">Add a user</div>
      <div class="settings-subtitle" id="nu-card-sub" style="margin:6px 0 16px;">Every permission below is off until you grant it.</div>
      <div class="field-group" id="nu-username-group"><label class="field-label" for="nu-username">Username</label>
        <div class="field-hint">Letters, digits, dot, dash and underscore. It cannot be changed afterwards.</div>
        <input class="field-input" id="nu-username" type="text" autocomplete="off" spellcheck="false"></div>
      <div class="field-group"><label class="field-label" for="nu-password">Password</label>
        <div class="field-hint" id="nu-password-hint">At least 8 characters, and not only digits.</div>
        <input class="field-input" id="nu-password" type="password" autocomplete="new-password"></div>
      <div id="nu-grants" class="grant-form"><div class="empty-state">Loading permissions&hellip;</div></div>
      <div class="nu-server-block" id="nu-server-block">
        <div class="grant-legend">Linked servers</div>
        <div class="field-hint" style="margin:0 0 10px;">Tick Access to show a server, then pick the metrics for it. Access alone shows the hardware overview.
          Remote terminal and Server Configuration stay admin-only. Disk, when ticked, is full disk access on that server.
          Use the arrows to set the order the account sees them.</div>
        <div id="nu-servers"><div class="empty-state">No linked servers yet.</div></div>
      </div>
      <div class="nu-actions">
        <button class="save-btn" id="nu-submit" onclick="submitPanelUser()">Create User</button>
        <button class="db-action-btn" id="nu-manager" type="button" onclick="applyManagerPreset()" title="Tick every operational control, including fan, kill and priority. Root terminal, database access, logs, tunnels and Telegram stay off.">Manager preset</button>
        <button class="db-action-btn" id="nu-cancel" onclick="resetUserForm()" hidden>Cancel</button>
      </div>
      <div class="save-feedback" id="nu-feedback"></div>
    </div>
  </div>"""

def _config_sub_account(perms: dict):
    """What a staff member sees under Config: their own account, nothing else.
    The grant list is rendered read-only from the same registry the admin's
    form is built from, so the two can never describe different things."""
    return f"""
  <div class="config-sub" data-cfgsub="account" hidden>
    {_CONFIG_BACK}
    <div class="mgmt-h2">My Account</div>
    <div class="cfg-card">
      <div class="device-title">Who you are</div>
      <dl class="acct-facts">
        <dt>Username</dt><dd id="acct-username">{html.escape(perms.get("username") or "")}</dd>
        <dt>Role</dt><dd id="acct-role">Staff account</dd>
      </dl>
    </div>
    <div class="cfg-card cfg-card-wide" style="margin-top:18px;">
      <div class="device-title">What you are allowed to do</div>
      <div class="settings-subtitle" style="margin:6px 0 14px;">Only an admin can change these. Ask one in person if you need more.</div>
      <div id="acct-grants" class="grant-form grant-form-readonly"><div class="empty-state">Loading&hellip;</div></div>
    </div>
  </div>"""

def _config_sub_server():
    return f"""
  <div class="config-sub" data-cfgsub="server" hidden>
    {_CONFIG_BACK}
    <div class="mgmt-h2">Server Configuration</div>
    <div class="cfg-card">
      <div class="device-title">Management Launch Configuration</div>
      <div class="settings-subtitle" style="margin:6px 0 18px;">Host and port this panel binds (HTTP). Applies on next restart of the <code>management</code> service.</div>
      <div class="field-group"><label class="field-label" for="cfg-host">Host</label>
        <div class="field-hint">Use <code>0.0.0.0</code> for every interface.</div>
        <input class="field-input" id="cfg-host" type="text" placeholder="0.0.0.0" spellcheck="false" autocomplete="off">
        <div class="host-chips" id="host-chips"></div></div>
      <div class="field-group"><label class="field-label" for="cfg-port">Port</label>
        <div class="field-hint">Standard HTTP is <code>80</code>.</div>
        <input class="field-input" id="cfg-port" type="number" min="1" max="65535" placeholder="80" autocomplete="off"></div>
      <button class="save-btn" id="cfg-save-btn" onclick="saveServerConfig()">Save Configuration</button>
      <div class="save-feedback" id="cfg-feedback"></div>
      <div class="cfg-running" id="cfg-running"></div>
    </div>
    <div class="cfg-card" style="margin-top:18px;">
      <div class="device-title">SSH access</div>
      <div class="settings-subtitle" style="margin:6px 0 16px;">The SSH daemon, a keypair for signing in as root, and whether password login is allowed at all.
        <svg class="ic" style="color:var(--danger)"><use href="#ic-triangle-alert"/></svg> If SSH is your only way in, keep another route before disabling anything here.</div>
      <div style="display:flex;align-items:center;gap:14px;flex-wrap:wrap;">
        <span class="cfg-running" id="ssh-state">Checking&hellip;</span>
        <button class="save-btn" id="ssh-toggle-btn" onclick="toggleSsh()" disabled>&hellip;</button></div>
      <div class="save-feedback" id="ssh-feedback"></div>

      <div id="ssh-key-block" style="margin-top:18px;">
        <div class="cfg-running" id="ssh-key-state">Checking for a key&hellip;</div>
        <button class="save-btn" id="ssh-genkey-btn" onclick="generateSshKey()" hidden>Generate SSH key</button>
        <div id="ssh-key-details" hidden>
          <div class="field-group"><label class="field-label">Public key</label>
            <textarea class="field-input" id="ssh-pubkey" rows="3" readonly spellcheck="false"></textarea></div>
          <button class="db-action-btn" onclick="downloadSshPrivateKey()"><svg class="ic"><use href="#ic-download"/></svg>Download private key</button>
          <div class="settings-subtitle" id="ssh-fingerprint" style="margin-top:8px;"></div>
        </div>
        <div class="save-feedback" id="ssh-key-feedback"></div>
      </div>

      <div class="field-group" style="margin-top:18px;"><label class="field-label" for="ssh-password">Root password (reference only)</label>
        <div class="field-hint">Stored encrypted for your own records. Saving it here does not change any account's real password on this server.</div>
        <input class="field-input" id="ssh-password" type="password" autocomplete="off"></div>
      <button class="save-btn" id="ssh-password-save" onclick="saveSshPassword()">Save</button>
      <div class="save-feedback" id="ssh-password-feedback"></div>

      <div class="field-group" style="margin-top:18px;">
        <label class="perm-check"><input type="checkbox" id="ssh-allow-password" onchange="toggleSshPasswordLogin()">Allow password login (uncheck for key-only)</label>
      </div>
      <div class="save-feedback" id="ssh-login-mode-feedback"></div>
    </div>

    <div class="cfg-card cfg-card-wide" style="margin-top:18px;" id="merge-add-card">
      <div class="device-title">Add servers</div>
      <div class="settings-subtitle" style="margin:6px 0 16px;">
        Manage more than one panel from here. This installation's private key is
        below: give it to the other panel's admin only when you want that panel to
        link back to this one. To add a server, paste <em>its</em> private key,
        never this one.
      </div>
      <div class="merge-identity">
        <div>
          <div class="field-label">This server</div>
          <div class="merge-id-line"><span id="merge-local-name">Loading&hellip;</span>
            <code id="merge-local-id"></code>
            <code class="merge-version-tag" id="merge-local-version"></code></div>
        </div>
        <button class="db-action-btn" onclick="copyMergeKey()"><svg class="ic"><use href="#ic-copy"/></svg>Copy private key</button>
        <button class="db-action-btn merge-danger" onclick="rotateMergeKey()" title="Every linked panel must be given the new key">Rotate key</button>
      </div>
      <div class="field-group">
        <label class="field-label" for="merge-local-key">Private key</label>
        <div class="field-hint">The other panel's admin pastes this when adding this host. Treat it like a password.</div>
        <textarea class="field-input merge-key-box" id="merge-local-key" rows="2" readonly spellcheck="false"></textarea>
      </div>

      <div class="merge-form-grid">
        <div class="field-group"><label class="field-label" for="merge-name">Name</label>
          <div class="field-hint">Shown in the server list.</div>
          <input class="field-input" id="merge-name" type="text" maxlength="120" placeholder="Office server" autocomplete="off"></div>
        <div class="field-group"><label class="field-label" for="merge-host">Host</label>
          <div class="field-hint">IP address, domain, or a full URL.</div>
          <input class="field-input" id="merge-host" type="text" placeholder="192.168.1.9" spellcheck="false" autocomplete="off"></div>
        <div class="field-group"><label class="field-label" for="merge-port">Port</label>
          <div class="field-hint">Leave empty for HTTPS on 443; use 80 for plain HTTP.</div>
          <input class="field-input" id="merge-port" type="number" min="1" max="65535" placeholder="443" autocomplete="off"></div>
        <div class="field-group"><label class="field-label" for="merge-path">Panel path</label>
          <div class="field-hint">Leave empty when the panel is at the domain root.</div>
          <input class="field-input" id="merge-path" type="text" maxlength="200" placeholder="/management" spellcheck="false" autocomplete="off"></div>
      </div>
      <div class="field-group"><label class="field-label" for="merge-key">Private key of that server</label>
        <div class="field-hint">Pasted from that panel's Server Configuration page.</div>
        <input class="field-input" id="merge-key" type="password" autocomplete="off" spellcheck="false"></div>
      <button class="save-btn" id="merge-add-btn" onclick="addLinkedServer()">Add Server</button>
      <div class="save-feedback" id="merge-add-feedback"></div>
    </div>

    <div class="cfg-card cfg-card-wide" style="margin-top:18px;">
      <div class="px-card-head">
        <div>
          <div class="device-title">Servers this panel manages</div>
          <div class="settings-subtitle" style="margin-top:6px;">A link becomes usable after the other panel's admin allows the request on that panel.</div>
        </div>
        <button class="db-action-btn" onclick="loadLinkedServers()"><svg class="ic"><use href="#ic-refresh-cw"/></svg>Refresh</button>
      </div>
      <div id="merge-server-list" style="margin-top:16px;"><div class="empty-state">Loading&hellip;</div></div>
    </div>

    <div class="cfg-card cfg-card-wide" style="margin-top:18px;">
      <div class="px-card-head">
        <div>
          <div class="device-title">Server access requests</div>
          <div class="settings-subtitle" style="margin-top:6px;">Another panel asked to access this server. It gets nothing until you allow it. Remote admins can open a root terminal here; remote staff only see the scopes their own admin grants. Allowing one does not give this panel access to that panel: add it above if you want both directions. Once allowed, only the managing panel can remove the link.</div>
        </div>
        <button class="db-action-btn" onclick="loadMergeRequests()"><svg class="ic"><use href="#ic-refresh-cw"/></svg>Refresh</button>
      </div>
      <div id="merge-request-list" style="margin-top:16px;"><div class="empty-state">Loading&hellip;</div></div>
    </div>
  </div>"""

def _config_sub_service():
    return f"""
  <div class="config-sub" data-cfgsub="service" hidden>
    {_CONFIG_BACK}
    <div class="mgmt-h2">Systemd services</div>
    <div style="display:flex;gap:8px;margin-bottom:12px;align-items:center;">
      <input id="svc-search" class="field-input" style="max-width:240px;" placeholder="filter services&hellip;">
      <button class="db-action-btn" onclick="loadServices()"><svg class="ic"><use href="#ic-refresh-cw"/></svg>Refresh</button></div>
    <div id="svc-list"><div class="empty-state">Loading&hellip;</div></div>
  </div>"""

def _config_sub_database(perms: dict):
    write = perms.get("role") == "admin"
    hint = "" if write else '<span class="cfg-running">read only</span>'
    return f"""
  <div class="config-sub" data-cfgsub="database" hidden>
    {_CONFIG_BACK}
    <div class="mgmt-h2">Database</div>
    <div style="display:flex;gap:8px;margin-bottom:12px;align-items:center;flex-wrap:wrap;">
      <select class="field-input" id="db-table-sel" style="max-width:240px;" onchange="loadDbTable()"><option value="">Pick a table&hellip;</option></select>
      <button class="db-action-btn" onclick="loadDbTables()"><svg class="ic"><use href="#ic-refresh-cw"/></svg>Refresh</button>
      {hint}
    </div>
    <div id="db-table-view"><div class="empty-state">Pick a table to browse it.</div></div>
  </div>"""

def _px_toggle(field, label, help_text, on=False):
    """A behaviour switch. These read as physical on/off because they change
    how traffic is handled, not what the host is."""
    return f"""
        <label class="px-toggle-row">
          <span class="grant-copy">
            <span class="grant-label">{label}</span>
            <span class="grant-help">{help_text}</span>
          </span>
          <span class="px-switch">
            <input type="checkbox" data-px="{field}"{" checked" if on else ""}>
            <span class="px-switch-track"><span class="px-switch-knob"></span></span>
          </span>
        </label>"""

def _px_check(field, label, help_text):
    return f"""
        <label class="px-check-row">
          <input type="checkbox" data-px="{field}">
          <span class="grant-copy">
            <span class="grant-label">{label}</span>
            <span class="grant-help">{help_text}</span>
          </span>
        </label>"""

def _config_sub_proxy(perms):
    listen_segs = "".join(
        f'<label class="grant-seg"><input type="radio" name="px-listen" '
        f'value="{value}"{" checked" if value == "https" else ""}>{label}</label>'
        for value, label in (("http", "HTTP"), ("https", "HTTPS"),
                             ("tcp", "TCP"), ("udp", "UDP")))
    forward_segs = "".join(
        f'<label class="grant-seg"><input type="radio" name="px-forward-scheme" '
        f'value="{value}"{" checked" if value == "http" else ""}>{label}</label>'
        for value, label in (("http", "HTTP"), ("https", "HTTPS")))

    return f"""
  <div class="config-sub" data-cfgsub="proxy" hidden>
    {_CONFIG_BACK}
    <div class="mgmt-h2">Proxy</div>

    <div class="cfg-card cfg-card-wide">
      <div class="px-card-head">
        <div>
          <div class="device-title">Reverse proxy hosts</div>
          <div class="settings-subtitle" style="margin-top:6px;">Every server block nginx loads. Hosts added here can be edited; hand-written ones are left alone.</div>
        </div>
        <button class="save-btn" id="px-new" type="button" onclick="openProxyForm(null)">Add proxy host</button>
      </div>
      <div id="proxy-list" style="margin-top:16px;"><div class="empty-state">Loading&hellip;</div></div>
    </div>

    <div class="cfg-card cfg-card-wide" id="px-form-card" style="margin-top:18px;" hidden>
      <div class="px-card-head">
        <div class="device-title" id="px-form-title">Add a proxy host</div>
        <button class="db-action-btn" onclick="closeProxyForm()">Cancel</button>
      </div>

      <div class="grant-group" style="margin-top:16px;">
        <div class="grant-legend">Incoming</div>
        <div class="px-row px-row-domain">
          <div class="px-field">
            <label class="field-label" for="px-listen-group">Scheme</label>
            <div class="grant-seg-group" id="px-listen-group">{listen_segs}</div>
          </div>
          <div class="px-field px-field-grow">
            <label class="field-label" for="px-domain">Domain name</label>
            <input class="field-input" id="px-domain" type="text" placeholder="app.example.com"
                   spellcheck="false" autocomplete="off">
          </div>
        </div>
        <div class="px-row" id="px-listen-port-row">
          <div class="px-field">
            <label class="field-label" for="px-listen-port">Listen port</label>
            <div class="field-hint">The port on this server the host answers on. Empty means the scheme default.</div>
            <input class="field-input" id="px-listen-port" type="number" min="1" max="65535"
                   placeholder="15432" inputmode="numeric" autocomplete="off">
          </div>
        </div>
        <div class="px-stream-note" id="px-stream-note" hidden></div>
      </div>

      <div class="grant-group">
        <div class="grant-legend">Forward to</div>
        <div class="px-row">
          <div class="px-field" id="px-forward-scheme-field">
            <label class="field-label" for="px-forward-scheme-group">Scheme</label>
            <div class="grant-seg-group" id="px-forward-scheme-group">{forward_segs}</div>
          </div>
          <div class="px-field px-field-grow">
            <label class="field-label" for="px-forward-host">Hostname or IP</label>
            <input class="field-input" id="px-forward-host" type="text" placeholder="127.0.0.1"
                   spellcheck="false" autocomplete="off">
          </div>
          <div class="px-field px-field-port">
            <label class="field-label" for="px-forward-port">Port</label>
            <input class="field-input" id="px-forward-port" type="number" min="1" max="65535"
                   placeholder="8080" inputmode="numeric" autocomplete="off">
          </div>
        </div>
      </div>

      <div class="grant-group" id="px-tls-group" hidden>
        <div class="grant-legend">HTTPS</div>
        <div class="px-check-grid">
          {_px_check("force_ssl", "Force SSL", "Send anyone arriving on HTTP to HTTPS instead.")}
          {_px_check("http2", "HTTP/2 support", "Fewer round trips for browsers that speak it.")}
          {_px_check("hsts", "HSTS enabled", "Tells browsers never to use plain HTTP for this name again.")}
          {_px_check("hsts_subdomains", "HSTS subdomains", "Extends that promise to every name under it. Only with HSTS on.")}
        </div>
      </div>

      <div class="grant-group" id="px-behaviour-group">
        <div class="grant-legend">Behaviour</div>
        {_px_toggle("cache_assets", "Cache assets",
                    "Let browsers keep images, fonts, CSS and JS for 30 days.")}
        {_px_toggle("block_exploits", "Block common exploits",
                    "Reject requests carrying the usual injection and traversal probes.")}
        {_px_toggle("websockets", "Websockets support",
                    "Pass the upgrade through so live connections stay open.", on=True)}
      </div>

      <div class="grant-group" id="px-locations-group">
        <div class="grant-legend">Custom locations</div>
        <div class="settings-subtitle" style="margin:0 0 12px;">
          Optional. Send a path under this domain somewhere else, for example
          /api to a different port. Leave empty to forward everything to one place.
        </div>
        <div id="px-locations"></div>
        <button class="db-action-btn" id="px-add-location" onclick="addProxyLocation()">
          <svg class="ic"><use href="#ic-plus"/></svg> Add a location
        </button>
      </div>

      <div class="px-form-actions">
        <button class="save-btn" id="px-save" onclick="saveProxyHost()">Save host</button>
        <div class="save-feedback" id="px-feedback"></div>
      </div>
    </div>
  </div>"""

def _config_sub_tunnel(perms):
    """Cloudflare Tunnel, on its own page.

    It is a sequence, not a set of independent switches: there is nothing to
    create until an account is connected, nothing to forward until a tunnel
    exists, and nothing to run until something is forwarded. The steps are
    numbered because the order carries that information, and each one stays
    closed until the step before it is satisfied.
    """
    return """
  <div class="config-sub" data-cfgsub="tunnel" hidden>
    """ + _CONFIG_BACK + """
    <div class="mgmt-h2">Cloudflare Tunnel</div>
    <div class="cfg-card cfg-card-wide" id="cf-card">
      <div class="px-card-head">
        <div class="settings-subtitle">
          Publish a name on the internet without opening a port. Cloudflare
          answers HTTPS at its edge and the tunnel hands the request to a port
          on this machine over plain HTTP, so the port stays closed.
        </div>
        <span class="cf-version" id="cf-version"></span>
      </div>

      <div class="cf-missing" id="cf-missing" hidden></div>

      <ol class="cf-steps" id="cf-steps">
        <li class="cf-step" id="cf-step-account">
          <div class="cf-step-head">
            <span class="cf-step-n">1</span>
            <span class="cf-step-title">Connect a Cloudflare account</span>
            <span class="cf-state" id="cf-account-state">checking</span>
          </div>
          <div class="cf-step-body">
            <div id="cf-account-idle">
              <div class="field-hint" style="margin-bottom:10px;">
                Opening the link signs this server in to your account. It only
                has to be done once.
              </div>
              <button class="save-btn" id="cf-login" onclick="tunnelLogin()">Create the link</button>
            </div>
            <div id="cf-link-row" hidden>
              <div class="cf-link-note"><span class="cf-pulse"></span>Waiting for you to finish in the browser</div>
              <div class="cf-link-box">
                <a class="cf-link" id="cf-link" href="#" target="_blank" rel="noopener noreferrer"></a>
                <button class="db-action-btn" onclick="tunnelCopyLink()">Copy link</button>
              </div>
            </div>
            <div id="cf-account-done" hidden>
              <div class="field-hint" style="margin-bottom:10px;">
                This server can manage the tunnels on your account.
              </div>
              <button class="db-action-btn cf-danger" onclick="tunnelDisconnect()">Disconnect account</button>
            </div>
            <div class="save-feedback" id="cf-account-feedback"></div>
          </div>
        </li>

        <li class="cf-step" id="cf-step-tunnel">
          <div class="cf-step-head">
            <span class="cf-step-n">2</span>
            <span class="cf-step-title">Create a tunnel</span>
            <span class="cf-state" id="cf-tunnel-state">waiting</span>
          </div>
          <div class="cf-step-body">
            <div id="cf-tunnel-list"></div>
            <div class="cf-add-row">
              <input class="field-input" id="cf-tunnel-name" type="text" maxlength="62"
                     placeholder="Tunnel name, for example home-server" autocomplete="off"
                     spellcheck="false">
              <button class="save-btn" id="cf-tunnel-create" onclick="tunnelCreate()">Create tunnel</button>
            </div>
            <div class="save-feedback" id="cf-tunnel-feedback"></div>
          </div>
        </li>

        <li class="cf-step" id="cf-step-forward">
          <div class="cf-step-head">
            <span class="cf-step-n">3</span>
            <span class="cf-step-title">Forward a hostname to a local port</span>
            <span class="cf-state" id="cf-route-state">waiting</span>
          </div>
          <div class="cf-step-body">
            <div id="cf-route-list"></div>
            <div class="cf-route-form">
              <div class="cf-field">
                <label class="field-label" for="cf-hostname">Public hostname</label>
                <input class="field-input" id="cf-hostname" type="text" maxlength="253"
                       placeholder="app.example.com" autocomplete="off" spellcheck="false">
              </div>
              <div class="cf-field">
                <label class="field-label" for="cf-local-host">Local address</label>
                <input class="field-input" id="cf-local-host" type="text" maxlength="255"
                       value="127.0.0.1" autocomplete="off" spellcheck="false">
              </div>
              <div class="cf-field cf-field-port">
                <label class="field-label" for="cf-local-port">Local port</label>
                <input class="field-input" id="cf-local-port" type="number" min="1" max="65535"
                       placeholder="8080" inputmode="numeric" autocomplete="off">
              </div>
              <button class="save-btn" id="cf-route-add" onclick="tunnelAddRoute()">Add forward</button>
            </div>
            <div class="field-hint">
              The DNS record is created at Cloudflare for you. The local side is
              plain HTTP, so the service does not need a certificate of its own.
            </div>
            <div class="save-feedback" id="cf-route-feedback"></div>
          </div>
        </li>

        <li class="cf-step" id="cf-step-run">
          <div class="cf-step-head">
            <span class="cf-step-n">4</span>
            <span class="cf-step-title">Keep the tunnel running</span>
            <span class="cf-state" id="cf-service-state">waiting</span>
          </div>
          <div class="cf-step-body">
            <div class="field-hint" style="margin-bottom:10px;" id="cf-service-note">
              Installed as a service, the tunnel comes back by itself after a reboot.
            </div>
            <div class="cf-btn-row">
              <button class="save-btn" id="cf-svc-install" onclick="tunnelService('install')">Install and start</button>
              <button class="db-action-btn" id="cf-svc-restart" onclick="tunnelService('restart')">Restart</button>
              <button class="db-action-btn" id="cf-svc-stop" onclick="tunnelService('stop')">Stop</button>
              <button class="db-action-btn cf-danger" id="cf-svc-remove" onclick="tunnelService('uninstall')">Remove service</button>
            </div>
            <div class="save-feedback" id="cf-service-feedback"></div>
          </div>
        </li>
      </ol>
    </div>
  </div>"""

def _config_sub_firewall(perms):
    """The firewall, on its own page. A proxy host opens its own inbound port as
    it is saved, so this is where that shows up as well as where a port is opened
    by hand."""
    return """
  <div class="config-sub" data-cfgsub="firewall" hidden>
    """ + _CONFIG_BACK + """
    <div class="mgmt-h2">Firewall</div>
    <div class="cfg-card cfg-card-wide">
      <div class="device-title">Firewall settings</div>
      <div class="settings-subtitle" style="margin:6px 0 4px;">
        Which ports this server accepts and which it may reach out on. A proxy
        host opens its own inbound port here automatically.
      </div>
      <div id="px-fw-status" class="px-fw-status"></div>
      <div class="px-fw-add">
        <select class="field-input px-fw-dir" id="px-fw-direction" aria-label="Direction">
          <option value="in">Inbound</option>
          <option value="out">Outbound</option>
        </select>
        <select class="field-input px-fw-proto" id="px-fw-protocol" aria-label="Protocol">
          <option value="tcp">TCP</option>
          <option value="udp">UDP</option>
        </select>
        <input class="field-input px-fw-port" id="px-fw-port" type="number" min="1" max="65535"
               placeholder="Port" inputmode="numeric" autocomplete="off">
        <input class="field-input px-fw-note" id="px-fw-note" type="text"
               placeholder="What is it for" maxlength="120" autocomplete="off">
        <button class="save-btn" id="px-fw-add" onclick="addFirewallRule()">Add rule</button>
      </div>
      <div class="save-feedback" id="px-fw-feedback"></div>
      <div class="px-fw-cols">
        <div>
          <div class="px-fw-legend">Inbound</div>
          <div id="px-fw-in"><div class="empty-state">Loading&hellip;</div></div>
        </div>
        <div>
          <div class="px-fw-legend">Outbound</div>
          <div id="px-fw-out"><div class="empty-state">Loading&hellip;</div></div>
        </div>
      </div>
      <div class="px-fw-legend" style="margin-top:20px;">Blocked addresses</div>
      <div id="px-fw-blocks"><div class="empty-state">Loading&hellip;</div></div>
    </div>
  </div>"""

def _config_sub_telegram(perms):
    """The bot, on its own page: the token, the endpoint Telegram delivers to,
    who is allowed to use it, and the conversation log every allow decision is
    made from."""
    return """
  <div class="config-sub" data-cfgsub="telegram" hidden>
    """ + _CONFIG_BACK + """
    <div class="mgmt-h2">Telegram Bot</div>

    <div class="cfg-card cfg-card-wide">
      <div class="device-title">Bot connection</div>
      <div class="settings-subtitle" style="margin:6px 0 16px;">
        BotFather gives you a token. Paste it here with the domain this panel is
        already reachable on, and Telegram is told to deliver every message to
        <code>/bot</code> on that domain. Nothing new is opened on the firewall.
      </div>
      <div class="field-group"><label class="field-label" for="tg-token">Bot token</label>
        <div class="field-hint" id="tg-token-hint">Stored encrypted at rest and never shown again after saving.</div>
        <input class="field-input" id="tg-token" type="password" autocomplete="off" spellcheck="false"
               placeholder="123456789:AA..."></div>
      <div class="field-group"><label class="field-label" for="tg-domain">Domain</label>
        <div class="field-hint">The name you already use to reach this panel, without <code>https://</code>.</div>
        <input class="field-input" id="tg-domain" type="text" autocomplete="off" spellcheck="false"
               placeholder="panel.example.com"></div>
      <div class="field-group"><label class="field-label" for="tg-notify">Notification email</label>
        <div class="field-hint">Where the bot reports what it did: strangers writing in, access granted, commands run. Leave empty for no email.</div>
        <input class="field-input" id="tg-notify" type="text" autocomplete="off" spellcheck="false"
               placeholder="you@example.com"></div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
        <button class="save-btn" id="tg-save" onclick="saveTelegram()">Save</button>
        <button class="save-btn" id="tg-connect" onclick="connectTelegram()">Connect the bot</button>
        <button class="db-action-btn" id="tg-disconnect" onclick="disconnectTelegram()">Disconnect</button>
        <button class="db-action-btn" onclick="loadTelegram()"><svg class="ic"><use href="#ic-refresh-cw"/></svg>Refresh</button>
      </div>
      <div class="save-feedback" id="tg-feedback"></div>
      <div class="cfg-running" id="tg-state" style="margin-top:12px;">Loading&hellip;</div>
    </div>

    <div class="cfg-card cfg-card-wide" style="margin-top:18px;">
      <div class="device-title">Who may use the bot</div>
      <div class="settings-subtitle" style="margin:6px 0 14px;">
        An admin gets everything this panel can do. A user gets exactly what
        their panel account is allowed, and nothing more.
      </div>
      <div id="tg-users"><div class="empty-state">Loading&hellip;</div></div>
      <div class="px-fw-add" style="margin-top:14px;">
        <input class="field-input" id="tg-add-id" type="text" inputmode="numeric"
               placeholder="Telegram ID" autocomplete="off">
        <select class="field-input" id="tg-add-role" aria-label="Role">
          <option value="user">User</option>
          <option value="admin">Admin</option>
          <option value="blocked">Blocked</option>
        </select>
        <input class="field-input" id="tg-add-user" type="text"
               placeholder="Panel account (users only)" autocomplete="off">
        <button class="save-btn" onclick="allowTelegramId()">Allow</button>
      </div>
      <div class="save-feedback" id="tg-users-feedback"></div>
    </div>

    <div class="cfg-card cfg-card-wide" style="margin-top:18px;">
      <div class="device-title">Conversation log</div>
      <div class="settings-subtitle" style="margin:6px 0 14px;">
        Every message the bot has received, whoever sent it. This is where an
        unknown Telegram ID becomes an allowed one.
      </div>
      <div id="tg-pending"></div>
      <div class="px-fw-legend" style="margin-top:16px;">All messages</div>
      <div id="tg-log"><div class="empty-state">Loading&hellip;</div></div>
      <div style="margin-top:12px;">
        <button class="db-action-btn" onclick="clearTelegramLog()"><svg class="ic"><use href="#ic-trash-2"/></svg>Clear the log</button>
      </div>
    </div>
  </div>"""

def _config_sub_themes():
    """Appearance only, for every signed-in account. The markup carries the
    three themes and the two modes; management.js owns the applying and the
    remembering, so this page needs no request of its own."""
    return f"""
  <div class="config-sub" data-cfgsub="themes" hidden>
    {_CONFIG_BACK}
    <div class="mgmt-h2">Themes</div>
    <div class="cfg-card cfg-card-wide">
      <div class="device-title">Colour theme</div>
      <div class="settings-subtitle" style="margin:6px 0 16px;">Pick the look you want. It applies straight away and is remembered in this browser, on this device only.</div>
      <div class="theme-grid" role="group" aria-label="Colour theme">
        <button type="button" class="theme-card" data-themepick="brown" data-preview="brown" aria-pressed="true" onclick="applyStyle('brown')">
          <span class="theme-strip" aria-hidden="true"><span></span><span></span><span></span><span></span></span>
          <span class="theme-card-name">Brown <span class="theme-current">Current</span></span>
          <span class="theme-card-desc">Warm cream surfaces with a deep brown accent. The original look.</span>
        </button>
        <button type="button" class="theme-card" data-themepick="mono" data-preview="mono" aria-pressed="false" onclick="applyStyle('mono')">
          <span class="theme-strip" aria-hidden="true"><span></span><span></span><span></span><span></span></span>
          <span class="theme-card-name">White and black <span class="theme-current">Current</span></span>
          <span class="theme-card-desc">Neutral white, black and gray. No warm tones anywhere.</span>
        </button>
        <button type="button" class="theme-card" data-themepick="neo" data-preview="neo" aria-pressed="false" onclick="applyStyle('neo')">
          <span class="theme-strip" aria-hidden="true"><span></span><span></span><span></span><span></span></span>
          <span class="theme-card-name">Neo <span class="theme-current">Current</span></span>
          <span class="theme-card-desc">Paper, clay and ink. Sharper edges, calmer surfaces.</span>
        </button>
      </div>
    </div>
    <div class="cfg-card cfg-card-wide" style="margin-top:18px;">
      <div class="device-title">Light or dark</div>
      <div class="settings-subtitle" style="margin:6px 0 14px;">Every theme works in both modes. The button in the top bar does the same thing.</div>
      <div class="theme-mode" role="group" aria-label="Brightness">
        <button type="button" class="theme-mode-btn" data-modepick="light" aria-pressed="true" onclick="setThemeMode('light')">Light</button>
        <button type="button" class="theme-mode-btn" data-modepick="dark" aria-pressed="false" onclick="setThemeMode('dark')">Dark</button>
      </div>
    </div>
  </div>"""

_CONFIG_SUB_BUILDERS = {
    "account": _config_sub_account,
    "users": lambda perms: _config_sub_users(),
    "server": lambda perms: _config_sub_server(),
    "service": lambda perms: _config_sub_service(),
    "database": lambda perms: _config_sub_database(perms),
    "proxy": lambda perms: _config_sub_proxy(perms),
    "tunnel": lambda perms: _config_sub_tunnel(perms),
    "firewall": lambda perms: _config_sub_firewall(perms),
    "telegram": lambda perms: _config_sub_telegram(perms),
    "themes": lambda perms: _config_sub_themes(),
}

def _config_pane_html(perms: dict) -> str:
    allowed = _config_cards(perms)
    cards = "".join(
        f'<button class="config-card" data-cfgnav="{key}" onclick="configOpen(\'{key}\')">'
        f'<svg class="ic"><use href="#{_CONFIG_CARD_META[key][1]}"/></svg>'
        f'<div class="config-card-title">{_CONFIG_CARD_META[key][0]}</div>'
        f'<div class="config-card-desc">{_CONFIG_CARD_META[key][2]}</div>'
        f'</button>'
        for key in allowed
    )
    subs = "".join(_CONFIG_SUB_BUILDERS[key](perms) for key in allowed)
    return f"""
  <div class="pane" data-pane="config"><div class="pane-scroll">
    <div id="config-menu" class="config-menu">{cards}</div>
    {subs}
  </div></div>"""

# The four panes are identical across shells (same IDs); only the chrome differs.
_PANES_TEMPLATE = """
<div class="mgmt-main">
  <!-- SERVER -->
  <div class="pane" data-pane="server"><div class="pane-scroll">
    <div class="srv-rail" id="srv-rail" hidden>
      <div class="srv-rail-copy">
        <div class="srv-rail-label">Servers</div>
        <div class="srv-rail-sub" id="srv-rail-sub">This panel, and every server you may manage.</div>
      </div>
      <div class="srv-rail-list" id="srv-rail-list"><div class="empty-state">Loading&hellip;</div></div>
    </div>
    <div class="server-inner" id="local-server-view">
    <div class="srv-grid">
      <div class="metric-card metric-clickable" onclick="openServerDetail('cpu')" title="Top processes by CPU">
        <div class="metric-head"><span class="metric-title"><svg class="ic"><use href="#ic-cpu"/></svg>CPU</span><span class="metric-now" id="m-cpu-now">0%</span></div>
        <canvas class="metric-chart" id="chart-cpu" height="70"></canvas>
        <div class="metric-foot" id="m-cpu-foot">-</div>
        <div class="core-bars" id="core-bars"></div>
      </div>
      <div class="metric-card metric-clickable" onclick="openServerDetail('mem')" title="Top processes by memory">
        <div class="metric-head"><span class="metric-title"><svg class="ic"><use href="#ic-memory-stick"/></svg>Memory</span><span class="metric-now" id="m-ram-now">0%</span></div>
        <canvas class="metric-chart" id="chart-ram" height="70"></canvas>
        <div class="metric-foot" id="m-ram-foot">-</div>
      </div>
      <div class="metric-card metric-clickable" onclick="openServerDetail('net')" title="Active connections">
        <div class="metric-head net-head"><span class="metric-title"><svg class="ic"><use href="#ic-wifi"/></svg>Network</span><span class="metric-now net-now" id="m-net-now"><span>&darr;0B/s</span><span>&uarr;0B/s</span></span></div>
        <canvas class="metric-chart" id="chart-net" height="70"></canvas>
        <div class="metric-foot" id="m-net-foot">-</div>
      </div>
      <div class="metric-card metric-clickable" onclick="openServerDetail('disk')" title="Browse, upload and download files">
        <div class="metric-head"><span class="metric-title"><svg class="ic"><use href="#ic-hard-drive"/></svg>Disk</span><span class="metric-now" id="m-disk-now">0%</span></div>
        <div class="disk-bar"><div class="disk-fill" id="disk-fill"></div></div>
        <div class="metric-foot" id="m-disk-foot">-</div>
        <div class="metric-head" style="margin-top:14px;"><span class="metric-title">Load avg</span><span class="metric-now" id="m-load-now">0.00</span></div>
        <div class="metric-foot" id="m-load-foot">1m / 5m / 15m</div>
      </div>
    </div>
    <div class="device-card">
      <div class="device-card-head">
        <div class="device-card-heading">
          <div class="device-title">Device &amp; OS</div>
          <div class="device-sub">Hardware, network and runtime at a glance.</div>
        </div>
        <span class="device-live" title="Refreshes every 15 seconds"><span class="status-dot on"></span>Live hardware</span>
      </div>
      <div class="device-grid" id="device-grid"><div class="empty-state">Loading device info&hellip;</div></div>
    </div>
  </div>

    <div class="server-inner" id="remote-server-view" hidden>
      <div class="remote-head">
        <div class="remote-head-copy">
          <div class="remote-name" id="remote-name">Linked server</div>
          <div class="remote-meta" id="remote-meta"></div>
        </div>
        <div class="remote-head-actions">
          <button class="db-action-btn" id="remote-terminal-btn" onclick="openRemoteTerminal()" hidden>
            <svg class="ic"><use href="#ic-monitor"/></svg>Terminal</button>
          <button class="db-action-btn" onclick="refreshRemoteServer()">
            <svg class="ic"><use href="#ic-refresh-cw"/></svg>Refresh</button>
        </div>
      </div>
      <div class="remote-version-warn" id="remote-version-warn" hidden></div>
      <div class="remote-down" id="remote-down" hidden></div>
      <div id="remote-live">
        <div class="srv-grid" id="remote-metric-grid">
          <div class="metric-card metric-clickable" data-remotescope="cpu"
               onclick="openRemoteDetail('cpu')" title="Top processes by CPU">
            <div class="metric-head"><span class="metric-title"><svg class="ic"><use href="#ic-cpu"/></svg>CPU</span><span class="metric-now" id="r-cpu-now">0%</span></div>
            <canvas class="metric-chart" id="r-chart-cpu" height="70"></canvas>
            <div class="metric-foot" id="r-cpu-foot">-</div>
            <div class="core-bars" id="r-core-bars"></div>
          </div>
          <div class="metric-card metric-clickable" data-remotescope="memory"
               onclick="openRemoteDetail('mem')" title="Top processes by memory">
            <div class="metric-head"><span class="metric-title"><svg class="ic"><use href="#ic-memory-stick"/></svg>Memory</span><span class="metric-now" id="r-ram-now">0%</span></div>
            <canvas class="metric-chart" id="r-chart-ram" height="70"></canvas>
            <div class="metric-foot" id="r-ram-foot">-</div>
          </div>
          <div class="metric-card metric-clickable" data-remotescope="network"
               onclick="openRemoteDetail('net')" title="Active connections">
            <div class="metric-head net-head"><span class="metric-title"><svg class="ic"><use href="#ic-wifi"/></svg>Network</span><span class="metric-now net-now" id="r-net-now"><span>&darr;0B/s</span><span>&uarr;0B/s</span></span></div>
            <canvas class="metric-chart" id="r-chart-net" height="70"></canvas>
            <div class="metric-foot" id="r-net-foot">-</div>
          </div>
          <div class="metric-card metric-clickable" data-remotescope="disk"
               onclick="openRemoteDetail('disk')" title="Browse, upload and download files">
            <div class="metric-head"><span class="metric-title"><svg class="ic"><use href="#ic-hard-drive"/></svg>Disk</span><span class="metric-now" id="r-disk-now">0%</span></div>
            <div class="disk-bar"><div class="disk-fill" id="r-disk-fill"></div></div>
            <div class="metric-foot" id="r-disk-foot">-</div>
            <div class="metric-head" style="margin-top:14px;"><span class="metric-title">Load avg</span><span class="metric-now" id="r-load-now">0.00</span></div>
            <div class="metric-foot" id="r-load-foot">1m / 5m / 15m</div>
          </div>
        </div>
        <div class="device-card">
          <div class="device-card-head">
            <div class="device-card-heading">
              <div class="device-title">Device &amp; OS</div>
              <div class="device-sub">Hardware, network and runtime at a glance. Shown for every server you can access.</div>
            </div>
            <span class="device-live" title="Refreshes every 15 seconds"><span class="status-dot on"></span>Live hardware</span>
          </div>
          <div class="device-grid" id="r-device-grid"><div class="empty-state">Loading device info&hellip;</div></div>
        </div>
      </div>
    </div>
  </div></div>

  {config_pane}

  <!-- TERMINAL -->
  <div class="pane" data-pane="terminal"><div class="pane-scroll">
    <div class="term-tabs" id="term-tabs">
      <button class="term-addbtn" id="term-add" title="Open another terminal" onclick="termAddTab()">+</button></div>
    <div class="term-canvas" id="term-canvas">
      <div class="term-stack" id="term-stack">
        <button class="term-grip" id="term-grip" type="button" title="Drag to resize the terminal" aria-label="Drag to resize the terminal"></button>
      </div>
    </div>
  </div></div>

  <!-- LOGS -->
  <!-- MAIL. Two audiences in one pane: an admin who may still have to set the
       whole thing up, and everybody else, who either has an address or does not.
       Which of those you are decides what is on the page, so the shell here is
       almost empty and the interface is built from the overview call. -->
  <div class="pane" data-pane="mail"><div class="pane-scroll">
    <div id="mail-main" hidden>
      <div class="mail-bar">
        <div class="mail-folders">
          <button class="log-cat-tab active" data-mailfolder="inbox" onclick="mailFolder('inbox')">
            <svg class="ic"><use href="#ic-inbox"/></svg>Inbox<span class="mail-count" id="mail-inbox-count"></span>
          </button>
          <button class="log-cat-tab" data-mailfolder="sent" onclick="mailFolder('sent')">
            <svg class="ic"><use href="#ic-send"/></svg>Sent
          </button>
        </div>
        <select class="field-input mail-box-pick" id="mail-box" aria-label="Mailbox"
                onchange="loadMailMessages()"></select>
        <button class="save-btn" id="mail-compose-btn" onclick="mailCompose()">
          <svg class="ic"><use href="#ic-send"/></svg>Write
        </button>
        <button class="db-action-btn" id="mail-sync-btn" onclick="mailSync()" hidden>
          <svg class="ic"><use href="#ic-refresh-cw"/></svg>Collect mail
        </button>
        <button class="db-action-btn" id="mail-settings-btn" onclick="mailToggleSettings()"
                aria-expanded="false" aria-controls="mail-setup" hidden>
          <svg class="ic"><use href="#ic-settings"/></svg>Mail settings
        </button>
      </div>

      <div class="cfg-card cfg-card-wide" id="mail-compose-card" hidden>
        <div class="px-card-head">
          <div class="device-title">New message</div>
          <button class="db-action-btn" onclick="mailCloseCompose()">Cancel</button>
        </div>
        <div class="mail-from" id="mail-from-row"></div>
        <div class="grant-group" style="margin-top:14px;">
          <div class="grant-legend">Where is it going</div>
          <div class="field-hint" style="margin:0 0 10px;">
            Internal mail is delivered inside this system and never reaches the
            relay. External mail is handed to the relay and leaves the building.
          </div>
          <div class="grant-seg-group" id="mail-route-group">
            <label class="grant-seg"><input type="radio" name="mail-route" value="internal" checked onchange="mailSyncRouteHint()">Internal</label>
            <label class="grant-seg"><input type="radio" name="mail-route" value="external" onchange="mailSyncRouteHint()">External</label>
          </div>
        </div>
        <div class="field-group" style="margin-top:16px;">
          <label class="field-label" for="mail-to">To</label>
          <input class="field-input" id="mail-to" type="email" maxlength="320"
                 placeholder="somebody@example.com" autocomplete="off" spellcheck="false">
          <div class="field-hint" id="mail-to-hint"></div>
        </div>
        <div class="field-group">
          <label class="field-label" for="mail-subject">Subject</label>
          <input class="field-input" id="mail-subject" type="text" maxlength="300" autocomplete="off">
        </div>
        <div class="field-group">
          <label class="field-label" for="mail-body">Message</label>
          <textarea class="field-input mail-body-input" id="mail-body" rows="9" maxlength="100000"></textarea>
        </div>
        <div class="px-form-actions">
          <button class="save-btn" id="mail-send" onclick="mailSend()">Send</button>
          <div class="save-feedback" id="mail-send-feedback"></div>
        </div>
      </div>

      <div class="mail-split">
        <div class="mail-list" id="mail-list"><div class="empty-state">Loading&hellip;</div></div>
        <div class="mail-read" id="mail-read">
          <div class="mail-read-nothing">
            <svg class="ic"><use href="#ic-mail"/></svg>
            <b>Nothing open</b>
            Pick a message on the left and it opens here. Unread ones carry a red dot.
          </div>
        </div>
      </div>
    </div>

    <!-- The setup sits below the mail, not above it. Until a domain exists it is
         the only thing on the page, because there is nothing else to show. Once
         mail is running it is reference material, and the button in the bar
         brings it back. -->
    <div id="mail-setup"></div>
  </div></div>

  <div class="pane" data-pane="logs"><div class="pane-scroll">
    <!-- Four numbers, one question each. The old set mixed "total events" with
         "unique IPs" and "active sessions", which answered nothing you would
         actually ask. Every tile here is scoped by the range control beside it,
         so the numbers move when you change the window. -->
    <div class="sec-range-row">
      <div class="sec-range-label">Showing</div>
      <div class="grant-seg-group" id="sec-range-group">
        <label class="grant-seg"><input type="radio" name="sec-range" value="today" checked>Today</label>
        <label class="grant-seg"><input type="radio" name="sec-range" value="3days">Last 3 days</label>
        <label class="grant-seg"><input type="radio" name="sec-range" value="week">Last week</label>
        <label class="grant-seg"><input type="radio" name="sec-range" value="month">Last month</label>
      </div>
      <button class="db-action-btn" style="margin-left:auto;" onclick="loadSecurityLogs()">
        <svg class="ic"><use href="#ic-refresh-cw"/></svg>Refresh</button>
    </div>
    <div class="srv-grid" id="sec-ssh-cards" style="margin-bottom:18px;">
      <div class="metric-card"><div class="metric-head"><span class="metric-title">SSH logins</span><span class="metric-now" style="color:var(--success)" id="sec-ssh-ok">&hellip;</span></div><div class="metric-foot" id="sec-ssh-ok-foot">successful, over SSH</div></div>
      <div class="metric-card"><div class="metric-head"><span class="metric-title">SSH failures</span><span class="metric-now" style="color:var(--danger)" id="sec-ssh-bad">&hellip;</span></div><div class="metric-foot" id="sec-ssh-bad-foot">rejected SSH attempts</div></div>
      <div class="metric-card"><div class="metric-head"><span class="metric-title">Panel logins</span><span class="metric-now" style="color:var(--success)" id="sec-web-ok">&hellip;</span></div><div class="metric-foot" id="sec-web-ok-foot">successful, in this panel</div></div>
      <div class="metric-card"><div class="metric-head"><span class="metric-title">Panel failures</span><span class="metric-now" style="color:var(--danger)" id="sec-web-bad">&hellip;</span></div><div class="metric-foot" id="sec-web-bad-foot">wrong username or password</div></div>
    </div>
    <div class="log-cat-tabs">
      <button class="log-cat-tab" data-logcat="ssh" onclick="showLogCategory('ssh')">SSH Log</button>
      <button class="log-cat-tab" data-logcat="web" onclick="showLogCategory('web')">Web Log</button>
      <button class="log-cat-tab active" data-logcat="server" onclick="showLogCategory('server')">Server Activity</button>
    </div>
    <div class="sec-cat-group" data-logcat="ssh" hidden>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;align-items:center;">
        <button class="db-action-btn sec-section-btn" data-sec="ssh-sessions" onclick="showSecSection('ssh-sessions')">Active Sessions</button>
        <button class="db-action-btn sec-section-btn" data-sec="ssh-events" onclick="showSecSection('ssh-events')">All Events</button>
        <button class="db-action-btn sec-section-btn" data-sec="ssh-accepted" onclick="showSecSection('ssh-accepted')">Successful Logins</button>
        <button class="db-action-btn sec-section-btn" data-sec="ssh-fingerprints" onclick="showSecSection('ssh-fingerprints')">Key Fingerprints</button>
        <button class="db-action-btn sec-section-btn" data-sec="ssh-top-ips" onclick="showSecSection('ssh-top-ips')">Top IPs</button>
      </div>
    </div>
    <div class="sec-cat-group" data-logcat="web" hidden>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;align-items:center;">
        <button class="db-action-btn sec-section-btn" data-sec="access-log" onclick="showSecSection('access-log')">Access Log</button>
        <button class="db-action-btn sec-section-btn" data-sec="web-sessions" onclick="showSecSection('web-sessions')">Sessions</button>
        <button class="db-action-btn sec-section-btn" data-sec="web-logs" onclick="showSecSection('web-logs')">Login Logs</button>
        <button class="db-action-btn sec-section-btn" data-sec="web-blocked" onclick="showSecSection('web-blocked')">Blocked IPs</button>
        <button class="db-action-btn sec-section-btn" data-sec="fp-blocked" onclick="showSecSection('fp-blocked')">Blocked Devices</button>
      </div>
    </div>
    <div class="sec-cat-group" data-logcat="server">
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;align-items:center;">
        <button class="db-action-btn sec-section-btn active" data-sec="panel-actions" onclick="showSecSection('panel-actions')">Panel Actions</button>
      </div>
    </div>
    <div id="sec-content"><div class="empty-state">Loading security logs&hellip;</div></div>
  </div></div>

  {account_pane}
</div>

<div id="srv-detail-overlay" onclick="if(event.target===this)closeServerDetail()">
  <div id="srv-detail-modal">
    <div id="srv-detail-head"><span id="srv-detail-title">Detail</span>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;justify-content:flex-end;">
        <button class="db-action-btn" id="srv-upload-btn" onclick="pickUploadFile()" hidden><svg class="ic"><use href="#ic-upload"/></svg>Upload</button>
        <input type="file" id="fb-upload-input" hidden multiple onchange="uploadFile(this)">
        <button class="db-action-btn" onclick="refreshServerDetail()"><svg class="ic"><use href="#ic-refresh-cw"/></svg>Refresh</button>
        <button class="db-action-btn" onclick="closeServerDetail()"><svg class="ic"><use href="#ic-x"/></svg>Close</button></div></div>
    <div id="srv-detail-body"></div>
  </div>
</div>

<div id="upload-overlay" aria-hidden="true">
  <div id="upload-modal" role="dialog" aria-modal="true" aria-labelledby="upload-title">
    <div id="upload-head">
      <div id="upload-head-copy">
        <div id="upload-title">Uploads</div>
        <div id="upload-sub">Preparing&hellip;</div>
      </div>
      <button class="db-action-btn" id="upload-close-btn" onclick="closeUploadPanel()"><svg class="ic"><use href="#ic-x"/></svg>Close</button>
    </div>
    <div id="upload-overall" data-state="active">
      <div class="upload-meter" id="upload-overall-meter" role="progressbar" aria-label="Overall upload progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0">
        <div id="upload-overall-bar"></div>
      </div>
      <div id="upload-overall-text">0 of 0 uploaded</div>
    </div>
    <div id="upload-list"></div>
    <div id="upload-foot"><span id="upload-foot-note">Keep this panel open while files upload. Closing it asks before stopping the queue.</span></div>
  </div>
</div>

<div id="upload-stop-overlay" class="app-modal-overlay" aria-hidden="true">
  <div class="app-modal" role="alertdialog" aria-modal="true" aria-labelledby="upload-stop-title">
    <div class="app-modal-title" id="upload-stop-title">Stop uploading?</div>
    <div class="app-modal-msg" id="upload-stop-msg">Some files are still uploading.</div>
    <div class="app-modal-btns">
      <button class="app-modal-btn" onclick="resolveUploadStop(false)">Keep uploading</button>
      <button class="app-modal-btn danger" onclick="resolveUploadStop(true)">Yes, stop upload</button>
    </div>
  </div>
</div>
"""

def _account_pane_html(perms: dict) -> str:
    """Reached from the picture in the top bar rather than the nav, because it is
    a rare errand, not one of the places you work.

    What is on it depends on who you are, and one card is the reason this is a
    function instead of a constant: recovery codes belong to the admin alone, so
    a staff member is not shown a card they cannot use. They are told where to go
    instead, which is a person, not a page.
    """
    is_admin = perms.get("role") == "admin"

    recovery_card = """
    <div class="cfg-card" style="margin-top:18px;">
      <div class="device-title">Recovery codes</div>
      <div class="settings-subtitle" style="margin:6px 0 16px;">Single-use codes that reset this password from the login page when you cannot sign in.
        <svg class="ic" style="color:var(--danger)"><use href="#ic-triangle-alert"/></svg> Anyone holding a code can take over the panel.</div>
      <div class="cfg-running" id="acct-codes-state">Checking&hellip;</div>
      <div class="field-group" style="margin-top:16px;"><label class="field-label" for="acct-regen-pw">Current password</label>
        <div class="field-hint">Required, because issuing new codes retires every existing one.</div>
        <input class="field-input" id="acct-regen-pw" type="password" autocomplete="current-password"></div>
      <button class="save-btn" id="acct-regen" onclick="regenerateRecoveryCodes()">Generate New Codes</button>
      <div class="save-feedback" id="acct-regen-feedback"></div>
      <div id="acct-codes-out" hidden></div>
    </div>""" if is_admin else """
    <div class="mail-empty-note" style="margin-top:18px;">
      <b>There are no recovery codes for staff accounts.</b><br>
      If you cannot sign in, ask an administrator to reset your password. They do
      it in person, which is a stronger check than a code in a file, and it means
      nothing exists that could sign in as you if it were found.
    </div>"""

    return f"""
  <div class="pane" data-pane="account"><div class="pane-scroll">
    <div class="cfg-card acct-id-card">
      <div class="acct-id-head">
        <span class="acct-face acct-face-lg" id="acct-face">
          <img id="acct-face-img" alt="" hidden><span id="acct-face-txt">&hellip;</span>
        </span>
        <div class="acct-id-copy">
          <div class="acct-id-name" id="acct-id-name">&hellip;</div>
          <div class="acct-id-sub"><span id="acct-id-user"></span>
            <span class="acct-role-chip" id="acct-id-role"></span></div>
        </div>
      </div>
      <div class="acct-id-body">
        <div class="field-group">
          <label class="field-label" for="acct-fullname">Full name</label>
          <div class="field-hint" id="acct-name-hint">Shown in the top bar, and on every
            message you send.</div>
          <input class="field-input" id="acct-fullname" type="text" maxlength="120"
                 autocomplete="name" placeholder="Your name as it should appear">
        </div>
        <div class="px-form-actions">
          <button class="save-btn" onclick="saveFullName()">Save name</button>
          <div class="save-feedback" id="acct-name-feedback"></div>
        </div>
        <div class="acct-pic">
          <div class="field-label">Picture</div>
          <div class="field-hint" id="acct-pic-hint">PNG or SVG. It is rebuilt from the
            parts we recognise before it is stored, so nothing else in the file survives.</div>
          <div class="cf-btn-row" style="margin-top:10px;">
            <label class="db-action-btn acct-upload">
              <svg class="ic"><use href="#ic-upload"/></svg>Choose a picture
              <input type="file" id="acct-pic-input" accept="image/png,image/svg+xml"
                     onchange="uploadAvatar(this)" hidden>
            </label>
            <button class="db-action-btn" id="acct-pic-clear" onclick="removeAvatar()" hidden>Remove</button>
          </div>
          <div class="save-feedback" id="acct-pic-feedback"></div>
          <div class="field-hint" id="acct-bimi" hidden></div>
        </div>
      </div>
    </div>

    <div class="cfg-card" style="margin-top:18px;">
      <div class="device-title">Password</div>
      <div class="settings-subtitle" style="margin:6px 0 18px;">Changing it signs out every other browser currently using this account.</div>
      <div class="field-group"><label class="field-label" for="acct-cur">Current password</label>
        <input class="field-input" id="acct-cur" type="password" autocomplete="current-password"></div>
      <div class="field-group"><label class="field-label" for="acct-new">New password</label>
        <div class="field-hint">At least 8 characters, and not only digits.</div>
        <input class="field-input" id="acct-new" type="password" autocomplete="new-password"></div>
      <div class="field-group"><label class="field-label" for="acct-new2">Confirm new password</label>
        <input class="field-input" id="acct-new2" type="password" autocomplete="new-password"></div>
      <button class="save-btn" id="acct-save" onclick="changePassword()">Change Password</button>
      <div class="save-feedback" id="acct-feedback"></div>
    </div>
    {recovery_card}
  </div></div>"""

def _nav_badge(key):
    """Mail is the one tab where something can be waiting for you, so it is the
    one tab that carries a count. Empty until the count arrives, and hidden at
    zero rather than showing a nought."""
    if key != "mail":
        return ""
    return '<span class="nav-badge" id="mail-badge" hidden>0</span>'

def _mobile_tabbar(nav):
    items = "".join(
        f'<button class="mtab" data-nav="{k}"><svg class="ic"><use href="#{ic}"/></svg>'
        f'<span>{label}</span>'
        + ('<span class="nav-badge nav-badge-m" id="mail-badge-m" hidden>0</span>'
           if k == "mail" else "")
        + '</button>'
        for k, label, ic in nav)
    return f'<nav class="mobile-tabbar" style="grid-template-columns:repeat({len(nav)},1fr);">{items}</nav>'

def _topbar(mobile: bool, user: str, nav, me: dict, role: str):
    tabs = "".join(
        f'<button class="tab-btn" data-nav="{k}"><svg class="ic"><use href="#{ic}"/></svg>'
        f'{label}{_nav_badge(k)}</button>'
        for k, label, ic in nav)
    safe_user = html.escape(user or "", quote=True)
    shown = html.escape(me.get("full_name") or user or "", quote=True)
    role_label = "Administrator" if role == "admin" else "Staff"
    # The picture is an <img>, never inlined markup, whatever kind of file it is.
    # An SVG in an <img> cannot run script or fetch anything; the same SVG pasted
    # into this page could do both.
    if me.get("has_avatar"):
        src = f'{MGMT_BASE}/api/account/avatar/{safe_user}?v={html.escape(me.get("avatar_hash", "")[:16])}'
        face = f'<img src="{src}" alt="" width="30" height="30">'
    else:
        face = f'<span>{html.escape(me.get("initials") or "?")}</span>'
    right = (
        '<button class="theme-btn" onclick="toggleTheme()" title="Toggle dark mode"><svg class="ic"><use href="#ic-moon" id="theme-ic"/></svg></button>'
        # The username was inert text; it is now the way into account settings,
        # which is where people already look for it.
        f'<button class="acct-btn" data-nav="account" onclick="switchSection(\'account\')" '
        f'title="Account settings for {safe_user}" aria-label="Account settings for {safe_user}">'
        f'<span class="acct-face" id="topbar-face">{face}</span>'
        f'<span class="acct-copy"><span class="acct-name" id="topbar-name">{shown}</span>'
        f'<span class="acct-role">{role_label}</span></span></button>'
        f'<a href="{MGMT_BASE}/logout" class="db-action-btn"><svg class="ic"><use href="#ic-log-out"/></svg>Logout</a>'
    )
    return (
        '<div class="mgmt-top">'
        '<div class="mgmt-brand" role="img" aria-label="Argus Management">'
        f'<img class="brand-logo brand-logo-light" src="{MGMT_BASE}/assets/argus_management_orange_slash_only.svg" alt="">'
        f'<img class="brand-logo brand-logo-dark" src="{MGMT_BASE}/assets/argus_management_orange_slash_only_dark.svg" alt="">'
        '</div>'
        f'<div class="mgmt-tabs">{tabs}</div>'
        f'<div class="mgmt-right">{right}</div>'
        '</div>'
    )

def _dashboard_html(mobile: bool, user: str, perms: dict, me: dict = None) -> str:
    shell = "mgmt-mobile" if mobile else "mgmt-desktop"
    nav = _visible_nav(perms)
    # No identity passed means nobody looked it up: fall back to the account name
    # and its initials rather than making the caller supply a dict it does not have.
    me = me or {"full_name": perms.get("full_name") or "", "has_avatar": False,
                "initials": identity.initials(perms.get("full_name"), user)}
    panes = (_PANES_TEMPLATE
             .replace("{config_pane}", _config_pane_html(perms))
             .replace("{account_pane}", _account_pane_html(perms)))
    # The whole resolved grant set goes to the client so the interface can hide
    # controls nobody can use. This is a convenience for the person looking at
    # the page and never a security boundary: every one of these is enforced
    # again server-side, and the browser copy is assumed to be tampered with.
    client_perms = {"role": perms.get("role"), "username": perms.get("username", ""),
                    "fullName": perms.get("full_name", "")}
    client_perms.update({k: perms.get(k) for k in panel_users.GRANT_KEYS})
    perms_json = json.dumps(client_perms)
    return (
        "<!DOCTYPE html><html lang=\"en\"><head>"
        "<meta charset=\"UTF-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0, interactive-widget=overlays-content\">"
        f"<title>Management</title>"
        f"<link rel=\"icon\" href=\"{MGMT_BASE}/favicon.ico\">"
        f"<script>{_THEME_BOOT}</script>"
        f"<link rel=\"stylesheet\" href=\"{MGMT_BASE}/static/dash.css\">"
        f"<link rel=\"stylesheet\" href=\"{MGMT_BASE}/static/srvd_shell.css\">"
        f"<link rel=\"stylesheet\" href=\"{MGMT_BASE}/static/srvd_cpu.css\">"
        f"<link rel=\"stylesheet\" href=\"{MGMT_BASE}/static/srvd_mem.css\">"
        f"<link rel=\"stylesheet\" href=\"{MGMT_BASE}/static/srvd_net.css\">"
        f"<link rel=\"stylesheet\" href=\"{MGMT_BASE}/static/theme-mono.css\">"
        f"<link rel=\"stylesheet\" href=\"{MGMT_BASE}/static/theme-neo.css\">"
        f"<script>window.MGMT_BASE={json.dumps(MGMT_BASE)};window.MGMT_PERMS={perms_json};</script></head>"
        f"<body class=\"mgmt {shell}\">{_ICON_SPRITE}"
        f"{_topbar(mobile, user, nav, me, perms.get('role', ''))}{panes}{_mobile_tabbar(nav)}"
        f"<script src=\"{MGMT_BASE}/static/management.js\"></script>"
        f"<script src=\"{MGMT_BASE}/static/srvd_shell.js\"></script>"
        f"<script src=\"{MGMT_BASE}/static/srvd_cpu.js\"></script>"
        f"<script src=\"{MGMT_BASE}/static/srvd_mem.js\"></script>"
        f"<script src=\"{MGMT_BASE}/static/srvd_net.js\"></script>"
        "</body></html>"
    )

def _is_mobile(request: Request) -> bool:
    ua = request.headers.get("user-agent", "").lower()
    return any(t in ua for t in ("mobi", "android", "iphone", "ipod", "windows phone"))

# Login page, warm palette via the shared stylesheet, same /api/login flow.
# __BASE__ is substituted with MGMT_BASE by _login_html().
_LOGIN_HTML = r"""<!DOCTYPE html><html lang="en"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0, interactive-widget=overlays-content">
<title>Management</title><link rel="icon" href="__BASE__/favicon.ico">
<script>__BOOT__</script>
<link rel="stylesheet" href="__BASE__/static/dash.css">
<style>
  body.login { display:flex; align-items:center; justify-content:center; min-height:100dvh; padding:24px;
    background:radial-gradient(120% 120% at 50% 0%, var(--white) 0%, var(--bg) 100%); }
  .box { width:100%; max-width:384px; padding:44px 40px 38px; background:var(--white); border:1px solid var(--gray-200);
    border-radius:18px; box-shadow:var(--shadow); }
  .login-brand { display:flex; justify-content:center; margin:0 auto 26px; }
  .login-brand .brand-logo { width:min(210px, 72%); height:auto; }
  .fg { margin-bottom:16px; } .fl { display:block; font-size:10px; font-weight:700; letter-spacing:.7px;
    text-transform:uppercase; color:var(--gray-600); margin-bottom:6px; font-family:var(--display); }
  .fi { width:100%; padding:11px 13px; border:1px solid var(--gray-200); border-radius:10px; font-family:var(--mono);
    font-size:13px; color:var(--black); background:var(--white); }
  .fi:focus { outline:none; border-color:var(--accent); box-shadow:0 0 0 3px var(--ring); }
  .btn2 { width:100%; margin-top:10px; padding:12px; background:var(--accent); color:var(--on-accent); border:none;
    border-radius:10px; font-size:14px; font-family:var(--display); font-weight:700; cursor:pointer; }
  .btn2:disabled { opacity:.55; cursor:not-allowed; }
  .err { margin-top:16px; font-size:12px; color:var(--danger); text-align:center; min-height:16px; }
  .okmsg { margin-top:16px; font-size:12.5px; line-height:1.55; color:var(--success); text-align:center; }
  /* The two views live in one card: signing in and recovering are the same
     task at different levels of trouble, so the card stays put and its
     contents change rather than throwing up a second surface. */
  [hidden] { display:none !important; }
  .view { animation:viewin .18s cubic-bezier(.22,1,.36,1) both; }
  @keyframes viewin { from { opacity:0; transform:translateY(5px); } to { opacity:1; transform:none; } }
  @media (prefers-reduced-motion:reduce) { .view { animation:none; } }
  .viewhead { font-family:var(--display); font-size:15px; font-weight:700; color:var(--black);
    text-align:center; margin-bottom:7px; }
  .note { font-size:11.5px; line-height:1.6; color:var(--gray-500); text-align:center; margin:0 0 22px; }
  .alt { margin-top:17px; text-align:center; }
  .linkbtn { background:none; border:none; padding:5px 7px; font-family:inherit; font-size:12px;
    color:var(--gray-500); cursor:pointer; border-radius:7px; text-decoration:underline;
    text-underline-offset:3px; text-decoration-color:var(--gray-300);
    transition:color .15s, text-decoration-color .15s; }
  .linkbtn:hover { color:var(--accent); text-decoration-color:var(--accent); }
  .linkbtn:focus-visible { outline:none; box-shadow:0 0 0 3px var(--ring); color:var(--accent); }
  .fi.code { letter-spacing:.2em; text-align:center; font-size:15px; }
  .fi.code::placeholder { letter-spacing:.12em; color:var(--gray-300); }
  /* Dark and light are chosen before signing in, because the login card is the
     first thing anyone sees. The icon is SVG in the page: the sprite that the
     panel uses is not mounted here. */
  .login-theme { position:fixed; z-index:20; display:flex; align-items:center; justify-content:center;
    top:calc(12px + env(safe-area-inset-top, 0px)); right:calc(12px + env(safe-area-inset-right, 0px));
    width:42px; height:42px; padding:0; border:1px solid var(--gray-200); border-radius:10px;
    background:var(--white); color:var(--gray-700); cursor:pointer;
    transition:background .15s, color .15s, border-color .15s; }
  .login-theme:hover { background:var(--gray-100); color:var(--accent); border-color:var(--gray-300); }
  .login-theme:focus-visible { outline:none; border-color:var(--accent); box-shadow:0 0 0 3px var(--ring); }
  .login-theme svg { width:20px; height:20px; }
  .login-theme .lt-sun { display:none; }
  [data-theme="dark"] .login-theme .lt-sun { display:block; }
  [data-theme="dark"] .login-theme .lt-moon { display:none; }
  @media (prefers-reduced-motion:reduce) { .login-theme { transition:none; } }
</style>
<link rel="stylesheet" href="__BASE__/static/theme-mono.css">
<link rel="stylesheet" href="__BASE__/static/theme-neo.css">
</head><body class="login">
<button class="login-theme" type="button" id="login-theme" aria-label="Switch to dark mode" aria-pressed="false" title="Switch to dark mode">
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <g class="lt-moon"><path d="M20.985 12.486a9 9 0 1 1-9.473-9.472c.405-.022.617.46.402.803a6 6 0 0 0 8.268 8.268c.344-.215.825-.004.803.401"/></g>
    <g class="lt-sun"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></g>
  </svg>
</button>
<div class="box">
  <div class="login-brand" role="img" aria-label="Argus Management">
    <img class="brand-logo brand-logo-light" src="__BASE__/assets/argus_management_orange_slash_only.svg" alt="">
    <img class="brand-logo brand-logo-dark" src="__BASE__/assets/argus_management_orange_slash_only_dark.svg" alt="">
  </div>

  <div class="view" id="signin-view">
    <form id="lf">
      <div class="fg"><label class="fl" for="u">Username</label><input class="fi" id="u" type="text" autofocus autocomplete="username" spellcheck="false"></div>
      <div class="fg"><label class="fl" for="p">Password</label><input class="fi" id="p" type="password" autocomplete="current-password"></div>
      <button class="btn2" type="submit" id="sbtn">Sign in</button>
      <div class="err" id="err" role="alert" aria-live="polite"></div>
    </form>
    <div class="alt"><button class="linkbtn" type="button" id="to-recover">Forgot your password?</button></div>
  </div>

  <div class="view" id="recover-view" hidden>
    <div class="viewhead">Recover account</div>
    <form id="rf">
      <div class="fg"><label class="fl" for="ru">Username</label><input class="fi" id="ru" type="text" autocomplete="username" spellcheck="false"></div>
      <div class="fg"><label class="fl" for="rc">Recovery code</label>
        <input class="fi code" id="rc" type="text" inputmode="numeric" autocomplete="one-time-code"
               placeholder="0000 0000 0000" maxlength="14" spellcheck="false"></div>
      <div class="fg"><label class="fl" for="rp">New password</label><input class="fi" id="rp" type="password" autocomplete="new-password"></div>
      <div class="fg"><label class="fl" for="rp2">Confirm new password</label><input class="fi" id="rp2" type="password" autocomplete="new-password"></div>
      <button class="btn2" type="submit" id="rbtn">Reset password</button>
      <div class="err" id="rerr" role="alert" aria-live="polite"></div>
      <div class="okmsg" id="rok" hidden></div>
    </form>
    <div class="alt"><button class="linkbtn" type="button" id="to-signin">Back to sign in</button></div>
  </div>
</div>
<script>
  const $=function(id){ return document.getElementById(id); };

  /* --- theme ------------------------------------------------------------- */
  /* The head bootstrap has already applied the saved theme. This button only
     flips the same data-theme attribute and the same localStorage key the
     panel reads, so the two pages cannot disagree about the mode. */
  function loginIsDark(){ return document.documentElement.getAttribute('data-theme')==='dark'; }
  function syncLoginTheme(){
    const b=$('login-theme'); if(!b) return;
    const dark=loginIsDark();
    b.setAttribute('aria-pressed', dark?'true':'false');
    b.setAttribute('aria-label', dark?'Switch to light mode':'Switch to dark mode');
    b.title=dark?'Switch to light mode':'Switch to dark mode';
  }
  $('login-theme').addEventListener('click', function(){
    const dark=!loginIsDark();
    document.documentElement.setAttribute('data-theme', dark?'dark':'light');
    try{ localStorage.setItem('theme', dark?'dark':'light'); }catch(e){}
    syncLoginTheme();
  });
  syncLoginTheme();

  /* --- view swapping ---------------------------------------------------- */
  function showView(which){
    const signin=which==='signin';
    $('signin-view').hidden=!signin; $('recover-view').hidden=signin;
    /* re-trigger the entrance so the swap reads as a change, not a jump */
    const v=signin?$('signin-view'):$('recover-view');
    v.classList.remove('view'); void v.offsetWidth; v.classList.add('view');
    (signin?$('u'):$('ru')).focus();
  }
  $('to-recover').addEventListener('click', function(){
    $('ru').value=$('u').value.trim(); showView('recover');
  });
  $('to-signin').addEventListener('click', function(){ showView('signin'); });
  document.addEventListener('keydown', function(e){
    if(e.key==='Escape' && !$('recover-view').hidden) showView('signin');
  });

  /* --- recovery code field: digits only, grouped in fours ---------------- */
  $('rc').addEventListener('input', function(){
    const digits=this.value.replace(/\D/g,'').slice(0,12);
    this.value=digits.replace(/(.{4})(?=.)/g,'$1 ');
  });

  /* --- sign in ----------------------------------------------------------- */
  $('lf').addEventListener('submit', async function(e){
    e.preventDefault(); const b=$('sbtn'), er=$('err'); b.disabled=true; er.textContent='';
    try{ const res=await fetch('__BASE__/api/login',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({username:$('u').value.trim(),password:$('p').value})});
      const d=await res.json(); if(d.status==='ok'){ location.href='__BASE__/'; } else { er.textContent=d.error||'Invalid username or password.'; b.disabled=false; }
    }catch(_){ er.textContent='Network error, please try again.'; b.disabled=false; }
  });

  /* --- recover ----------------------------------------------------------- */
  $('rf').addEventListener('submit', async function(e){
    e.preventDefault();
    const b=$('rbtn'), er=$('rerr'), okEl=$('rok');
    er.textContent=''; okEl.hidden=true;
    const user=$('ru').value.trim(), code=$('rc').value.replace(/\D/g,''), pw=$('rp').value;
    if(code.length!==12){ er.textContent='A recovery code is 12 digits.'; $('rc').focus(); return; }
    if(pw!==$('rp2').value){ er.textContent='The two passwords do not match.'; $('rp2').focus(); return; }
    b.disabled=true; b.textContent='Resetting…';
    try{
      const res=await fetch('__BASE__/api/recover',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({username:user,code:code,new_password:pw})});
      const d=await res.json();
      if(d.status==='ok'){
        okEl.textContent='Password reset. '+d.remaining+' recovery code'+(d.remaining===1?'':'s')+' left. Signing you in…';
        okEl.hidden=false; $('rf').querySelectorAll('input').forEach(function(i){ i.disabled=true; });
        setTimeout(function(){ $('u').value=user; showView('signin'); $('p').focus(); }, 2200);
      } else {
        er.textContent=d.error||'Could not reset the password.';
        b.disabled=false; b.textContent='Reset password';
      }
    }catch(_){ er.textContent='Network error, please try again.'; b.disabled=false; b.textContent='Reset password'; }
  });
</script></body></html>"""

def _login_html() -> str:
    return (_LOGIN_HTML.replace("__BASE__", MGMT_BASE)
            .replace("__BOOT__", _THEME_BOOT))

def _ensure_feature_tables():
    """Tables for features that arrived after the first release.

    A panel upgraded in place would otherwise serve the page and not have the
    tables behind it. Every statement is IF NOT EXISTS, so this costs one round
    trip at boot and nothing after that.
    """
    conn = DB.get_connection()
    try:
        cur = conn.cursor()
        for statement in (cloudflare_tunnel.SCHEMA + mail.SCHEMA
                          + identity.SCHEMA + telegram_bot.SCHEMA
                          + merge_servers.SCHEMA + proc_rules.SCHEMA):
            cur.execute(statement)
        cur.close()
    finally:
        DB.release_connection(conn)

async def _merge_status_loop():
    """Keep linked-server state honest without making a page request wait on a
    dead host. One sweep runs in the DB thread and never raises into the app."""
    while True:
        try:
            await DB.run_net(merge_servers.refresh_all_status, 4)
        except asyncio.CancelledError:
            return
        except Exception as e:
            logging.warning(f"linked-server status sweep failed: {e}")
        try:
            await asyncio.sleep(45)
        except asyncio.CancelledError:
            return


# ===========================================================================
# FastAPI app
# ===========================================================================
@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        DB.init_pool()
    except Exception as e:
        logging.warning(f"DB pool warm failed: {e}")
    try:
        ensure_management_log()
    except Exception as e:
        logging.error(f"ensure_management_log failed: {e}")
    try:
        _ensure_feature_tables()
    except Exception as e:
        logging.error(f"feature tables failed: {e}")
    try:
        merge_servers.ensure_local_identity()
    except Exception as e:
        logging.error(f"merge identity failed: {e}")
    # Reapply saved process priorities when their program comes back. The panel
    # service starts on boot, so this covers a restart without an extra unit.
    try:
        proc_rules.start_keeper()
    except Exception as e:
        logging.error(f"priority keeper failed to start: {e}")
    # Prime the session epoch cache before serving, then keep it fresh without
    # putting a database lookup on the request path.
    try:
        await DB.run(_prime_epoch_cache)
    except Exception as e:
        logging.error(f"session epoch cache prime failed; failing closed: {e}")
    # A staff home created or touched by root leaves the account unable to
    # write in its own sandbox. Repair that once at startup.
    try:
        await DB.run(_repair_staff_homes)
    except Exception as e:
        logging.warning(f"staff home ownership repair failed: {e}")
    epoch_task = asyncio.create_task(_epoch_refresh_loop())
    merge_task = asyncio.create_task(_merge_status_loop())
    write_log("INFO", "SYSTEM", "Management panel started", actor="system", detail=f"pid={os.getpid()}")
    yield
    merge_task.cancel()
    epoch_task.cancel()
    for task in (merge_task, epoch_task):
        try:
            await task
        except asyncio.CancelledError:
            pass
    proc_rules.stop_keeper()
    write_log("INFO", "SYSTEM", "Management panel stopped", actor="system")
    # Stop the outbound linked-server pool. The DB pool is left to process exit
    # so a connection still checked out by a request is not yanked away.
    DB.close_net_pool()

# The interactive docs and the OpenAPI schema describe every route and every
# request shape, including admin-only ones, and FastAPI serves them without any
# auth check. Nothing in this panel uses them, so they are switched off rather
# than left as a map for an unauthenticated caller.
app = FastAPI(title="Management", lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)
# Added first => innermost, so it sees the path after the prefix is stripped and
# only requests the ingress gate already let through.
app.add_middleware(_AccessLog)
app.add_middleware(_SecurityHeaders)
app.add_middleware(_CloudflareOnly)
# Added last => outermost, so the prefix is gone before anything else looks at
# the path. A no-op when MGMT_BASE is "" (the reverse-proxied deployment).
# Added before the strip so the guard sees the path after the prefix is gone.
app.add_middleware(_SameSiteGuard)
app.add_middleware(_BasePathStrip, base=MGMT_BASE)

def _need_auth():
    return JSONResponse(status_code=401, content={"error": "Unauthorized"})

# ---- feature route modules (one owner per file, registered here) ----
proc_api.install(app)
mem_api.install(app)
net_api.install(app)
fan_api.install(app)

# ---- static assets / fonts / terminal (not session-gated) ----
_FONT_DIR = os.path.join(_PROJECT_DIR, "vendor", "fonts")
_FONT_FILES = {"notoserif.woff2": "font/woff2", "oxanium.woff2": "font/woff2"}
_STATIC_FILES = {
    "dash.css": "text/css",
    "management.js": "application/javascript",
    "xterm.js": "application/javascript",
    "xterm.css": "text/css",
    "addon-fit.js": "application/javascript",
    "srvd_shell.css": "text/css",
    "srvd_shell.js": "application/javascript",
    "srvd_cpu.css": "text/css",
    "srvd_cpu.js": "application/javascript",
    "srvd_mem.css": "text/css",
    "srvd_mem.js": "application/javascript",
    "srvd_net.css": "text/css",
    "srvd_net.js": "application/javascript",
    "theme-mono.css": "text/css",
    "theme-neo.css": "text/css",
}

@app.get("/static/{fname}")
async def serve_static(fname: str):
    ctype = _STATIC_FILES.get(fname)
    path = os.path.join(_STATIC_DIR, fname)
    if not ctype or not os.path.isfile(path):
        return JSONResponse(status_code=404, content={"error": "not found"})
    # no-cache, not no-store: a store-and-revalidate policy means every change
    # to the app's own js or css is picked up on the next visit, instead of a
    # cached copy from before a release silently pairing with new markup and
    # killing buttons. Without a Cache-Control at all, browsers heuristically
    # cache FileResponse assets for a slice of their file age, which can be
    # hours, and that stale js was once the entire panel's frontend.
    return FileResponse(path, media_type=ctype,
                        headers={"Cache-Control": "no-cache"})

@app.get("/assets/fonts/{fname}")
async def serve_font(fname: str):
    ctype = _FONT_FILES.get(fname)
    path = os.path.join(_FONT_DIR, fname)
    if not ctype or not os.path.isfile(path):
        return JSONResponse(status_code=404, content={"error": "not found"})
    return FileResponse(path, media_type=ctype)

# Old pages may still ask for the terminal at /assets/xterm. The files now live
# with the other UI assets, so answer the legacy path from there as well.
_XTERM_FILES = {"xterm.js": "application/javascript", "xterm.css": "text/css",
                "addon-fit.js": "application/javascript"}

@app.get("/assets/xterm/{fname}")
async def serve_xterm(fname: str):
    ctype = _XTERM_FILES.get(fname)
    path = os.path.join(_STATIC_DIR, fname)
    if not ctype or not os.path.isfile(path):
        return JSONResponse(status_code=404, content={"error": "not found"})
    return FileResponse(path, media_type=ctype)

# Product artwork lives in its own folder and allowlist. The /static/ route is
# for code and styles, and a missing name there is a 404 rather than a path
# probe.
_ASSET_DIR = os.path.join(_STATIC_DIR, "assets")
_ASSET_FILES = {
    "argus_management_orange_slash_only.svg": "image/svg+xml",
    "argus_management_orange_slash_only_dark.svg": "image/svg+xml",
}

@app.get("/assets/{fname}")
async def serve_asset(fname: str):
    ctype = _ASSET_FILES.get(fname)
    path = os.path.join(_ASSET_DIR, fname)
    if not ctype or not os.path.isfile(path):
        return JSONResponse(status_code=404, content={"error": "not found"})
    return FileResponse(path, media_type=ctype,
                        headers={"Cache-Control": "no-cache"})

# ---- auth ----
@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if _authed(request):
        return RedirectResponse(url=f"{MGMT_BASE}/", status_code=302)
    return HTMLResponse(content=_login_html())

_WRONG_CREDENTIALS = "Invalid username or password."

@app.post("/api/login")
async def do_login(request: Request):
    ip = _client_ip(request)
    ua = request.headers.get("user-agent", "")
    fp_hash, device = web_guard.fingerprint(request)
    private = web_guard.is_private(ip)
    try:
        body = await request.json()
    except Exception:
        body = {}
    # A JSON list or string would raise out of .get() and turn into a 500 before
    # the attempt counter ran, giving a caller a way to probe without ever
    # being logged or rate limited. Treat it as an empty attempt instead.
    if not isinstance(body, dict):
        body = {}
    username = (body.get("username") or "").strip() if isinstance(
        body.get("username"), str) else ""
    password = body.get("password") or ""

    # A blocked address or device gets the same answer as a wrong password.
    # Saying "you are blocked" would confirm the lockout exists, reveal how long
    # it lasts, and tell the caller that a different address gets further. The
    # attempt is still recorded, so the operator sees it even though the caller
    # learns nothing. A private address is blocked exactly like a public one.
    allowed, prior_fails, blocked_until = await DB.run(
        DB.check_web_login_allowed, ip, fp_hash)
    if not allowed:
        await DB.run(DB.log_web_login, ip, username, False, ua,
                     f"refused, already blocked until {blocked_until}",
                     fp_hash, device, False)
        write_log("WARN", "AUTH", "Login attempt from a blocked source",
                  actor=username or "?", ip=ip,
                  detail=f"{device}; {'private' if private else 'public'} address; "
                         f"blocked until {blocked_until}",
                  status="denied")
        return JSONResponse(status_code=401, content={"error": _WRONG_CREDENTIALS})

    try:
        ok = await DB.run(DB.verify_admin, username, password)
        if not ok:
            ok = await DB.run(_verify_staff_login, username, password)
    except Exception as e:
        logging.error(f"verify_admin failed: {e}")
        ok = False

    if not ok:
        await DB.run(DB.log_web_login, ip, username, False, ua,
                     "wrong username or password", fp_hash, device)
        fails = prior_fails + 1
        now_blocked = fails >= web_guard.FAIL_LIMIT
        write_log("WARN", "AUTH", "Failed login", actor=username or "?", ip=ip,
                  detail=(f"{device}; attempt {fails} of {web_guard.FAIL_LIMIT}"
                          + (f"; address and device blocked for "
                             f"{web_guard.BLOCK_HOURS}h" if now_blocked else "")),
                  status="denied")
        return JSONResponse(status_code=401, content={"error": _WRONG_CREDENTIALS})

    sid = secrets.token_hex(16)
    token = _create_session_token(username, sid=sid)
    await DB.run(DB.log_web_login, ip, username, True, ua, "", fp_hash, device)
    await DB.run(_record_session, sid, username, ip, ua)
    write_log("ACTION", "AUTH", "Login success", actor=username, ip=ip,
              detail=device)
    resp = JSONResponse(content={"status": "ok"})
    # Path-scoped to MGMT_BASE: MainApp serves its own "session" cookie on the
    # same domain now, so an unscoped cookie here would clobber that one.
    resp.set_cookie("session", token, httponly=True, max_age=SESSION_TTL, samesite="lax",
                    secure=_is_https(request), path=_COOKIE_PATH)
    return resp

def _record_session(sid, username, ip, ua):
    """Sessions has been an empty table since it was built, because nothing ever
    called the writer. A failure here must not cost the user their login."""
    try:
        expires = datetime.datetime.now() + datetime.timedelta(seconds=SESSION_TTL)
        DB.log_session_created(sid, username, ip, ua[:400], expires)
    except Exception as e:
        logging.warning(f"session log write failed: {e}")

def _end_session(sid, reason="logout"):
    try:
        DB.log_session_ended(sid, reason)
    except Exception as e:
        logging.warning(f"session log close failed: {e}")

@app.get("/logout")
async def logout(request: Request):
    # A cross-site link can navigate here with the cookie attached, so a
    # request that names another origin is ignored and the session left alone:
    # someone else's page does not get to sign this user out.
    origin = request.headers.get("origin") or request.headers.get("referer")
    if origin:
        from urllib.parse import urlsplit
        host = (request.headers.get("host") or request.url.netloc).lower()
        try:
            seen = urlsplit(origin).netloc.lower()
        except ValueError:
            seen = ""
        if not seen or seen != host:
            return RedirectResponse(url=f"{MGMT_BASE}/", status_code=302)
    if _authed(request):
        # The token, not the request. Passing the Request made _get_token_data
        # fail silently, so the session row was never marked logged out.
        data = _get_token_data(request.cookies.get("session", ""))
        write_log("ACTION", "AUTH", "Logout", actor=_admin_name(request), ip=_client_ip(request))
        if data and data.get("sid"):
            await DB.run(_end_session, data["sid"], "logout")
    resp = RedirectResponse(url=f"{MGMT_BASE}/login", status_code=302)
    resp.delete_cookie("session", path=_COOKIE_PATH)
    return resp

# ===========================================================================
# Account: change your own password, and single-use recovery codes
# ===========================================================================
async def _json_body(request: Request) -> dict:
    try:
        body = await request.json()
        return body if isinstance(body, dict) else {}
    except Exception:
        return {}

def _set_admin_password(username: str, password: str) -> int:
    conn = DB.get_connection()          # autocommit
    try:
        cur = conn.cursor()
        cur.execute("UPDATE admin SET password_hash = %s WHERE username = %s",
                    (recovery.hash_password(password), username))
        changed = cur.rowcount
        cur.close()
        return changed
    finally:
        DB.release_connection(conn)

@app.get("/api/account/recovery-status")
async def api_recovery_status(request: Request):
    if not _authed(request):
        return _need_auth()
    # Recovery codes exist so the one irreplaceable account cannot be locked
    # out. A staff account is replaceable: the admin resets its password in
    # person, which is a stronger check than a code sitting in a text file.
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    username = _admin_name(request)

    def work():
        conn = DB.get_connection()
        try:
            recovery.ensure_table(conn)
            unused, total = recovery.remaining(conn, username)
            return unused, total, recovery.generated_at(conn, username)
        finally:
            DB.release_connection(conn)

    try:
        unused, total, made = await DB.run(work)
    except Exception as e:
        logging.error(f"recovery-status failed: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not read recovery codes."})
    return JSONResponse({"username": username, "unused": unused, "total": total,
                         "generated_at": made.isoformat() if made else None})

def _verify_own_password(username, password):
    """The current password, checked against whichever table this account is in.

    This used to ask the admin table and nothing else, so a staff member had a
    password form on their account page that could never succeed: their own
    password was compared against a row that does not exist.
    """
    conn = DB.get_connection()
    try:
        if panel_users.is_admin_username(conn, username):
            return "admin", DB.verify_admin(username, password)
        return "staff", bool(panel_users.verify_login(conn, username, password))
    finally:
        DB.release_connection(conn)

def _set_own_password(role, username, password):
    if role == "admin":
        return _set_admin_password(username, password)
    conn = DB.get_connection()
    try:
        return 1 if panel_users.update_user(conn, username, password=password) else 0
    finally:
        DB.release_connection(conn)

@app.post("/api/account/password")
async def api_account_password(request: Request):
    if not _authed(request):
        return _need_auth()
    username, ip = _admin_name(request), _client_ip(request)
    body = await _json_body(request)
    current = body.get("current_password") or ""
    new = body.get("new_password") or ""

    role, ok = await DB.run(_verify_own_password, username, current)
    if not ok:
        write_log("WARN", "AUTH", "Password change refused", actor=username, ip=ip,
                  detail="current password did not match", status="denied")
        return JSONResponse(status_code=403,
                            content={"error": "Your current password is not correct."})

    problem = recovery.password_problem(new, username)
    if problem:
        return JSONResponse(status_code=400, content={"error": problem})
    if new == current:
        return JSONResponse(status_code=400,
                            content={"error": "The new password must be different from the current one."})

    try:
        if not await DB.run(_set_own_password, role, username, new):
            return JSONResponse(status_code=500, content={"error": "Could not update the password."})
        if role == "admin":
            # The global epoch signs out everybody, which is what the admin
            # changing their own password should do. A staff member changing
            # theirs must not, so their row's own epoch is bumped instead, which
            # update_user already did.
            await DB.run(_bump_auth_epoch)
            _close_local_terminals()
            await _close_merge_proxies()
        else:
            await DB.run(_forget_user_epoch, username)
            _close_local_terminals(username)
            await _close_merge_proxies(username)
    except Exception as e:
        logging.error(f"password change failed: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not update the password."})

    write_log("ACTION", "AUTH", "Password changed", actor=username, ip=ip,
              detail="every other session was signed out")
    # The epoch bump just invalidated this browser's cookie too, hand it a new
    # one so the person who made the change is not signed out by their own action.
    resp = JSONResponse({"status": "ok"})
    resp.set_cookie("session", _create_session_token(username), httponly=True,
                    max_age=SESSION_TTL, samesite="lax", secure=_is_https(request),
                    path=_COOKIE_PATH)
    return resp

@app.post("/api/account/recovery-codes")
async def api_account_recovery_codes(request: Request):
    """Mint a new set. Re-authenticates first: this is a credential-issuing action."""
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    username, ip = _admin_name(request), _client_ip(request)
    body = await _json_body(request)

    if not await DB.run(DB.verify_admin, username, body.get("current_password") or ""):
        write_log("WARN", "SECURITY", "Recovery code regeneration refused", actor=username,
                  ip=ip, detail="current password did not match", status="denied")
        return JSONResponse(status_code=403,
                            content={"error": "Your current password is not correct."})

    codes = recovery.generate_codes()

    def work():
        conn = DB.get_connection()
        try:
            recovery.ensure_table(conn)
            recovery.replace_codes(conn, username, codes)
        finally:
            DB.release_connection(conn)

    try:
        await DB.run(work)
    except Exception as e:
        logging.error(f"recovery code regeneration failed: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not store the new codes."})

    path, file_error = None, None
    try:
        path = recovery.write_recovery_file(_PROJECT_DIR, username, codes)
    except OSError as e:
        file_error = str(e)
        logging.warning(f".recovery file not written: {e}")

    write_log("ACTION", "SECURITY", "Recovery codes regenerated", actor=username, ip=ip,
              detail=f"{len(codes)} new codes; all previous codes invalidated")
    return JSONResponse({"status": "ok", "path": path, "file_error": file_error,
                         "codes": [recovery.format_code(c) for c in codes]})

# ===========================================================================
# Identity: the name and the picture that go in front of a person
# ===========================================================================
def _identity_work(fn, *args):
    """Own connection, no commit here: the pool hands out autocommit
    connections, so the module's own conn.commit() calls are the no-ops they
    look like and a commit at this level would be one too."""
    conn = DB.get_connection()
    try:
        return fn(conn, *args)
    finally:
        DB.release_connection(conn)

def _identity_overview(username, role):
    conn = DB.get_connection()
    try:
        me = identity.get(conn, username)
        me["role"] = role
        me["role_label"] = "Administrator" if role == "admin" else "Staff account"
        # Recovery codes are the admin's alone, so the page must be told that
        # rather than guessing from the role name.
        me["has_recovery"] = role == "admin"
        me["max_upload_kb"] = identity.MAX_UPLOAD // 1024
        kind, data, _digest = identity.avatar(conn, username)
        me["bimi"] = ("" if not kind else identity.bimi_problem(kind, data or b""))
        me["mail_domain"] = (mail.config(conn) or {}).get("domain", "")
        return me
    finally:
        DB.release_connection(conn)

@app.get("/api/account/identity")
async def api_identity_get(request: Request):
    if not _authed(request):
        return _need_auth()
    perms = await _current_permissions(request)
    username = _admin_name(request)
    try:
        return JSONResponse(await DB.run(_identity_overview, username, perms.get("role")))
    except Exception as e:
        logging.error(f"identity read failed: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not read your account."})

@app.post("/api/account/name")
async def api_identity_name(request: Request):
    """Your own display name. Nobody sets anybody else's here: an admin editing
    a staff member does it through the staff form, which writes the same row."""
    if not _authed(request):
        return _need_auth()
    username = _admin_name(request)
    body = await _json_body(request)
    problem = identity.name_problem(body.get("full_name"))
    if problem:
        return JSONResponse(status_code=400, content={"error": problem})
    try:
        ok, name = await DB.run(_identity_work, identity.set_full_name,
                                username, body.get("full_name"))
    except Exception as e:
        logging.error(f"name change failed: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not save that name."})
    if not ok:
        return JSONResponse(status_code=400, content={"error": name})
    write_log("ACTION", "SETTINGS", "Display name changed", actor=username,
              ip=_client_ip(request), detail=f"now shown as {name}")
    return {"status": "ok", "full_name": name}

@app.post("/api/account/avatar")
async def api_identity_avatar_set(request: Request):
    """The picture, posted as the raw file rather than a multipart form.

    One less parser in the request path, and it makes no difference to what is
    trusted: the bytes decide what the file is, never the content type the
    browser attached and never the name it came with.
    """
    if not _authed(request):
        return _need_auth()
    username = _admin_name(request)
    limit = identity.MAX_UPLOAD
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        return JSONResponse(status_code=413, content={
            "error": f"Use a file under {limit // 1024} KB."})
    # Stage the body the same way the disk upload does: never read more than
    # the limit into memory, and remove the staging file whether the upload is
    # refused, abandoned, or stored.
    try:
        fd, temp_path = tempfile.mkstemp(prefix=".argus-avatar-")
    except OSError as e:
        logging.error(f"could not create an avatar staging file: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not store that picture."})
    total = 0
    too_large = False
    try:
        with os.fdopen(fd, "wb") as out:
            async for chunk in request.stream():
                if not chunk:
                    continue
                total += len(chunk)
                if total > limit:
                    too_large = True
                    break
                out.write(chunk)
        if too_large:
            return JSONResponse(status_code=413, content={
                "error": f"Use a file under {limit // 1024} KB."})
        with open(temp_path, "rb") as fh:
            raw = fh.read()
        ok, detail = await DB.run(_identity_work, identity.set_avatar, username, raw)
        if not ok:
            write_log("WARN", "SETTINGS", "Picture refused", actor=username,
                      ip=_client_ip(request), detail=detail, status="denied")
            return JSONResponse(status_code=400, content={"error": detail})
        write_log("ACTION", "SETTINGS", "Picture changed", actor=username,
                  ip=_client_ip(request), detail=f"{detail}, {total} bytes uploaded")
        return {"status": "ok", "kind": detail}
    except Exception as e:
        logging.error(f"avatar upload failed: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not store that picture."})
    finally:
        try:
            os.unlink(temp_path)
        except OSError:
            pass

@app.delete("/api/account/avatar")
async def api_identity_avatar_clear(request: Request):
    if not _authed(request):
        return _need_auth()
    username = _admin_name(request)
    try:
        await DB.run(_identity_work, identity.clear_avatar, username)
    except Exception as e:
        logging.error(f"avatar removal failed: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not remove it."})
    write_log("ACTION", "SETTINGS", "Picture removed", actor=username, ip=_client_ip(request))
    return {"status": "ok"}

def _avatar_response(kind, data, digest, request):
    """An avatar served so that it cannot become a document.

    An SVG rendered in an <img> already cannot run script, and the panel only
    ever renders them that way. This is the second lock: opened directly in a
    tab, the CSP leaves it nothing it is allowed to do, and nosniff stops the
    browser deciding the bytes are really HTML.
    """
    if request.headers.get("if-none-match") == f'"{digest}"':
        return Response(status_code=304)
    return Response(content=data, media_type=identity.MIME[kind], headers={
        "Cache-Control": "private, max-age=0, must-revalidate",
        "ETag": f'"{digest}"',
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
        "Content-Disposition": f'inline; filename="avatar.{kind}"',
    })

@app.get("/api/account/avatar/{username}")
async def api_identity_avatar_get(request: Request, username: str):
    """Anybody signed in may see anybody's picture: it appears beside their name
    on every message they send, so hiding it from colleagues would be theatre."""
    if not _authed(request):
        return _need_auth()
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", username or ""):
        return JSONResponse(status_code=400, content={"error": "Bad name."})
    try:
        kind, data, digest = await DB.run(_identity_work, identity.avatar, username)
    except Exception as e:
        logging.error(f"avatar read failed: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not read it."})
    if not kind:
        return JSONResponse(status_code=404, content={"error": "No picture."})
    return _avatar_response(kind, data, digest, request)

def _bimi_logo(username):
    conn = DB.get_connection()
    try:
        # Only an address on the configured mail domain gets a published logo:
        # BIMI exists to be fetched by strangers, so it is offered for exactly
        # the accounts that send mail and no others.
        if not mail.boxes(conn, owner=username):
            return None, "", ""
        kind, data, digest = identity.avatar(conn, username)
        if not kind or identity.bimi_problem(kind, data or b""):
            return None, "", ""
        return identity.bimi_svg(data, identity.display_name(conn, username)), digest, "svg"
    finally:
        DB.release_connection(conn)

@app.get("/bimi/{username}.svg")
async def api_bimi_logo(request: Request, username: str):
    """Deliberately open, because a receiving mail server fetches this with no
    session and no way to get one. It is one sanitized SVG per account that
    already publishes an address, and nothing else is reachable from here."""
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", username or ""):
        return JSONResponse(status_code=400, content={"error": "Bad name."})
    try:
        data, digest, _kind = await DB.run(_bimi_logo, username)
    except Exception as e:
        logging.error(f"bimi read failed: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not read it."})
    if not data:
        return JSONResponse(status_code=404, content={"error": "No logo published."})
    return Response(content=data, media_type="image/svg+xml", headers={
        "Cache-Control": "public, max-age=3600",
        "ETag": f'"{digest}"',
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
    })

# ===========================================================================
# The mark in the tab: the Argus Recon icon, shipped with the panel
# ===========================================================================
@app.get("/favicon.ico")
async def api_favicon(request: Request):
    """No session needed. A browser asks for this before it has one, and it is
    the panel's own badge, not anybody's data."""
    kind, data, digest = branding.get()
    if request.headers.get("if-none-match") == f'"{digest}"':
        return Response(status_code=304)
    return Response(content=data, media_type=identity.MIME[kind], headers={
        "Cache-Control": "public, max-age=86400",
        "ETag": f'"{digest}"',
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
    })

# --- unauthenticated recovery ----------------------------------------------- #
# The only route that changes a password without a session, so it is throttled
# per-IP and globally. The code space is 10^12 with five live codes, so guessing
# is already hopeless; this exists to make a sustained attempt loud and cheap to
# survive rather than to be the only thing standing in the way.
_RECOVER_WINDOW = 900          # 15 minutes
_RECOVER_MAX_PER_IP = 5
_RECOVER_MAX_GLOBAL = 20
_recover_fails = {}            # ip -> [monotonic timestamps]

def _recover_prune(now):
    for addr in list(_recover_fails):
        kept = [t for t in _recover_fails[addr] if now - t < _RECOVER_WINDOW]
        if kept:
            _recover_fails[addr] = kept
        else:
            _recover_fails.pop(addr, None)

def _recover_blocked(ip: str) -> bool:
    now = time.time()
    _recover_prune(now)
    if len(_recover_fails.get(ip, ())) >= _RECOVER_MAX_PER_IP:
        return True
    return sum(len(v) for v in _recover_fails.values()) >= _RECOVER_MAX_GLOBAL

def _recover_note_fail(ip: str):
    _recover_fails.setdefault(ip, []).append(time.time())

@app.post("/api/recover")
async def api_recover(request: Request):
    ip = _client_ip(request)
    ua = request.headers.get("user-agent", "")
    body = await _json_body(request)
    raw_user = body.get("username")
    username = raw_user.strip() if isinstance(raw_user, str) else ""
    code = recovery.normalize_code(body.get("code") or "")
    new = body.get("new_password")
    # A list or number here would raise out of password_problem as a 500. This
    # route is unauthenticated, so every field has to be type-checked before
    # it reaches code that assumes a string.
    if not isinstance(new, str):
        new = ""

    if _recover_blocked(ip):
        write_log("WARN", "SECURITY", "Account recovery rate-limited",
                  actor=username or "?", ip=ip, detail=f"ua={ua[:120]}", status="denied")
        return JSONResponse(status_code=429,
                            content={"error": "Too many attempts. Wait 15 minutes and try again."})

    problem = recovery.password_problem(new, username)
    if problem:
        return JSONResponse(status_code=400, content={"error": problem})

    def work():
        conn = DB.get_connection()
        try:
            recovery.ensure_table(conn)
            if not _admin_exists_conn(conn, username):
                # Same cost as a full lookup: CODE_COUNT KDF checks. Burning
                # once made an unknown username faster than a real one.
                recovery.burn_lookup_time()
                return False, 0
            if not recovery.consume_code(conn, username, code, ip):
                return False, 0
            cur = conn.cursor()
            cur.execute("UPDATE admin SET password_hash = %s WHERE username = %s",
                        (recovery.hash_password(new), username))
            cur.close()
            unused, _total = recovery.remaining(conn, username)
            return True, unused
        finally:
            DB.release_connection(conn)

    try:
        accepted, left = await DB.run(work)
    except Exception as e:
        logging.error(f"recovery failed: {e}")
        return JSONResponse(status_code=500, content={"error": "Recovery is unavailable right now."})

    if not accepted:
        _recover_note_fail(ip)
        write_log("WARN", "SECURITY", "Recovery code rejected", actor=username or "?",
                  ip=ip, detail=f"ua={ua[:120]}", status="denied")
        # One message for every failure mode: no account enumeration.
        return JSONResponse(status_code=403,
                            content={"error": "That username and recovery code do not match."})

    try:
        await DB.run(_bump_auth_epoch)      # evict anyone already signed in
    except Exception as e:
        logging.error(f"epoch bump after recovery failed: {e}")
    _close_local_terminals()
    await _close_merge_proxies()

    write_log("ACTION", "SECURITY", "Password reset with a recovery code", actor=username,
              ip=ip, detail=f"{left} code(s) remaining; all sessions signed out")
    return JSONResponse({"status": "ok", "remaining": left})

def _admin_exists_conn(conn, username: str) -> bool:
    cur = conn.cursor()
    try:
        cur.execute("SELECT 1 FROM admin WHERE username = %s", (username,))
        return cur.fetchone() is not None
    finally:
        cur.close()

# ---- staff accounts (panel_user) and permission resolution ----
def _verify_staff_login(username: str, password: str) -> bool:
    conn = DB.get_connection()
    try:
        return panel_users.verify_login(conn, username, password) is not None
    finally:
        DB.release_connection(conn)

def _resolve_permissions(username: str) -> dict:
    conn = DB.get_connection()
    try:
        return panel_users.resolve_permissions(conn, username)
    finally:
        DB.release_connection(conn)

def _repair_staff_homes():
    conn = DB.get_connection()
    try:
        return panel_users.repair_staff_homes(conn)
    finally:
        DB.release_connection(conn)

async def _current_permissions(request: Request) -> dict:
    username = _admin_name(request)
    if not username:
        return panel_users.no_permissions()
    return await DB.run(_resolve_permissions, username)

async def _require(request: Request, check):
    """check(perms) -> bool. Returns (perms, None) if allowed, or
    (None, JSONResponse 403) if not. Always call _authed() first."""
    perms = await _current_permissions(request)
    if not check(perms):
        return None, JSONResponse(status_code=403, content={"error": "Not permitted."})
    return perms, None

# File work (a folder copy, an archive build, a recursive size) can take much
# longer than a DB query. Give it its own small executor, so a few large
# downloads cannot exhaust the DB pool or the event loop.
_FS_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="argus-fs")

async def _fs_run(fn, *args, **kwargs):
    loop = asyncio.get_running_loop()
    call = fn if not kwargs else functools.partial(fn, **kwargs)
    return await loop.run_in_executor(_FS_EXECUTOR, call, *args)

def _is_admin(perms):
    return perms.get("role") == "admin"

def _grant(key):
    """A _require check for one named grant from the registry.

    The admin resolves to every grant at its widest, so there is deliberately
    no "or is admin" escape hatch here. One grant, one check, and the form the
    admin sees is generated from the same registry these keys come from.
    """
    return lambda p: bool(p.get(key))

def _can_browse(perms):
    return perms.get("disk_scope", "none") != "none"

def _disk_trusted(perms):
    """Whether the file blocklists may be skipped for this account.

    Only the admin owns the machine, and a staff member scoped to their own
    home owns everything inside it. Holding the whole-filesystem scope and
    every disk grant must not turn a staff account into an admin: that made
    .session_secret, .vault_key and the panel source downloadable, which is a
    full takeover. Staff with the full scope still see the blocklists.
    """
    if perms.get("role") == "admin":
        return True
    return perms.get("disk_scope") == panel_users.DISK_OWN


def _disk_owner(perms):
    """The system account that should own files this staff member creates."""
    if perms.get("disk_scope") == panel_users.DISK_OWN:
        return perms.get("os_username")
    return None

def _disk_root(perms):
    """The prefix every requested path must resolve inside, or None when the
    caller may see the whole filesystem.

    A staff member scoped to their own files but with no system account has
    nothing legitimate to browse, so they get a path that cannot exist rather
    than an accidental view of /.
    """
    if perms.get("disk_scope") != panel_users.DISK_OWN:
        return None
    os_username = perms.get("os_username")
    return f"/home/{os_username}" if os_username else "/nonexistent-no-home"

# ---- dashboard ----
@app.get("/", response_class=HTMLResponse)
@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    if not _authed(request):
        return RedirectResponse(url=f"{MGMT_BASE}/login", status_code=302)
    perms = await _current_permissions(request)
    username = _admin_name(request) or "admin"
    try:
        me = await DB.run(_identity_work, identity.get, username)
    except Exception as e:
        logging.warning(f"identity read failed, falling back to the account name: {e}")
        me = None
    return HTMLResponse(content=_dashboard_html(_is_mobile(request), username, perms, me))

# ---- server status (System.py) ----
@app.get("/api/system/static")
async def api_static(request: Request):
    if not _authed(request):
        return _need_auth()
    try:
        return System.static_info()
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})

@app.get("/api/system/stats")
async def api_stats(request: Request):
    if not _authed(request):
        return _need_auth()
    try:
        return System.live_stats()
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})

# ---- fan control (fan_control.py) ----
# Reading the fan list is open to every signed-in account. Changing a fan
# speed or restarting one is a hardware action, so it needs the fan_control
# grant. Preparing the ThinkPad driver touches the kernel module, which stays
# with the admin.
@app.get("/api/system/fans")
async def api_fans(request: Request):
    if not _authed(request):
        return _need_auth()
    try:
        perms = await _current_permissions(request)
        data = await asyncio.to_thread(fan_control.fans)
        temp = await asyncio.to_thread(System.cpu_temp)
        data["temp_c"] = round(temp["c"], 1) if temp else None
        data["can_control"] = bool(perms.get("fan_control"))
        data["can_prepare"] = _is_admin(perms)
        return data
    except Exception:
        logging.exception("fan discovery failed")
        return JSONResponse(status_code=500, content={"error": "Could not read the fans."})


@app.post("/api/system/fans/prepare")
async def api_fans_prepare(request: Request):
    if not _authed(request):
        return _need_auth()
    _, denied = await _require(request, _is_admin)
    if denied:
        return denied
    try:
        result = await asyncio.to_thread(fan_control.prepare_thinkpad)
    except fan_control.FanError as e:
        return JSONResponse(status_code=400, content={"ok": False, "error": str(e)})
    except Exception:
        logging.exception("enabling fan control failed")
        return JSONResponse(status_code=500,
                            content={"ok": False, "error": "Could not enable fan control."})
    write_log("ACTION" if result.get("ok") else "ERROR", "FAN",
              "Enable fan control", actor=_admin_name(request),
              ip=_client_ip(request), detail=result.get("message", ""))
    return result


@app.post("/api/system/fans/{fan_id}/mode")
async def api_fan_mode(request: Request, fan_id: str):
    if not _authed(request):
        return _need_auth()
    _, denied = await _require(request, _grant("fan_control"))
    if denied:
        return denied
    body = await _json_body(request)
    mode = str(body.get("mode", "")).lower()
    if mode not in ("auto", "manual"):
        return JSONResponse(status_code=400,
                            content={"ok": False, "error": "Mode must be auto or manual."})
    try:
        fan = await asyncio.to_thread(fan_control.set_mode, fan_id, mode,
                                      body.get("duty"))
    except fan_control.FanError as e:
        return JSONResponse(status_code=400, content={"ok": False, "error": str(e)})
    except Exception:
        logging.exception("setting fan mode failed")
        return JSONResponse(status_code=500,
                            content={"ok": False, "error": "Could not change the fan speed."})
    write_log("ACTION", "FAN", "Set fan mode", actor=_admin_name(request),
              ip=_client_ip(request), target=fan.get("label", fan_id),
              detail=f"{mode} {body.get('duty', '')}".strip())
    return {"ok": True, "fan": fan}


@app.post("/api/system/fans/{fan_id}/restart")
async def api_fan_restart(request: Request, fan_id: str):
    if not _authed(request):
        return _need_auth()
    _, denied = await _require(request, _grant("fan_control"))
    if denied:
        return denied
    try:
        result = await asyncio.to_thread(fan_control.restart, fan_id)
    except fan_control.FanError as e:
        return JSONResponse(status_code=400, content={"ok": False, "error": str(e)})
    except Exception:
        logging.exception("restarting fan failed")
        return JSONResponse(status_code=500,
                            content={"ok": False, "error": "Could not restart the fan."})
    write_log("ACTION" if result.get("spinning") else "ERROR", "FAN",
              "Restart fan", actor=_admin_name(request), ip=_client_ip(request),
              target=result.get("fan", {}).get("label", fan_id),
              detail=f"rpm {result.get('rpm_before')} -> {result.get('rpm_after')}")
    return result

@app.get("/api/system/processes")
async def api_processes(request: Request, by: str = "cpu"):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("cpumem_detail"))
    if denied:
        return denied
    try:
        return await DB.run(System.top_processes, "mem" if by == "mem" else "cpu")
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})

@app.get("/api/system/connections")
async def api_connections(request: Request, established: int = 0):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("net_detail"))
    if denied:
        return denied
    try:
        return await DB.run(System.net_connections, established_only=bool(established))
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})

@app.get("/api/system/files")
async def api_files(request: Request, path: str = ""):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _can_browse)
    if denied:
        return denied
    root = _disk_root(perms)
    if root and not os.path.isdir(root):
        # Scoped to their own files, with no directory to scope to. Saying so is
        # better than the browser reporting that a path is not a directory.
        return {"error": "There is no home directory for this account on this "
                         "server yet, so there is nothing to browse.",
                "path": "", "parent": None, "entries": []}
    try:
        return await _fs_run(System.list_dir, path or None, root,
                             trusted=_disk_trusted(perms))
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})

@app.get("/api/system/download")
async def api_download(request: Request, path: str = ""):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, lambda p: _can_browse(p) and p.get("disk_download"))
    if denied:
        return denied
    full, reason = System.resolve_download(
        path, root=_disk_root(perms), trusted=_disk_trusted(perms))
    if reason == "not_found":
        return JSONResponse(status_code=404, content={"error": "not found"})
    if reason == "blocked":
        return JSONResponse(status_code=403, content={"error": "download blocked"})
    write_log("ACTION", "SYSTEM", "File download", actor=_admin_name(request),
              ip=_client_ip(request), target=full[:200])
    return FileResponse(full, filename=os.path.basename(full), media_type="application/octet-stream")

@app.delete("/api/system/delete")
async def api_delete_file(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, lambda p: _can_browse(p) and p.get("disk_delete"))
    if denied:
        return denied
    body = await _json_body(request)
    path = body.get("path") or ""
    ok, reason = await _fs_run(
        System.delete_file, path, _disk_root(perms),
        perms.get("role") != "admin", trusted=_disk_trusted(perms))
    if not ok:
        return _file_op_error(reason, "Delete failed.")
    write_log("ACTION", "SYSTEM", "File or folder deleted",
              actor=_admin_name(request),
              ip=_client_ip(request), target=path[:200])
    return {"status": "ok"}


_FILE_OP_ERRORS = {
    "not_found": "That item no longer exists.",
    "exists": "A file or folder with that name already exists.",
    "blocked": "That item is protected and cannot be changed.",
    "protected_contents": "That folder contains protected files, so it cannot be deleted as a whole.",
    "bad_name": "That name is not allowed.",
    "into_self": "A folder cannot be copied or moved into itself.",
    "not_a_directory": "That is not a folder.",
    "too_large": "That item is too large for this operation.",
}


def _file_op_error(reason, fallback="The operation failed."):
    if reason in _FILE_OP_ERRORS:
        code = {"not_found": 404, "exists": 409, "blocked": 403,
                "protected_contents": 403, "too_large": 413}.get(reason, 400)
        return JSONResponse(status_code=code, content={
            "error": _FILE_OP_ERRORS[reason]})
    logging.warning(f"file operation failed: {reason}")
    return JSONResponse(status_code=500, content={
        "error": fallback, "detail": str(reason)[:200]})


@app.post("/api/system/rename")
async def api_rename_file(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(
        request, lambda p: _can_browse(p) and p.get("disk_manage"))
    if denied:
        return denied
    body = await _json_body(request)
    path = body.get("path") or ""
    name = body.get("name") or ""
    ok, reason = await _fs_run(
        System.rename_path, path, name, _disk_root(perms),
        perms.get("role") != "admin", trusted=_disk_trusted(perms),
        owner=_disk_owner(perms))
    if not ok:
        return _file_op_error(reason, "Rename failed.")
    write_log("ACTION", "SYSTEM", "File renamed", actor=_admin_name(request),
              ip=_client_ip(request), target=path[:200],
              detail=f"new name={name[:160]}")
    return {"status": "ok", "name": name}


@app.post("/api/system/transfer")
async def api_transfer_file(request: Request):
    """Copy or move one item into a folder. The browser only sends paths;
    both sides are re-checked here against the sandbox and blocklists."""
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(
        request, lambda p: _can_browse(p) and p.get("disk_manage"))
    if denied:
        return denied
    body = await _json_body(request)
    path = body.get("path") or ""
    dest = body.get("dest") or ""
    mode = "move" if body.get("mode") == "move" else "copy"
    ok, reason = await _fs_run(
        System.transfer_path, path, dest, _disk_root(perms),
        perms.get("role") != "admin", mode, trusted=_disk_trusted(perms),
        owner=_disk_owner(perms))
    if not ok:
        return _file_op_error(reason, "The operation failed.")
    write_log("ACTION", "SYSTEM",
              "File moved" if mode == "move" else "File copied",
              actor=_admin_name(request), ip=_client_ip(request),
              target=path[:200], detail=f"to {dest[:160]}")
    return {"status": "ok", "mode": mode}


@app.post("/api/system/mkdir")
async def api_mkdir(request: Request):
    """Create one folder inside the folder being viewed."""
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(
        request, lambda p: _can_browse(p) and p.get("disk_manage"))
    if denied:
        return denied
    body = await _json_body(request)
    path = body.get("path") or ""
    name = body.get("name") or ""
    ok, reason = await _fs_run(
        System.mkdir_path, path, name, _disk_root(perms),
        perms.get("role") != "admin", trusted=_disk_trusted(perms),
        owner=_disk_owner(perms))
    if not ok:
        return _file_op_error(reason, "Could not create the folder.")
    write_log("ACTION", "SYSTEM", "Folder created", actor=_admin_name(request),
              ip=_client_ip(request), target=path[:200],
              detail=f"name={name[:160]}")
    return {"status": "ok", "name": name}


@app.get("/api/system/properties")
async def api_properties(request: Request, path: str = ""):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _can_browse)
    if denied:
        return denied
    info = await _fs_run(System.path_properties, path, _disk_root(perms),
                         trusted=_disk_trusted(perms))
    if info.get("error"):
        return _file_op_error(info["error"], "Could not read that item.")
    return info


@app.get("/api/system/archive")
async def api_archive(request: Request, path: str = ""):
    """Download a folder as a zip built on this server."""
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(
        request, lambda p: _can_browse(p) and p.get("disk_download"))
    if denied:
        return denied
    tmp, name, reason = await _fs_run(
        System.build_archive, path, _disk_root(perms),
        trusted=_disk_trusted(perms))
    if reason:
        code = 404 if reason == "not_found" else 413 if reason == "too_large" \
            else 403 if reason == "blocked" else 400
        message = ("That item no longer exists." if reason == "not_found" else
                   "That folder is too large to download as one archive." if reason == "too_large" else
                   "That item is protected and cannot be downloaded." if reason == "blocked" else
                   "Could not build the archive.")
        return JSONResponse(status_code=code, content={"error": message})
    write_log("ACTION", "SYSTEM", "Folder archived for download",
              actor=_admin_name(request), ip=_client_ip(request),
              target=path[:200])

    def chunks():
        try:
            while True:
                data = tmp.read(65536)
                if not data:
                    break
                yield data
        finally:
            try:
                tmp.close()
            except Exception:
                pass

    return StreamingResponse(
        chunks(), media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
        background=BackgroundTask(tmp.close))

_UPLOAD_ERRORS = {
    "blocked": "Uploads are not allowed in that folder.",
    "not_a_directory": "That is not a folder.",
    "bad_name": "That file name is not allowed.",
    "name_too_long": "That file name is too long.",
    "exists": "A file with that name already exists in this folder.",
    "no_owner": "The system account for this folder no longer exists.",
}

def _upload_limit_text():
    limit = System.MAX_UPLOAD_BYTES
    if limit and limit % (1024 ** 3) == 0:
        return f"{limit // (1024 ** 3)} GB"
    return f"{max(1, limit // (1024 ** 2))} MB"

@app.post("/api/system/upload")
async def api_upload_file(request: Request, path: str = "", name: str = ""):
    """Stream one file from the browser into the folder being browsed.

    The name and folder arrive as query parameters and the file is the raw
    request body, the same shape the avatar upload uses, so no multipart parser
    sits in the request path. Nothing is written under the real name until the
    whole body has arrived, and an existing name is never replaced.
    """
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(
        request, lambda p: _can_browse(p) and p.get("disk_upload"))
    if denied:
        return denied
    root = _disk_root(perms)
    directory, dest, reason = System.resolve_upload(
        path, name, root, staff=perms.get("role") != "admin",
        trusted=_disk_trusted(perms))
    if reason:
        code = 409 if reason == "exists" else 403 if reason == "blocked" else 400
        return JSONResponse(status_code=code, content={
            "error": _UPLOAD_ERRORS.get(reason, "Upload refused.")})

    limit = System.MAX_UPLOAD_BYTES
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        return JSONResponse(status_code=413, content={
            "error": f"Use a file under {_upload_limit_text()}."})

    try:
        fd, temp_path = tempfile.mkstemp(prefix=".argus-upload-", dir=directory)
    except OSError as e:
        logging.error(f"could not create an upload staging file: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not save the upload."})

    total = 0
    too_large = False
    try:
        with os.fdopen(fd, "wb", closefd=False) as out:
            async for chunk in request.stream():
                if not chunk:
                    continue
                total += len(chunk)
                if total > limit:
                    too_large = True
                    break
                out.write(chunk)
        if too_large:
            return JSONResponse(status_code=413, content={
                "error": f"Use a file under {_upload_limit_text()}."})
        owner = (perms.get("os_username")
                 if perms.get("disk_scope") == panel_users.DISK_OWN else None)
        ok, detail = await _fs_run(System.finish_upload, fd, dest, owner)
        if not ok:
            code = 409 if detail == "exists" else 403 if detail == "blocked" else 500
            return JSONResponse(status_code=code, content={
                "error": _UPLOAD_ERRORS.get(detail, "Could not save the upload.")})
    except Exception as e:
        logging.error(f"upload failed: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not save the upload."})
    finally:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass
    write_log("ACTION", "SYSTEM", "File uploaded", actor=_admin_name(request),
              ip=_client_ip(request), target=dest[:200], detail=f"{total} bytes")
    return {"status": "ok", "name": name, "path": dest, "size": total}

# ---- management bind config ----
@app.get("/api/system/config")
async def api_config_get(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    return mgmt_config_view()

@app.post("/api/system/config")
async def api_config_set(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await request.json()
    try:
        host, port = await DB.run(set_mgmt_config, body.get("host"), body.get("port"))
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})
    needs_restart = (host != SERVER_RUNTIME["host"] or port != SERVER_RUNTIME["port"])
    write_log("ACTION", "SYSTEM", "Saved launch config", actor=_admin_name(request),
              ip=_client_ip(request), target=f"{host}:{port}")
    return {"status": "ok", "host": host, "port": port, "needs_restart": needs_restart}

# ---------------------------------------------------------------------------
# Linked management servers: local admin side
# ---------------------------------------------------------------------------
def _merge_public_identity(ident):
    """The identity card. The key is shown only on this admin-only response."""
    return {"server_uid": ident.get("server_uid"), "label": ident.get("label"),
            "key": ident.get("key")}


def _merge_servers_view():
    ident = merge_servers.ensure_local_identity()
    return {
        "identity": _merge_public_identity(ident),
        "version": merge_servers.panel_version(),
        "servers": merge_servers.list_servers(),
        "requests": merge_servers.list_requests(),
    }


@app.get("/api/config/servers")
async def api_merge_servers(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    try:
        return await DB.run(_merge_servers_view)
    except Exception as e:
        logging.error(f"linked-server view failed: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not read linked servers."})


@app.post("/api/config/servers")
async def api_merge_server_add(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    try:
        server_id = await DB.run(
            merge_servers.create_server,
            body.get("name"), body.get("host"), body.get("port"),
            body.get("path"), body.get("key"), _admin_name(request))
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})
    except Exception as e:
        logging.error(f"linked-server add failed: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not save that server."})
    result = await DB.run_net(merge_servers.handshake, server_id)
    write_log("ACTION", "SERVER", "Added linked server", actor=_admin_name(request),
              ip=_client_ip(request), target=(body.get("host") or "")[:200],
              detail=result.get("status", ""))
    row = await DB.run(merge_servers.get_server, server_id)
    return {"status": "ok", "server": row, "handshake": result}


@app.post("/api/config/servers/{server_id}/key")
async def api_merge_server_key(request: Request, server_id: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    row = await DB.run(merge_servers.get_server, server_id, False)
    try:
        ok = await DB.run(merge_servers.replace_server_key, server_id, body.get("key"))
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})
    if not ok:
        return JSONResponse(status_code=404, content={"error": "No such server."})
    issuer = (row or {}).get("server_uid") or ""
    if issuer:
        _merge_revoke_bump(issuer)
    await _end_merge_proxies(server_id)
    result = await DB.run_net(merge_servers.handshake, server_id)
    write_log("ACTION", "SECURITY", "Replaced linked-server key",
              actor=_admin_name(request), ip=_client_ip(request),
              target=server_id, detail=result.get("status", ""))
    return {"status": "ok", "result": result,
            "server": await DB.run(merge_servers.get_server, server_id)}


@app.post("/api/config/servers/reorder")
async def api_merge_servers_reorder(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    ids = body.get("ids") if isinstance(body.get("ids"), list) else []
    await DB.run(merge_servers.reorder_servers, [str(i) for i in ids if i])
    return {"status": "ok"}


@app.post("/api/config/servers/rotate-key")
async def api_merge_rotate_key(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    ident = await DB.run(merge_servers.rotate_local_key)
    # The old key may have been shared with every linked panel; cut their live
    # root shells too, not just future token checks. The generation bump
    # catches a session that is still between approval and registration.
    _close_merge_terminals()
    _merge_revoke_all()
    write_log("ACTION", "SECURITY", "Rotated linked-server key",
              actor=_admin_name(request), ip=_client_ip(request),
              target=ident.get("server_uid", ""))
    return {"status": "ok", "identity": _merge_public_identity(ident)}


@app.get("/api/config/servers/requests")
async def api_merge_requests(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    return {"requests": await DB.run(merge_servers.list_requests)}


@app.post("/api/config/servers/requests/{server_uid}")
async def api_merge_request_decide(request: Request, server_uid: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    action = (body.get("action") or "").strip().lower()
    if action not in ("allow", "deny"):
        return JSONResponse(status_code=400, content={"error": "Choose allow or deny."})
    record = await DB.run(merge_servers.request_record, server_uid)
    if action == "deny" and (record or {}).get("status") == "allowed":
        # Once a manager is approved, only that manager can remove the link.
        # The managed side can still deny a request that is waiting, and can
        # deny again after the manager removes it, but it cannot silently pull
        # the link out from under the panel that owns it.
        return JSONResponse(status_code=409, content={
            "error": "This server is already managed. Only the managing panel can remove the link."})
    ok = await DB.run(merge_servers.decide_request, server_uid,
                      action == "allow", _admin_name(request))
    if not ok:
        return JSONResponse(status_code=404, content={"error": "No such request."})
    if action == "deny":
        # Revocation is immediate: do not leave a root shell open from the panel
        # whose access was just withdrawn. The generation bump also covers one
        # that has not reached _TERMS yet.
        _merge_revoke_bump(server_uid)
        _close_merge_terminals(server_uid)
    write_log("ACTION", "SECURITY",
              "Allowed linked server" if action == "allow" else "Denied linked server",
              actor=_admin_name(request), ip=_client_ip(request), target=server_uid)
    return {"status": "ok"}


@app.post("/api/config/servers/{server_id}/retry")
async def api_merge_server_retry(request: Request, server_id: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    row = await DB.run(merge_servers.get_server, server_id)
    if not row:
        return JSONResponse(status_code=404, content={"error": "No such server."})
    if row.get("server_uid"):
        result = await DB.run_net(merge_servers.refresh_status, server_id)
    else:
        result = await DB.run_net(merge_servers.handshake, server_id)
    return {"status": "ok", "result": result,
            "server": await DB.run(merge_servers.get_server, server_id)}


@app.delete("/api/config/servers/{server_id}")
async def api_merge_server_delete(request: Request, server_id: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    row = await DB.run(merge_servers.get_server, server_id, True)
    if not row:
        return JSONResponse(status_code=404, content={"error": "No such server."})
    # The manager owns the link, so it also owns the cleanup. Tell the other
    # panel to drop its allowed request and bound key before the local key is
    # deleted. Without that the managed side keeps a stale trusted entry, and
    # a later re-add conflicts with the old link key.
    previous_status = row.get("status") or "pending"
    previous_approved = bool(row.get("approved"))
    await DB.run(merge_servers.update_server, server_id, status="unlinking")
    try:
        unlink = await DB.run_net(merge_servers.unlink_peer, server_id)
    except Exception as e:
        unlink = {"ok": False, "status": "error",
                  "error": f"{type(e).__name__}: {e}"}
    force = (request.query_params.get("force") or "").lower() in ("1", "true", "yes")
    if not unlink.get("ok") and not force:
        # Leave the link usable so the admin can retry once the other panel is
        # back. The temporary status is never shown as a real link state.
        await DB.run(merge_servers.update_server, server_id,
                     status=previous_status, approved=previous_approved)
        return JSONResponse(status_code=502, content={
            "error": ("That panel did not confirm the link removal. "
                      "Bring it online and try again, or remove this link locally."),
            "can_force": True,
            "unlink": unlink,
        })
    ok = await DB.run(merge_servers.delete_server, server_id)
    if not ok:
        await DB.run(merge_servers.update_server, server_id,
                     status=previous_status, approved=previous_approved)
        return JSONResponse(status_code=404, content={"error": "No such server."})
    # The row is gone, so nothing can reattach to those shells. End the live
    # proxies instead of leaving remote root terminals running behind it.
    await _end_merge_proxies(server_id)
    forced = bool(force and not unlink.get("ok"))
    warning = ("The link was removed on this panel, but the other panel did not confirm it. "
               "It may keep an old entry until it is online and the link is removed again.") if forced else ""
    write_log("ACTION", "SERVER", "Removed linked server", actor=_admin_name(request),
              ip=_client_ip(request), target=(row or {}).get("host", server_id),
              status="ok" if not forced else "warn")
    return {"status": "ok", "unlink": unlink, "forced": forced,
            "warning": warning}

# ---------------------------------------------------------------------------
# Linked management servers: what another panel may call
#
# These routes are exempt from the Cloudflare edge gate in _CloudflareOnly and
# do their own work: verify the JWT against the key that peer bound at
# handshake time (or this panel's key for the first handshake and the status
# poll), check the issuer is an allowed request, then check the scope the token
# was minted for.
# ---------------------------------------------------------------------------
async def _merge_local_identity():
    return await DB.run(merge_servers.ensure_local_identity)


def _merge_token_error(err):
    content = {"error": (err or {}).get("error") or "Invalid server token."}
    if (err or {}).get("code"):
        content["code"] = err["code"]
    return JSONResponse(status_code=int((err or {}).get("status") or 401),
                        content=content)


async def _merge_incoming(request: Request, required_scope=None, purpose="api",
                          allow_pending=False):
    ident = await _merge_local_identity()
    token = merge_servers._token_from_request(request)
    data, err = await DB.run(merge_servers.verify_incoming, token, purpose,
                             allow_pending, True, ident)
    if err:
        return None, _merge_token_error(err)
    scopes = data.get("scopes") or []
    if required_scope and required_scope not in scopes:
        return None, JSONResponse(status_code=401, content={"error": "That scope is not granted."})
    return data, None


@app.post("/api/merge/handshake")
async def api_merge_handshake(request: Request):
    ident = await _merge_local_identity()
    token = merge_servers._token_from_request(request)
    data, err = await DB.run(merge_servers.verify_incoming, token, "handshake",
                             True, False, ident)
    if err:
        return _merge_token_error(err)
    try:
        body = await request.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        body = {}
    link_key = body.get("link_key")
    if not isinstance(link_key, str) or not 16 <= len(link_key) <= 200 or \
            any(ord(ch) < 32 or ord(ch) == 127 for ch in link_key):
        return JSONResponse(status_code=400, content={
            "error": "The link key is missing or not valid.",
            "code": "link_key_invalid"})
    hostname = (body.get("hostname") or data.get("hostname") or "")
    # Prefer the address this request actually came from over a self-reported
    # string: the request row is there to tell the admin where to look.
    host = _client_ip(request) or body.get("host") or data.get("host") or ""
    # The token is signed, so its version claim cannot be invented by the
    # request body or a middle hop.
    remote_version = str(data.get("version") or "")[:64]
    try:
        status = await DB.run(merge_servers.record_request, data.get("iss"),
                              hostname, host, "", remote_version, link_key)
    except merge_servers.PeerKeyConflict as e:
        return JSONResponse(status_code=409, content={
            "error": str(e), "code": "link_key_mismatch"})
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})
    record = await DB.run(merge_servers.request_record, data.get("iss"))
    write_log("INFO", "SECURITY", "Linked server handshake",
              actor=f"merge:{str(data.get('iss'))[:12]}",
              ip=_client_ip(request), target=(hostname or host)[:200],
              detail=f"status={status} bound={bool(record.get('has_peer_key'))} "
                     f"version={remote_version or 'unknown'}")
    return {"status": "allowed" if status == "allowed" else status,
            "server_uid": ident.get("server_uid"),
            "hostname": ident.get("label"),
            "key_bound": bool(record.get("has_peer_key")),
            "version": merge_servers.panel_version()}


@app.get("/api/merge/status")
async def api_merge_status(request: Request):
    data, err = await _merge_incoming(request, purpose="status", allow_pending=True)
    if err:
        return err
    record = await DB.run(merge_servers.request_record, data.get("iss"))
    status = record.get("status")
    ident = await _merge_local_identity()
    return {"status": "allowed" if status == "allowed" else status,
            "link_key_required": bool(status == "allowed" and
                                      not record.get("has_peer_key")),
            "server_uid": ident.get("server_uid"),
            "hostname": ident.get("label"),
            "version": merge_servers.panel_version()}


@app.post("/api/merge/unlink")
async def api_merge_unlink(request: Request):
    """A manager removed its local link; drop the matching request here.

    The token is signed with the key bound to that one peer, so a different
    panel cannot unlink somebody else's record. This is cleanup, not a general
    revoke: the managed panel still cannot call the admin decision endpoint on
    an allowed link.
    """
    data, err = await _merge_incoming(request, purpose="unlink", allow_pending=True)
    if err:
        return err
    uid = str(data.get("iss") or "")
    if not uid:
        return JSONResponse(status_code=400, content={"error": "Missing issuer."})
    removed = await DB.run(merge_servers.delete_request, uid)
    _merge_revoke_bump(uid)
    _close_merge_terminals(uid)
    write_log("INFO", "SECURITY", "Linked server removed its link",
              actor=f"merge:{uid[:12]}", target=uid)
    return {"status": "removed", "removed": bool(removed)}


@app.get("/api/merge/static")
async def api_merge_static(request: Request):
    data, err = await _merge_incoming(request)
    if err:
        return err
    try:
        return await DB.run(System.static_info)
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


def _merge_stats_payload(stats, scopes):
    """The metric fields one linked token is allowed to see.

    Shared by the HTTP route and the linked stats websocket so the two cannot
    drift: a field added to one is added to both.
    """
    scopes = set(scopes or ())
    out = {"scopes": sorted(scopes), "ts": stats.get("ts"),
           "uptime_seconds": stats.get("uptime_seconds")}
    if "cpu" in scopes:
        out.update(cpu_percent=stats.get("cpu_percent"),
                   cpu_per_core=stats.get("cpu_per_core"),
                   processes=stats.get("processes"),
                   power=stats.get("power"))
    if "cpu" in scopes or "disk" in scopes:
        # The load average sits in the disk card, exactly as it does locally,
        # so a disk-only account must still get it.
        out["load"] = stats.get("load")
    if "memory" in scopes:
        out.update(ram=stats.get("ram"), swap=stats.get("swap"))
    if "network" in scopes:
        out["net"] = stats.get("net")
    if "disk" in scopes:
        out["disk"] = stats.get("disk")
    return out


@app.get("/api/merge/stats")
async def api_merge_stats(request: Request):
    data, err = await _merge_incoming(request)
    if err:
        return err
    scopes = set(data.get("scopes") or [])
    try:
        stats = await DB.run(System.live_stats)
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})
    return _merge_stats_payload(stats, scopes)


@app.get("/api/merge/processes")
async def api_merge_processes(request: Request, by: str = "cpu"):
    data, err = await _merge_incoming(request)
    if err:
        return err
    scopes = set(data.get("scopes") or [])
    needed = "memory" if by == "mem" else "cpu"
    if needed not in scopes:
        return JSONResponse(status_code=401, content={"error": "That process view is not granted."})
    try:
        result = await DB.run(System.top_processes, "mem" if by == "mem" else "cpu")
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})
    # The table can be opened with either scope. Do not leak the other column
    # just because System computes both in one pass.
    for proc in result.get("processes") or []:
        if "cpu" not in scopes:
            proc.pop("cpu", None)
        if "memory" not in scopes:
            proc.pop("mem", None)
    return result


@app.get("/api/merge/connections")
async def api_merge_connections(request: Request, established: int = 0):
    data, err = await _merge_incoming(request, required_scope="network")
    if err:
        return err
    try:
        return await DB.run(System.net_connections, established_only=bool(established))
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@app.get("/api/merge/files")
async def api_merge_files(request: Request, path: str = ""):
    data, err = await _merge_incoming(request, required_scope="disk")
    if err:
        return err
    try:
        # A linked admin, or a staff member an admin granted disk on this
        # server, gets the whole filesystem. The user-scoped home restriction
        # belongs to accounts on this panel, not to the linked server.
        trusted = data.get("role") == "admin"
        return await _fs_run(System.list_dir, path or None, None,
                             trusted=trusted)
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@app.get("/api/merge/download")
async def api_merge_download(request: Request, path: str = ""):
    data, err = await _merge_incoming(request, required_scope="disk")
    if err:
        return err
    full, reason = System.resolve_download(
        path, root=None, trusted=(data.get("role") == "admin"))
    if reason == "not_found":
        return JSONResponse(status_code=404, content={"error": "not found"})
    if reason == "blocked":
        return JSONResponse(status_code=403, content={"error": "download blocked"})
    write_log("ACTION", "SYSTEM", "Linked file download",
              actor=f"merge:{str(data.get('iss'))[:12]}",
              ip=_client_ip(request), target=full[:200])
    return FileResponse(full, filename=os.path.basename(full),
                        media_type="application/octet-stream")


@app.get("/api/merge/archive")
async def api_merge_archive(request: Request, path: str = ""):
    data, err = await _merge_incoming(request, required_scope="disk")
    if err:
        return err
    tmp, name, reason = await _fs_run(
        System.build_archive, path, None,
        trusted=(data.get("role") == "admin"))
    if reason:
        code = 404 if reason == "not_found" else 413 if reason == "too_large" \
            else 403 if reason == "blocked" else 400
        message = ("not found" if reason == "not_found" else
                   "That folder is too large to download as one archive." if reason == "too_large" else
                   "download blocked" if reason == "blocked" else
                   "Could not build the archive.")
        return JSONResponse(status_code=code, content={"error": message})
    write_log("ACTION", "SYSTEM", "Linked folder download",
              actor=f"merge:{str(data.get('iss'))[:12]}",
              ip=_client_ip(request), target=path[:200])

    def chunks():
        try:
            while True:
                data = tmp.read(65536)
                if not data:
                    break
                yield data
        finally:
            try:
                tmp.close()
            except Exception:
                pass

    return StreamingResponse(
        chunks(), media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
        background=BackgroundTask(tmp.close))


@app.get("/api/merge/properties")
async def api_merge_properties(request: Request, path: str = ""):
    data, err = await _merge_incoming(request, required_scope="disk")
    if err:
        return err
    info = await _fs_run(
        System.path_properties, path, None,
        trusted=(data.get("role") == "admin"))
    if info.get("error"):
        return _file_op_error(info["error"], "Could not read that item.")
    return info


@app.post("/api/merge/rename")
async def api_merge_rename(request: Request):
    data, err = await _merge_incoming(request, required_scope="disk")
    if err:
        return err
    role = data.get("role") or "staff"
    body = await _json_body(request)
    path = body.get("path") or ""
    name = body.get("name") or ""
    ok, reason = await _fs_run(
        System.rename_path, path, name, None, role != "admin",
        trusted=(role == "admin"))
    if not ok:
        return _file_op_error(reason, "Rename failed.")
    write_log("ACTION", "SYSTEM", "Linked file renamed",
              actor=f"merge:{str(data.get('iss'))[:12]}",
              ip=_client_ip(request), target=path[:200],
              detail=f"new name={name[:160]}")
    return {"status": "ok", "name": name}


@app.post("/api/merge/transfer")
async def api_merge_transfer(request: Request):
    data, err = await _merge_incoming(request, required_scope="disk")
    if err:
        return err
    role = data.get("role") or "staff"
    body = await _json_body(request)
    path = body.get("path") or ""
    dest = body.get("dest") or ""
    mode = "move" if body.get("mode") == "move" else "copy"
    ok, reason = await _fs_run(
        System.transfer_path, path, dest, None, role != "admin", mode,
        trusted=(role == "admin"))
    if not ok:
        return _file_op_error(reason, "The operation failed.")
    write_log("ACTION", "SYSTEM",
              "Linked file moved" if mode == "move" else "Linked file copied",
              actor=f"merge:{str(data.get('iss'))[:12]}",
              ip=_client_ip(request), target=path[:200],
              detail=f"to {dest[:160]}")
    return {"status": "ok", "mode": mode}


@app.post("/api/merge/mkdir")
async def api_merge_mkdir(request: Request):
    data, err = await _merge_incoming(request, required_scope="disk")
    if err:
        return err
    role = data.get("role") or "staff"
    body = await _json_body(request)
    path = body.get("path") or ""
    name = body.get("name") or ""
    ok, reason = await _fs_run(
        System.mkdir_path, path, name, None, role != "admin",
        trusted=(role == "admin"))
    if not ok:
        return _file_op_error(reason, "Could not create the folder.")
    write_log("ACTION", "SYSTEM", "Linked folder created",
              actor=f"merge:{str(data.get('iss'))[:12]}",
              ip=_client_ip(request), target=path[:200],
              detail=f"name={name[:160]}")
    return {"status": "ok", "name": name}


@app.delete("/api/merge/delete")
async def api_merge_delete(request: Request):
    data, err = await _merge_incoming(request, required_scope="disk")
    if err:
        return err
    role = data.get("role") or "staff"
    body = await _json_body(request)
    path = body.get("path") or ""
    ok, reason = await _fs_run(
        System.delete_file, path, None, role != "admin",
        trusted=(role == "admin"))
    if not ok:
        return _file_op_error(reason, "Delete failed.")
    write_log("ACTION", "SYSTEM", "Linked file deleted",
              actor=f"merge:{str(data.get('iss'))[:12]}",
              ip=_client_ip(request), target=path[:200])
    return {"status": "ok"}


@app.post("/api/merge/upload")
async def api_merge_upload(request: Request, path: str = "", name: str = ""):
    data, err = await _merge_incoming(request, required_scope="disk")
    if err:
        return err
    # The role comes from the signed token, not the request body: a staff
    # account with the disk scope still cannot aim a root-owned upload at a
    # system path. Missing role claims fall back to the restrictive side.
    role = data.get("role") or "staff"
    directory, dest, reason = System.resolve_upload(
        path, name, None, staff=role != "admin", trusted=(role == "admin"))
    if reason:
        code = 409 if reason == "exists" else 403 if reason == "blocked" else 400
        return JSONResponse(status_code=code, content={
            "error": _UPLOAD_ERRORS.get(reason, "Upload refused.")})
    limit = System.MAX_UPLOAD_BYTES
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        return JSONResponse(status_code=413, content={"error": f"Use a file under {_upload_limit_text()}."})
    try:
        fd, temp_path = tempfile.mkstemp(prefix=".argus-merge-upload-", dir=directory)
    except OSError:
        return JSONResponse(status_code=500, content={"error": "Could not save the upload."})
    total = 0
    too_large = False
    try:
        with os.fdopen(fd, "wb", closefd=False) as out:
            async for chunk in request.stream():
                if not chunk:
                    continue
                total += len(chunk)
                if total > limit:
                    too_large = True
                    break
                out.write(chunk)
        if too_large:
            return JSONResponse(status_code=413, content={"error": f"Use a file under {_upload_limit_text()}."})
        ok, detail = await _fs_run(System.finish_upload, fd, dest, None)
        if not ok:
            code = 409 if detail == "exists" else 403 if detail == "blocked" else 500
            return JSONResponse(status_code=code, content={
                "error": _UPLOAD_ERRORS.get(detail, "Could not save the upload.")})
    except Exception:
        return JSONResponse(status_code=500, content={"error": "Could not save the upload."})
    finally:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass
    write_log("ACTION", "SYSTEM", "Linked file uploaded",
              actor=f"merge:{str(data.get('iss'))[:12]}", target=dest[:200],
              detail=f"{total} bytes")
    return {"status": "ok", "name": name, "path": dest, "size": total}


# ---------------------------------------------------------------------------
# Linked management servers: what this panel calls on another panel
# ---------------------------------------------------------------------------
def _merge_local_uid():
    return merge_servers.ensure_local_identity().get("server_uid", "")


async def _merge_access(request: Request, server_id, required=None, admin_only=False,
                        grant=None):
    perms = await _current_permissions(request)
    if admin_only and perms.get("role") != "admin":
        return None, None, None, JSONResponse(status_code=403, content={"error": "Only an admin can do that."})
    server = await DB.run(merge_servers.get_server, server_id, False)
    if not server:
        return None, None, None, JSONResponse(status_code=404, content={"error": "No such server."})
    if not server.get("approved"):
        return None, None, None, JSONResponse(status_code=403, content={
            "error": "That server has not allowed this panel yet."})
    has_access, scopes = merge_servers.access_for_user(
        perms.get("username", ""), perms.get("role"), server)
    if not has_access:
        # The overview is shared with every account an admin gave this server,
        # even one with no metric boxes ticked, but not with someone who was
        # never given the server in User Management.
        return None, None, None, JSONResponse(status_code=403, content={
            "error": "You do not have access to that linked server."})
    if required and required not in scopes:
        return None, None, None, JSONResponse(status_code=403, content={
            "error": "You do not have access to that part of the linked server."})
    if grant and not perms.get(grant):
        # The link only carries metric scopes, so the local grant is checked
        # here as well. Holding the disk scope is not enough to delete or write
        # on the other panel if this account was never given that grant.
        return None, None, None, JSONResponse(status_code=403, content={
            "error": "Not permitted."})
    return perms, server, scopes, None


def _merge_failure(code, data, err, server):
    if code == 401:
        return JSONResponse(status_code=403, content={
            "error": (data or {}).get("error") or err or "That server refused this panel.",
            "server_status": "denied", "upstream": code})
    if code == 403:
        # 403 from a merge endpoint is an operation refusal (for example a
        # protected file), not a withdrawn link. Leave the link approved.
        return JSONResponse(status_code=403, content={
            "error": (data or {}).get("error") or err or "That server refused the request.",
            "server_status": "connected", "upstream": code})
    return JSONResponse(status_code=502, content={
        "error": (data or {}).get("error") or err or "That server could not be reached.",
        "server_status": "down", "upstream": code})


@app.get("/api/merge/servers")
async def api_merge_visible_servers(request: Request):
    if not _authed(request):
        return _need_auth()
    perms = await _current_permissions(request)
    role = perms.get("role")
    servers = await DB.run(merge_servers.servers_for_user, perms.get("username", ""), role)
    return {"is_admin": role == "admin",
            "version": merge_servers.panel_version(),
            "local": {
                "name": await DB.run(merge_servers.local_label),
                "server_uid": await DB.run(_merge_local_uid)},
            "servers": servers}


@app.post("/api/merge/servers/reorder")
async def api_merge_visible_reorder(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    ids = body.get("ids") if isinstance(body.get("ids"), list) else []
    await DB.run(merge_servers.reorder_servers, [str(i) for i in ids if i])
    return {"status": "ok"}


@app.get("/api/merge/server/{server_id}/static")
async def api_merge_remote_static(request: Request, server_id: str):
    if not _authed(request):
        return _need_auth()
    perms, server, scopes, err = await _merge_access(request, server_id)
    if err:
        return err
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), "/api/merge/static", "GET", None, None, 10)
    if code != 200:
        return _merge_failure(code, data, msg, server)
    return data


@app.get("/api/merge/server/{server_id}/stats")
async def api_merge_remote_stats(request: Request, server_id: str):
    if not _authed(request):
        return _need_auth()
    perms, server, scopes, err = await _merge_access(request, server_id)
    if err:
        return err
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), "/api/merge/stats", "GET", None, None, 8)
    if code != 200:
        return _merge_failure(code, data, msg, server)
    return data


@app.get("/api/merge/server/{server_id}/processes")
async def api_merge_remote_processes(request: Request, server_id: str, by: str = "cpu"):
    if not _authed(request):
        return _need_auth()
    required = "cpu" if by != "mem" else "memory"
    perms, server, scopes, err = await _merge_access(request, server_id, required)
    if err:
        return err
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), f"/api/merge/processes?by={'mem' if by == 'mem' else 'cpu'}",
        "GET", None, None, 10)
    if code != 200:
        return _merge_failure(code, data, msg, server)
    return data


@app.get("/api/merge/server/{server_id}/connections")
async def api_merge_remote_connections(request: Request, server_id: str,
                                       established: int = 0):
    if not _authed(request):
        return _need_auth()
    perms, server, scopes, err = await _merge_access(request, server_id, "network")
    if err:
        return err
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"),
        "/api/merge/connections" + ("?established=1" if established else ""),
        "GET", None, None, 10)
    if code != 200:
        return _merge_failure(code, data, msg, server)
    return data


@app.get("/api/merge/server/{server_id}/files")
async def api_merge_remote_files(request: Request, server_id: str, path: str = ""):
    if not _authed(request):
        return _need_auth()
    perms, server, scopes, err = await _merge_access(request, server_id, "disk")
    if err:
        return err
    from urllib.parse import urlencode
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), "/api/merge/files?" + urlencode({"path": path}),
        "GET", None, None, 15)
    if code != 200:
        return _merge_failure(code, data, msg, server)
    return data


@app.get("/api/merge/server/{server_id}/properties")
async def api_merge_remote_properties(request: Request, server_id: str,
                                      path: str = ""):
    if not _authed(request):
        return _need_auth()
    perms, server, scopes, err = await _merge_access(request, server_id, "disk")
    if err:
        return err
    from urllib.parse import urlencode
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), "/api/merge/properties?" + urlencode({"path": path}),
        "GET", None, None, 30)
    if code != 200:
        return _merge_failure(code, data, msg, server)
    return data


def _stream_remote(resp, media_type, headers=None):
    def chunks():
        try:
            while True:
                data = resp.read(65536)
                if not data:
                    break
                yield data
        finally:
            try:
                resp.close()
            except Exception:
                pass
    return StreamingResponse(chunks(), media_type=media_type, headers=headers or {})


@app.get("/api/merge/server/{server_id}/download")
async def api_merge_remote_download(request: Request, server_id: str, path: str = ""):
    if not _authed(request):
        return _need_auth()
    perms, server, scopes, err = await _merge_access(
        request, server_id, "disk", grant="disk_download")
    if err:
        return err
    resp, error = await DB.run_net(
        merge_servers.open_download, server, perms.get("username", ""),
        perms.get("role"), path, 30)
    if not resp:
        return JSONResponse(status_code=502, content={"error": error or "That server could not send the file."})
    headers = {}
    disp = resp.headers.get("content-disposition")
    if disp:
        headers["Content-Disposition"] = disp
    return _stream_remote(resp, "application/octet-stream", headers)


@app.get("/api/merge/server/{server_id}/archive")
async def api_merge_remote_archive(request: Request, server_id: str, path: str = ""):
    if not _authed(request):
        return _need_auth()
    perms, server, scopes, err = await _merge_access(
        request, server_id, "disk", grant="disk_download")
    if err:
        return err
    resp, error = await DB.run_net(
        merge_servers.open_archive, server, perms.get("username", ""),
        perms.get("role"), path, 1800)
    if not resp:
        return JSONResponse(status_code=502, content={
            "error": error or "That server could not build the archive."})
    headers = {}
    disp = resp.headers.get("content-disposition")
    if disp:
        headers["Content-Disposition"] = disp
    return _stream_remote(resp, "application/zip", headers)


@app.post("/api/merge/server/{server_id}/rename")
async def api_merge_remote_rename(request: Request, server_id: str):
    if not _authed(request):
        return _need_auth()
    perms, server, scopes, err = await _merge_access(
        request, server_id, "disk", grant="disk_manage")
    if err:
        return err
    body = await _json_body(request)
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), "/api/merge/rename", "POST",
        {"path": body.get("path") or "", "name": body.get("name") or ""},
        None, 15)
    if code != 200:
        return _merge_failure(code, data, msg, server)
    return data


@app.post("/api/merge/server/{server_id}/mkdir")
async def api_merge_remote_mkdir(request: Request, server_id: str):
    if not _authed(request):
        return _need_auth()
    perms, server, scopes, err = await _merge_access(
        request, server_id, "disk", grant="disk_manage")
    if err:
        return err
    body = await _json_body(request)
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), "/api/merge/mkdir", "POST",
        {"path": body.get("path") or "", "name": body.get("name") or ""},
        None, 15)
    if code != 200:
        return _merge_failure(code, data, msg, server)
    return data


@app.post("/api/merge/server/{server_id}/transfer")
async def api_merge_remote_transfer(request: Request, server_id: str):
    if not _authed(request):
        return _need_auth()
    perms, server, scopes, err = await _merge_access(
        request, server_id, "disk", grant="disk_manage")
    if err:
        return err
    body = await _json_body(request)
    mode = "move" if body.get("mode") == "move" else "copy"
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), "/api/merge/transfer", "POST",
        {"path": body.get("path") or "", "dest": body.get("dest") or "",
         "mode": mode},
        None, 600)
    if code != 200:
        return _merge_failure(code, data, msg, server)
    return data


@app.delete("/api/merge/server/{server_id}/delete")
async def api_merge_remote_delete(request: Request, server_id: str):
    if not _authed(request):
        return _need_auth()
    perms, server, scopes, err = await _merge_access(
        request, server_id, "disk", grant="disk_delete")
    if err:
        return err
    body = await _json_body(request)
    code, data, msg = await DB.run_net(
        merge_servers.call_for_user, server, perms.get("username", ""),
        perms.get("role"), "/api/merge/delete", "DELETE",
        {"path": body.get("path") or ""}, None, 15)
    if code != 200:
        return _merge_failure(code, data, msg, server)
    return data


@app.post("/api/merge/server/{server_id}/upload")
async def api_merge_remote_upload(request: Request, server_id: str,
                                  path: str = "", name: str = ""):
    if not _authed(request):
        return _need_auth()
    perms, server, scopes, err = await _merge_access(
        request, server_id, "disk", grant="disk_upload")
    if err:
        return err
    limit = System.MAX_UPLOAD_BYTES
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        return JSONResponse(status_code=413, content={"error": f"Use a file under {_upload_limit_text()}."})
    try:
        fd, temp_path = tempfile.mkstemp(prefix=".argus-merge-forward-")
    except OSError:
        return JSONResponse(status_code=500, content={"error": "Could not stage the upload."})
    total = 0
    too_large = False
    try:
        with os.fdopen(fd, "wb") as out:
            async for chunk in request.stream():
                if not chunk:
                    continue
                total += len(chunk)
                if total > limit:
                    too_large = True
                    break
                out.write(chunk)
        if too_large:
            return JSONResponse(status_code=413, content={"error": f"Use a file under {_upload_limit_text()}."})
        with open(temp_path, "rb") as fh:
            code, data = await DB.run_net(
                merge_servers.upload_file, server, perms.get("username", ""),
                perms.get("role"), path, name, fh, total, 3600)
        if code != 200:
            return _merge_failure(code, data, (data or {}).get("error", ""), server)
        return data
    except Exception as e:
        logging.error(f"linked upload failed: {e}")
        return JSONResponse(status_code=500, content={"error": "Could not send the upload."})
    finally:
        try:
            os.unlink(temp_path)
        except OSError:
            pass

# ---- services ----
@app.get("/api/services")
async def api_services(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("svc_status"))
    if denied:
        return denied
    return await DB.run(list_services)

@app.get("/api/services/{name}")
async def api_service_detail(request: Request, name: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("svc_status"))
    if denied:
        return denied
    return await DB.run(service_detail, name)

# Bringing a service up and taking one down are separately granted: a staff
# member who may restart a wedged service is not automatically trusted to stop
# it. Anything not in this map is refused before it reaches systemctl.
_SERVICE_ACTION_GRANT = {
    "start": "svc_restart", "restart": "svc_restart", "reload": "svc_restart",
    "stop": "svc_stop",
}

@app.post("/api/services/{name}/{action}")
async def api_service_action(request: Request, name: str, action: str):
    if not _authed(request):
        return _need_auth()
    needed = _SERVICE_ACTION_GRANT.get(action)
    if not needed:
        return JSONResponse(status_code=400, content={"error": "Unsupported action."})
    perms, denied = await _require(request, _grant(needed))
    if denied:
        return denied
    # SSH is admin-only everywhere else (the dedicated status and toggle
    # routes), so a staff account must not be able to stop or restart it
    # through the generic service controls either.
    if _norm_service(name) in ("ssh.service", "sshd.service") and \
            perms.get("role") != "admin":
        return JSONResponse(status_code=403,
                            content={"error": "Only an admin can do that."})
    ok, message = await DB.run(control_service, name, action)
    write_log("ACTION" if ok else "ERROR", "SERVICE", f"{action} service",
              actor=_admin_name(request), ip=_client_ip(request), target=name,
              detail=message[:1000], status="ok" if ok else "failed")
    return {"ok": ok, "message": message}

# ---- Config: SSH access settings (admin only) ----
def _ssh_status_data():
    conn = DB.get_connection()
    try:
        rec = ssh_vault.get_record(conn)
    finally:
        DB.release_connection(conn)
    return {
        "sshd_running": ssh_vault.sshd_running(),
        "key_exists": ssh_vault.key_files_exist(),
        "public_key": (rec or {}).get("public_key", ""),
        "fingerprint": (rec or {}).get("fingerprint", ""),
        "password_saved": bool((rec or {}).get("password")),
        "allow_password_login": ssh_vault.password_login_allowed(),
        "generated_at": (rec or {}).get("generated_at"),
    }

@app.get("/api/config/ssh/status")
async def api_ssh_status(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    return await DB.run(_ssh_status_data)

def _ssh_generate(password):
    ssh_vault.ensure_sshd_running()
    public_key, private_key, fingerprint, report = ssh_vault.generate_keypair()
    conn = DB.get_connection()
    try:
        allow = ssh_vault.password_login_allowed()
        ssh_vault.save_record(conn, public_key, private_key, password, fingerprint, allow)
    finally:
        DB.release_connection(conn)
    # The report travels to the browser. Generating a key that was never
    # installed or never tried used to look identical to one that works.
    return {"public_key": public_key, "fingerprint": fingerprint,
            "installed": report["installed"], "verified": report["verified"],
            "verify_detail": report["verify_detail"],
            "steps": report["steps"], "problems": report["problems"]}

@app.post("/api/config/ssh/generate")
async def api_ssh_generate(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    try:
        result = await DB.run(_ssh_generate, body.get("password") or "")
    except RuntimeError as e:
        return JSONResponse(status_code=500, content={"error": str(e)})
    write_log("ACTION", "SECURITY", "Generated SSH keypair", actor=_admin_name(request), ip=_client_ip(request))
    return {"status": "ok", **result}

def _ssh_save_password(password):
    conn = DB.get_connection()
    try:
        ssh_vault.ensure_table(conn)
        rec = ssh_vault.get_record(conn)
        if rec is None:
            return False
        ssh_vault.update_password(conn, password)
        return True
    finally:
        DB.release_connection(conn)

@app.post("/api/config/ssh/password")
async def api_ssh_password(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    saved = await DB.run(_ssh_save_password, body.get("password") or "")
    if not saved:
        return JSONResponse(status_code=400, content={"error": "Generate a key first."})
    write_log("ACTION", "SECURITY", "Saved SSH reference password", actor=_admin_name(request), ip=_client_ip(request))
    return {"status": "ok"}

def _ssh_set_login_mode(allow):
    ok, message = ssh_vault.set_password_login(allow)
    if ok:
        conn = DB.get_connection()
        try:
            rec = ssh_vault.get_record(conn)
            if rec is not None:
                cur = conn.cursor()
                cur.execute("UPDATE ssh SET allow_password_login = %s, updated_at = CURRENT_TIMESTAMP", (allow,))
                conn.commit()
                cur.close()
        finally:
            DB.release_connection(conn)
    return ok, message

@app.post("/api/config/ssh/login-mode")
async def api_ssh_login_mode(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    allow = bool(body.get("allow_password_login"))
    ok, message = await DB.run(_ssh_set_login_mode, allow)
    write_log("ACTION" if ok else "ERROR", "SECURITY", "SSH login mode",
              actor=_admin_name(request), ip=_client_ip(request),
              detail=("password allowed" if allow else "key only") + ": " + message,
              status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=500, content={"error": message})
    return {"status": "ok", "message": message}

def _ssh_private_key():
    conn = DB.get_connection()
    try:
        rec = ssh_vault.get_record(conn)
    finally:
        DB.release_connection(conn)
    return (rec or {}).get("private_key", "")

@app.get("/api/config/ssh/private-key")
async def api_ssh_private_key(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    key = await DB.run(_ssh_private_key)
    if not key:
        return JSONResponse(status_code=404, content={"error": "No key generated yet."})
    write_log("ACTION", "SECURITY", "Downloaded SSH private key", actor=_admin_name(request), ip=_client_ip(request))
    return Response(content=key, media_type="application/x-pem-file",
                     headers={"Content-Disposition": "attachment; filename=id_ed25519"})

# ---- Config: User Management (admin only) ----
# Usernames end up in a derived system account name and in every audit row, so
# they are restricted to characters that are unambiguous in both places.
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")

def _list_panel_users():
    conn = DB.get_connection()
    try:
        users = panel_users.list_users(conn)
    finally:
        DB.release_connection(conn)
    for user in users:
        user["servers"] = merge_servers.get_user_access(user["username"])
    return users

@app.get("/api/config/users")
async def api_users_list(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    return {"users": await DB.run(_list_panel_users)}

@app.get("/api/config/grants")
async def api_grants_registry(request: Request):
    """The grant registry, so the admin form is generated from the same
    definition the enforcement reads. Any signed-in user may read it: it is a
    description of the permission vocabulary, not of anybody's permissions."""
    if not _authed(request):
        return _need_auth()
    return {"groups": panel_users.grant_groups(), "grants": panel_users.describe_grants()}

def _create_panel_user(username, password, grants, created_by):
    conn = DB.get_connection()
    try:
        return panel_users.create_user(conn, username, password, grants, created_by)
    finally:
        DB.release_connection(conn)

def _grant_summary(grants):
    """A short, readable record of a grant set for the audit trail."""
    on = [k for k in panel_users.GRANT_KEYS
          if k not in panel_users.CHOICE_KEYS and grants.get(k)]
    choices = [f"{k}={grants.get(k)}" for k in sorted(panel_users.CHOICE_KEYS)]
    return ", ".join(choices + sorted(on)) or "no grants"

@app.post("/api/config/users")
async def api_users_create(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    if not username or len(username) > 100:
        return JSONResponse(status_code=400, content={"error": "Enter a username."})
    if not _USERNAME_RE.match(username):
        return JSONResponse(status_code=400, content={
            "error": "Usernames may use letters, digits, dot, dash and underscore only."})
    problem = recovery.password_problem(password, username)
    if problem:
        return JSONResponse(status_code=400, content={"error": problem})
    # normalize_grants is the only thing that decides what a grant payload
    # means, so an unknown or malformed key can only ever narrow the request.
    grants = panel_users.normalize_grants(body.get("grants"))
    try:
        os_username = await DB.run(_create_panel_user, username, password, grants,
                                    _admin_name(request))
    except RuntimeError as e:
        return JSONResponse(status_code=500, content={"error": str(e)})
    except Exception as e:
        msg = "That username is already taken." if "unique" in str(e).lower() else "Could not create the user."
        return JSONResponse(status_code=400, content={"error": msg})
    await DB.run(_forget_user_epoch, username)
    if "servers" in body:
        await DB.run(merge_servers.set_user_access, username, body.get("servers") or [])
    write_log("ACTION", "SECURITY", "Created panel user", actor=_admin_name(request),
              ip=_client_ip(request), target=username, detail=_grant_summary(grants))
    return {"status": "ok", "os_username": os_username}

def _update_panel_user(username, **fields):
    conn = DB.get_connection()
    try:
        ok = panel_users.update_user(conn, username, **fields)
        # A name the admin sets here is the same name the person sees on their own
        # account page and the same one that goes on their mail, so it is written
        # to the identity row too rather than left to disagree with it.
        if ok and fields.get("full_name") and not identity.name_problem(fields["full_name"]):
            identity.set_full_name(conn, username, fields["full_name"])
        return ok
    finally:
        DB.release_connection(conn)

def _panel_user_grants(username):
    conn = DB.get_connection()
    try:
        user = panel_users.get_user(conn, username)
        return user["grants"] if user else None
    finally:
        DB.release_connection(conn)

@app.post("/api/config/users/{username}")
async def api_users_update(request: Request, username: str):
    """Edit one staff account: their grants, their password, their display
    name. Username is deliberately not editable, the system account and the
    whole audit trail are keyed on it."""
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    fields, notes = {}, []

    if "grants" in body:
        fields["grants"] = panel_users.normalize_grants(body.get("grants"))
        notes.append(_grant_summary(fields["grants"]))
    if body.get("password"):
        problem = recovery.password_problem(body["password"], username)
        if problem:
            return JSONResponse(status_code=400, content={"error": problem})
        fields["password"] = body["password"]
        notes.append("password reset")
    if "full_name" in body:
        fields["full_name"] = str(body.get("full_name") or "")
        notes.append("name changed")

    if not fields and "servers" not in body:
        return JSONResponse(status_code=400, content={"error": "Nothing to change."})
    old_grants = (await DB.run(_panel_user_grants, username)
                  if "grants" in fields else None)
    if fields:
        try:
            ok = await DB.run(_update_panel_user, username, **fields)
        except RuntimeError as e:
            return JSONResponse(status_code=500, content={"error": str(e)})
    else:
        ok = True
    if not ok:
        return JSONResponse(status_code=404, content={"error": "No such user."})
    if "servers" in body:
        await DB.run(merge_servers.set_user_access, username, body.get("servers") or [])
        # Removing a linked server from an account must also close any terminal
        # it already has open there. Closing all of this account's linked
        # terminals is deliberate: narrowing either direction is a security
        # action, and the user can reopen the ones they still have.
        await _close_merge_proxies(username)
        notes.append("server access changed")
    # Drop the cached epoch so a reset or a narrowed grant set takes hold on the
    # target's very next request rather than up to ten seconds later.
    await DB.run(_forget_user_epoch, username)
    narrowed = (old_grants is not None and "grants" in fields
                and panel_users._is_narrowing(old_grants, fields["grants"]))
    if narrowed or "password" in fields:
        _close_local_terminals(username)
        await _close_merge_proxies(username)
    write_log("ACTION", "SECURITY", "Updated panel user", actor=_admin_name(request),
              ip=_client_ip(request), target=username, detail="; ".join(notes))
    return {"status": "ok"}

def _delete_panel_user(username):
    conn = DB.get_connection()
    try:
        return panel_users.delete_user(conn, username)
    finally:
        DB.release_connection(conn)

@app.delete("/api/config/users/{username}")
async def api_users_delete(request: Request, username: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    ok = await DB.run(_delete_panel_user, username)
    if not ok:
        return JSONResponse(status_code=404, content={"error": "No such user."})
    # The tombstone is already stored; drop the cached epoch too so this
    # worker rejects the deleted person's token on its very next request.
    await DB.run(_forget_user_epoch, username)
    _close_local_terminals(username)
    await _close_merge_proxies(username)
    await DB.run(merge_servers.delete_user_access, username)
    write_log("ACTION", "SECURITY", "Deleted panel user", actor=_admin_name(request),
              ip=_client_ip(request), target=username)
    return {"status": "ok"}

# ---- Config: Database viewer/editor (panel's own tables only) ----
_DB_SCHEMA_TABLES = ("admin", "admin_recovery_code", "system_settings",
                      "management_log", "admin_action", "ssh_log", "web_login_log",
                      "web_fp_block", "web_login_block", "web_session_log",
                      "http_access_log", "ssh", "panel_user")
_DB_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]{0,58}$")
_DB_COLUMN_TYPES = ("TEXT", "INTEGER", "BIGINT", "BOOLEAN", "TIMESTAMPTZ", "NUMERIC", "DATE")

def _db_tables_present():
    return [t for t in _DB_SCHEMA_TABLES if t in set(DB.get_table_list())]

@app.get("/api/config/db/tables")
async def api_db_tables(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("db_read"))
    if denied:
        return denied
    return {"tables": await DB.run(_db_tables_present), "write": perms.get("role") == "admin"}

def _db_table_page(name, page):
    data = DB.get_table_page(name, page, rows_per_page=25)
    data["total"] = DB.get_table_count(name)
    return data

@app.get("/api/config/db/table/{name}")
async def api_db_table(request: Request, name: str, page: int = 1):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("db_read"))
    if denied:
        return denied
    if name not in _DB_SCHEMA_TABLES:
        return JSONResponse(status_code=404, content={"error": "No such table."})
    try:
        data = await DB.run(_db_table_page, name, max(1, page))
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})
    data["page"] = max(1, page)
    return data

def _db_insert_row(name, values):
    conn = DB.get_connection()
    try:
        cur = conn.cursor()
        cols = [c for c in values.keys() if _DB_IDENT_RE.match(c)]
        query = pg_sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
            pg_sql.Identifier(name),
            pg_sql.SQL(", ").join(pg_sql.Identifier(c) for c in cols),
            pg_sql.SQL(", ").join(pg_sql.Placeholder() for _ in cols),
        )
        cur.execute(query, [values[c] for c in cols])
        conn.commit()
        cur.close()
    finally:
        DB.release_connection(conn)

def _db_update_row(name, pk_column, pk_value, values):
    if not _DB_IDENT_RE.match(pk_column):
        raise ValueError("bad primary key column")
    conn = DB.get_connection()
    try:
        cur = conn.cursor()
        cols = [c for c in values.keys() if _DB_IDENT_RE.match(c)]
        assignments = pg_sql.SQL(", ").join(
            pg_sql.SQL("{} = {}").format(pg_sql.Identifier(c), pg_sql.Placeholder()) for c in cols
        )
        query = pg_sql.SQL("UPDATE {} SET {} WHERE {} = %s").format(
            pg_sql.Identifier(name), assignments, pg_sql.Identifier(pk_column)
        )
        cur.execute(query, [values[c] for c in cols] + [pk_value])
        changed = cur.rowcount
        conn.commit()
        cur.close()
        return changed
    finally:
        DB.release_connection(conn)

def _db_delete_row(name, pk_column, pk_value):
    if not _DB_IDENT_RE.match(pk_column):
        raise ValueError("bad primary key column")
    conn = DB.get_connection()
    try:
        cur = conn.cursor()
        query = pg_sql.SQL("DELETE FROM {} WHERE {} = %s").format(
            pg_sql.Identifier(name), pg_sql.Identifier(pk_column)
        )
        cur.execute(query, (pk_value,))
        changed = cur.rowcount
        conn.commit()
        cur.close()
        return changed
    finally:
        DB.release_connection(conn)

def _db_add_column(name, col_name, col_type):
    conn = DB.get_connection()
    try:
        cur = conn.cursor()
        query = pg_sql.SQL("ALTER TABLE {} ADD COLUMN IF NOT EXISTS {} " + col_type).format(
            pg_sql.Identifier(name), pg_sql.Identifier(col_name)
        )
        cur.execute(query)
        conn.commit()
        cur.close()
    finally:
        DB.release_connection(conn)

@app.post("/api/config/db/table/{name}/row")
async def api_db_row_insert(request: Request, name: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    if name not in _DB_SCHEMA_TABLES:
        return JSONResponse(status_code=404, content={"error": "No such table."})
    body = await _json_body(request)
    values = body.get("values") or {}
    try:
        await DB.run(_db_insert_row, name, values)
    except Exception as e:
        return JSONResponse(status_code=400, content={"error": str(e)[:300]})
    write_log("ACTION", "SECURITY", "Inserted database row", actor=_admin_name(request),
              ip=_client_ip(request), target=name)
    return {"status": "ok"}

@app.put("/api/config/db/table/{name}/row")
async def api_db_row_update(request: Request, name: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    if name not in _DB_SCHEMA_TABLES:
        return JSONResponse(status_code=404, content={"error": "No such table."})
    body = await _json_body(request)
    pk_column, pk_value = body.get("pk_column"), body.get("pk_value")
    values = body.get("values") or {}
    if not pk_column or pk_value is None:
        return JSONResponse(status_code=400, content={"error": "Missing primary key."})
    try:
        changed = await DB.run(_db_update_row, name, pk_column, pk_value, values)
    except Exception as e:
        return JSONResponse(status_code=400, content={"error": str(e)[:300]})
    write_log("ACTION", "SECURITY", "Updated database row", actor=_admin_name(request),
              ip=_client_ip(request), target=f"{name}:{pk_value}")
    return {"status": "ok", "changed": changed}

@app.delete("/api/config/db/table/{name}/row")
async def api_db_row_delete(request: Request, name: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    if name not in _DB_SCHEMA_TABLES:
        return JSONResponse(status_code=404, content={"error": "No such table."})
    body = await _json_body(request)
    pk_column, pk_value = body.get("pk_column"), body.get("pk_value")
    if not pk_column or pk_value is None:
        return JSONResponse(status_code=400, content={"error": "Missing primary key."})
    try:
        changed = await DB.run(_db_delete_row, name, pk_column, pk_value)
    except Exception as e:
        return JSONResponse(status_code=400, content={"error": str(e)[:300]})
    write_log("ACTION", "SECURITY", "Deleted database row", actor=_admin_name(request),
              ip=_client_ip(request), target=f"{name}:{pk_value}")
    return {"status": "ok", "changed": changed}

@app.post("/api/config/db/table/{name}/column")
async def api_db_add_column(request: Request, name: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    if name not in _DB_SCHEMA_TABLES:
        return JSONResponse(status_code=404, content={"error": "No such table."})
    body = await _json_body(request)
    col_name = (body.get("name") or "").strip().lower()
    col_type = (body.get("type") or "").strip().upper()
    if not _DB_IDENT_RE.match(col_name):
        return JSONResponse(status_code=400, content={"error": "Bad column name."})
    if col_type not in _DB_COLUMN_TYPES:
        return JSONResponse(status_code=400, content={"error": "Unsupported column type."})
    try:
        await DB.run(_db_add_column, name, col_name, col_type)
    except Exception as e:
        return JSONResponse(status_code=400, content={"error": str(e)[:300]})
    write_log("ACTION", "SECURITY", "Added database column", actor=_admin_name(request),
              ip=_client_ip(request), target=f"{name}.{col_name}", detail=col_type)
    return {"status": "ok"}

# ---- Config: Proxy (nginx reverse proxy hosts) ----
def _proxy_spec_from_body(body):
    """Only the fields the renderer knows about, so a caller cannot smuggle
    extra keys into a stored spec."""
    spec = {
        "domain": body.get("domain"),
        "listen_scheme": body.get("listen_scheme"),
        "listen_port": body.get("listen_port"),
        "forward_scheme": body.get("forward_scheme"),
        "forward_host": body.get("forward_host"),
        "forward_port": body.get("forward_port"),
        "cert_path": body.get("cert_path"),
        "cert_key_path": body.get("cert_key_path"),
        "locations": [],
    }
    for flag in nginx_proxy.TLS_FLAGS + nginx_proxy.BEHAVIOUR_FLAGS:
        spec[flag] = bool(body.get(flag))
    for loc in (body.get("locations") or [])[:40]:
        if not isinstance(loc, dict):
            continue
        entry = {
            "path": loc.get("path"),
            "forward_scheme": loc.get("forward_scheme"),
            "forward_host": loc.get("forward_host"),
            "forward_port": loc.get("forward_port"),
        }
        for flag in nginx_proxy.BEHAVIOUR_FLAGS:
            entry[flag] = bool(loc.get(flag))
        spec["locations"].append(entry)
    return spec

def _proxy_port_for_firewall(spec):
    """The port the outside world connects to, which is the one the firewall
    has to let in. A web host honours its listen port when one was set, and
    a certless HTTPS host is served as plain HTTP, so it listens on 80."""
    scheme = spec.get("listen_scheme")
    if scheme in ("tcp", "udp"):
        return int(spec.get("listen_port") or 0)
    port = 80
    if scheme == "https":
        cert = (spec.get("cert_path") or "").strip()
        key = (spec.get("cert_key_path") or "").strip()
        if cert and key:
            port = 443
    try:
        custom = int(spec.get("listen_port"))
    except (TypeError, ValueError):
        custom = 0
    return custom if 1 <= custom <= 65535 else port

@app.get("/api/config/proxy/hosts")
async def api_proxy_list(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("net_proxy"))
    if denied:
        return denied
    return {"installed": nginx_proxy.nginx_installed(),
            "stream_supported": nginx_proxy.stream_supported(),
            "stream_problem": nginx_proxy.stream_problem(),
            "hosts": await DB.run(nginx_proxy.list_hosts)}

@app.post("/api/config/proxy/hosts")
async def api_proxy_create(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("net_proxy"))
    if denied:
        return denied
    spec = _proxy_spec_from_body(await _json_body(request))
    try:
        result = await DB.run(nginx_proxy.create_host, spec)
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})
    except RuntimeError as e:
        return JSONResponse(status_code=500, content={"error": str(e)})
    stored = result["spec"]
    opened = await _open_proxy_port(request, stored)
    write_log("ACTION", "SYSTEM", "Created proxy host", actor=_admin_name(request),
              ip=_client_ip(request), target=stored["domain"],
              detail=f"{stored['listen_scheme']} to {stored['forward_scheme']}://"
                     f"{stored['forward_host']}:{stored['forward_port']}")
    return {"status": "ok", "file": result["file"], "firewall": opened}

@app.put("/api/config/proxy/hosts/{filename}")
async def api_proxy_update(request: Request, filename: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("net_proxy"))
    if denied:
        return denied
    spec = _proxy_spec_from_body(await _json_body(request))
    try:
        result = await DB.run(nginx_proxy.update_host, filename, spec)
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})
    except RuntimeError as e:
        return JSONResponse(status_code=500, content={"error": str(e)})
    stored = result["spec"]
    opened = await _open_proxy_port(request, stored)
    write_log("ACTION", "SYSTEM", "Edited proxy host", actor=_admin_name(request),
              ip=_client_ip(request), target=stored["domain"],
              detail=f"{stored['listen_scheme']} to {stored['forward_scheme']}://"
                     f"{stored['forward_host']}:{stored['forward_port']}")
    return {"status": "ok", "file": result["file"], "firewall": opened}

@app.delete("/api/config/proxy/hosts/{filename}")
async def api_proxy_delete(request: Request, filename: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("net_proxy"))
    if denied:
        return denied
    try:
        await DB.run(nginx_proxy.delete_host, filename)
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})
    except RuntimeError as e:
        return JSONResponse(status_code=500, content={"error": str(e)})
    write_log("ACTION", "SYSTEM", "Removed proxy host", actor=_admin_name(request),
              ip=_client_ip(request), target=filename)
    return {"status": "ok"}

async def _open_proxy_port(request, spec):
    """A proxy host nobody can reach is not a working proxy host, so the port
    goes on the allow list as the host is saved. A firewall that will not take
    the rule must not undo the host that was already written."""
    port = _proxy_port_for_firewall(spec)
    if not port:
        return {"port": 0, "opened": False}
    actor = _admin_name(request)

    def work():
        conn = DB.get_connection()
        try:
            return firewall.allow_proxy_port(conn, port, spec["domain"],
                                             created_by=actor)
        finally:
            DB.release_connection(conn)

    try:
        applied, detail = await DB.run(work)
    except Exception as e:
        return {"port": port, "opened": False, "error": str(e)}
    return {"port": port, "opened": True, "enforced": bool(applied),
            "detail": detail}

# ---- structured panel logs ----
@app.get("/api/logs")
async def api_logs(request: Request, level: str = "", category: str = "", q: str = "", limit: int = 200):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("logs_access"))
    if denied:
        return denied
    return {"logs": await DB.run(query_logs, level, category, q, limit)}

@app.get("/api/logs/counts")
async def api_logs_counts(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("logs_access"))
    if denied:
        return denied
    return await DB.run(log_counts)

# ---- SSH / security logs (shared elink tables, via DB.py) ----
@app.get("/api/system/ssh-logs")
async def api_ssh_logs(request: Request, since: str = "", limit: int = 200):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("logs_access"))
    if denied:
        return denied
    try:
        return await DB.run(_parse_ssh_journal, since or None, limit)
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})

@app.get("/api/system/ssh-sessions")
async def api_ssh_sessions(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("logs_access"))
    if denied:
        return denied
    return {"sessions": await DB.run(_get_current_ssh_sessions)}

@app.get("/api/system/web-login-logs")
async def api_web_login_logs(request: Request, page: int = 1, limit: int = 50):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("logs_access"))
    if denied:
        return denied
    return await DB.run(DB.get_web_login_logs, page, limit)

@app.get("/api/system/web-blocked-ips")
async def api_web_blocked_ips(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("logs_access"))
    if denied:
        return denied
    return {"blocked": await DB.run(DB.get_web_blocked_ips)}

@app.post("/api/system/web-unblock")
async def api_web_unblock(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await request.json()
    ip = (body.get("ip") or "").strip()
    if not ip:
        return JSONResponse(status_code=400, content={"error": "ip required"})
    await DB.run(DB.unblock_web_ip, ip)
    write_log("ACTION", "SECURITY", "Unblock web IP", actor=_admin_name(request), ip=_client_ip(request), target=ip)
    return {"status": "unblocked", "ip": ip}

@app.post("/api/system/web-block")
async def api_web_block(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await request.json()
    ip = (body.get("ip") or "").strip()
    hours = int(body.get("hours") or 8760)
    note = (body.get("note") or "Manually blocked").strip()
    if not ip:
        return JSONResponse(status_code=400, content={"error": "ip required"})
    await DB.run(DB.block_web_ip, ip, hours, note)
    write_log("ACTION", "SECURITY", "Block web IP", actor=_admin_name(request),
              ip=_client_ip(request), target=ip, detail=f"{hours}h, {note}")
    return {"status": "blocked", "ip": ip, "hours": hours}

@app.get("/api/system/access-log")
async def api_access_log(request: Request, page: int = 1, limit: int = 100, ip: str = "", path: str = ""):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("logs_access"))
    if denied:
        return denied
    return await DB.run(DB.get_http_access_logs, page, min(limit, 500), ip, path)

@app.get("/api/system/access-log-entry")
async def api_access_log_entry(request: Request, id: int):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("logs_access"))
    if denied:
        return denied
    entry = await DB.run(DB.get_http_access_entry, id)
    if not entry:
        return JSONResponse(status_code=404, content={"error": "Entry not found"})
    return entry

@app.get("/api/system/web-sessions")
async def api_web_sessions(request: Request, limit: int = 100):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("logs_access"))
    if denied:
        return denied
    return await DB.run(DB.get_web_sessions, limit)

@app.get("/api/system/ip-profile")
async def api_ip_profile(request: Request, ip: str = ""):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("logs_access"))
    if denied:
        return denied
    if not (ip or "").strip():
        return JSONResponse(status_code=400, content={"error": "ip required"})
    return await DB.run(DB.get_ip_profile, ip.strip())

@app.get("/api/system/log-counts")
async def api_security_log_counts(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("logs_access"))
    if denied:
        return denied
    return await DB.run(DB.get_security_log_counts)

@app.get("/api/system/security-summary")
async def api_security_summary(request: Request, range: str = ""):
    """The four numbers at the top of the Logs tab, over a chosen window.

    The window is resolved through web_guard's fixed table rather than passed
    through, so a query string never reaches SQL and an unknown value falls back
    instead of failing.
    """
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("logs_access"))
    if denied:
        return denied
    label, interval = web_guard.range_interval(range)
    counts = await DB.run(DB.get_login_summary, interval)
    counts["range"] = range if range in web_guard.RANGES else web_guard.DEFAULT_RANGE
    counts["range_label"] = label
    counts["ranges"] = [{"key": k, "label": v[0]} for k, v in web_guard.RANGES.items()]
    return counts

@app.post("/api/system/clear-log")
async def api_clear_log(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await request.json()
    kind = (body.get("kind") or "").strip()
    try:
        removed = await DB.run(DB.clear_security_log, kind)
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})
    write_log("ACTION", "SECURITY", "Clear security log", actor=_admin_name(request),
              ip=_client_ip(request), target=kind, detail=f"{removed} rows")
    return {"status": "cleared", "kind": kind, "removed": removed}

@app.get("/api/system/fp-blocked")
async def api_fp_blocked(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("logs_access"))
    if denied:
        return denied
    return {"blocked": await DB.run(DB.get_fp_blocked)}

@app.post("/api/system/fp-unblock")
async def api_fp_unblock(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await request.json()
    fp_hash = (body.get("fp_hash") or "").strip()
    if not fp_hash:
        return JSONResponse(status_code=400, content={"error": "fp_hash required"})
    await DB.run(DB.unblock_fp, fp_hash)
    write_log("ACTION", "SECURITY", "Unblock device", actor=_admin_name(request), ip=_client_ip(request), target=fp_hash)
    return {"status": "unblocked", "fp_hash": fp_hash}

@app.get("/api/system/ssh-attacker")
async def api_ssh_attacker(request: Request, ip: str = ""):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("logs_access"))
    if denied:
        return denied
    if not (ip or "").strip():
        return JSONResponse(status_code=400, content={"error": "ip required"})
    return await DB.run(DB.get_ssh_attacker_detail, ip.strip())

@app.post("/api/system/ssh-block")
async def api_ssh_block(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await request.json()
    ip = (body.get("ip") or "").strip()
    if not firewall.valid_ip(ip):
        return JSONResponse(status_code=400, content={"error": "valid ip required"})

    def work():
        conn = DB.get_connection()
        try:
            return firewall.block_ip(conn, ip, reason=(body.get("reason") or "Blocked from the SSH log"),
                                      source="manual", created_by=_admin_name(request))
        finally:
            DB.release_connection(conn)

    try:
        enforced, detail = await DB.run(work)
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})
    write_log("ACTION" if enforced else "WARN", "SECURITY", "Block SSH IP (firewall)",
              actor=_admin_name(request), ip=_client_ip(request), target=ip,
              detail=detail, status="ok" if enforced else "failed")
    return {"status": "blocked" if enforced else "recorded", "ip": ip,
            "firewall_enforced": enforced, "detail": detail}

@app.post("/api/system/ssh-unblock")
async def api_ssh_unblock(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    ip = (body.get("ip") or "").strip()
    if not firewall.valid_ip(ip):
        return JSONResponse(status_code=400, content={"error": "valid ip required"})

    def work():
        conn = DB.get_connection()
        try:
            return firewall.unblock_ip(conn, ip)
        finally:
            DB.release_connection(conn)

    ok, detail = await DB.run(work)
    write_log("ACTION", "SECURITY", "Unblock IP (firewall)", actor=_admin_name(request),
              ip=_client_ip(request), target=ip, detail=detail)
    return {"status": "ok", "removed": ok, "detail": detail}

# ---- Firewall settings ----
def _firewall_state():
    conn = DB.get_connection()
    try:
        return {"status": firewall.status(),
                "blocks": firewall.list_blocks(conn),
                "rules": firewall.list_rules(conn),
                "ssh_limit": firewall.SSH_FAIL_LIMIT,
                "ssh_window_minutes": firewall.SSH_FAIL_WINDOW_MINUTES,
                "offenders": firewall.ssh_offenders(conn)}
    finally:
        DB.release_connection(conn)

@app.get("/api/config/firewall")
async def api_firewall_get(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("firewall_manage"))
    if denied:
        return denied
    return await DB.run(_firewall_state)

@app.post("/api/config/firewall/rule")
async def api_firewall_rule(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("firewall_manage"))
    if denied:
        return denied
    body = await _json_body(request)
    try:
        port = int(body.get("port"))
    except (TypeError, ValueError):
        return JSONResponse(status_code=400, content={"error": "Enter a port number."})
    protocol = (body.get("protocol") or "tcp").lower()
    direction = (body.get("direction") or "in").lower()
    enabled = bool(body.get("enabled", True))

    def work():
        conn = DB.get_connection()
        try:
            return firewall.set_rule(conn, port, protocol, direction, enabled,
                                      note=(body.get("note") or ""),
                                      created_by=_admin_name(request))
        finally:
            DB.release_connection(conn)

    try:
        ok, detail = await DB.run(work)
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})
    write_log("ACTION" if ok else "WARN", "SECURITY",
              f"Firewall {'allow' if enabled else 'remove'} {port}/{protocol} {direction}",
              actor=_admin_name(request), ip=_client_ip(request),
              detail=detail, status="ok" if ok else "failed")
    return {"status": "ok", "applied": ok, "detail": detail}

@app.delete("/api/config/firewall/rule")
async def api_firewall_rule_delete(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("firewall_manage"))
    if denied:
        return denied
    body = await _json_body(request)
    try:
        port = int(body.get("port"))
    except (TypeError, ValueError):
        return JSONResponse(status_code=400, content={"error": "Enter a port number."})
    protocol = (body.get("protocol") or "tcp").lower()
    direction = (body.get("direction") or "in").lower()

    def work():
        conn = DB.get_connection()
        try:
            return firewall.delete_rule(conn, port, protocol, direction)
        finally:
            DB.release_connection(conn)

    await DB.run(work)
    write_log("ACTION", "SECURITY", f"Firewall rule removed {port}/{protocol} {direction}",
              actor=_admin_name(request), ip=_client_ip(request))
    return {"status": "ok"}

@app.post("/api/config/firewall/block")
async def api_firewall_block(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("firewall_manage"))
    if denied:
        return denied
    body = await _json_body(request)
    ip = (body.get("ip") or "").strip()
    if not firewall.valid_ip(ip):
        return JSONResponse(status_code=400, content={"error": "Enter an IP address."})

    def work():
        conn = DB.get_connection()
        try:
            return firewall.block_ip(conn, ip, reason=(body.get("reason") or "Blocked by hand"),
                                      source="manual", created_by=_admin_name(request))
        finally:
            DB.release_connection(conn)

    ok, detail = await DB.run(work)
    write_log("ACTION" if ok else "WARN", "SECURITY", "Firewall block", actor=_admin_name(request),
              ip=_client_ip(request), target=ip, detail=detail, status="ok" if ok else "failed")
    return {"status": "ok", "applied": ok, "detail": detail}

# ---- Config: Cloudflare Tunnel ----
# Cloudflare terminates HTTPS at its edge and cloudflared collects it from here
# over plain HTTP, so a hostname can be published without opening a port at all.
# Every one of these runs in a worker with its own connection, the way the
# firewall endpoints do, because they all shell out to cloudflared.
def _tunnel_work(fn, *args, **kwargs):
    """Run one cloudflare_tunnel call in a worker with its own connection.
    Pooled connections are autocommit, so there is nothing to commit here."""
    def work():
        conn = DB.get_connection()
        try:
            return fn(conn, *args, **kwargs)
        finally:
            DB.release_connection(conn)
    return work

@app.get("/api/config/tunnel")
async def api_tunnel_get(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("tunnel_manage"))
    if denied:
        return denied
    return await DB.run(_tunnel_work(cloudflare_tunnel.overview))

@app.post("/api/config/tunnel/login")
async def api_tunnel_login(request: Request):
    """Hand back the link that connects a Cloudflare account.

    cloudflared waits for the browser itself, so this returns as soon as the link
    exists and the page polls until the account shows up.
    """
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("tunnel_manage"))
    if denied:
        return denied
    state = await DB.run(cloudflare_tunnel.login_start)
    write_log("ACTION", "NETWORK", "Cloudflare account login started",
              actor=_admin_name(request), ip=_client_ip(request),
              detail=state.get("state", ""), status="ok" if state.get("url") else "pending")
    return state

@app.get("/api/config/tunnel/login")
async def api_tunnel_login_state(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("tunnel_manage"))
    if denied:
        return denied
    return await DB.run(cloudflare_tunnel.login_state)

@app.post("/api/config/tunnel/disconnect")
async def api_tunnel_disconnect(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("tunnel_manage"))
    if denied:
        return denied
    try:
        removed = await DB.run(cloudflare_tunnel.disconnect)
    except OSError as e:
        return JSONResponse(status_code=500, content={"error": str(e)})
    write_log("ACTION", "NETWORK", "Cloudflare account disconnected",
              actor=_admin_name(request), ip=_client_ip(request),
              detail=", ".join(removed))
    return {"status": "ok", "removed": removed}

@app.post("/api/config/tunnel/create")
async def api_tunnel_create(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("tunnel_manage"))
    if denied:
        return denied
    body = await _json_body(request)
    name = (body.get("name") or "").strip().lower()
    actor = _admin_name(request)
    problem = cloudflare_tunnel.name_problem(name)
    if problem:
        return JSONResponse(status_code=400, content={"error": problem})

    ok, message = await DB.run(_tunnel_work(cloudflare_tunnel.create_tunnel, name, actor))
    if ok:
        await DB.run(_tunnel_work(_tunnel_activate_if_first, name))
    write_log("ACTION" if ok else "WARN", "NETWORK", "Cloudflare tunnel created",
              actor=actor, ip=_client_ip(request), target=name,
              detail=message[:400], status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message}

def _tunnel_activate_if_first(conn, name):
    """The first tunnel becomes the one the service runs, because a panel with
    one tunnel and nothing selected would just be a question with one answer."""
    if not cloudflare_tunnel.active_tunnel(conn):
        cloudflare_tunnel.set_active(conn, name)
    return True

@app.delete("/api/config/tunnel/{name}")
async def api_tunnel_delete(request: Request, name: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("tunnel_manage"))
    if denied:
        return denied
    name = (name or "").strip().lower()
    if cloudflare_tunnel.name_problem(name):
        return JSONResponse(status_code=400, content={"error": "That is not a tunnel name."})
    ok, message = await DB.run(_tunnel_work(cloudflare_tunnel.delete_tunnel, name))
    write_log("ACTION" if ok else "WARN", "NETWORK", "Cloudflare tunnel deleted",
              actor=_admin_name(request), ip=_client_ip(request), target=name,
              detail=message[:400], status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message}

@app.post("/api/config/tunnel/active")
async def api_tunnel_active(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("tunnel_manage"))
    if denied:
        return denied
    body = await _json_body(request)
    name = (body.get("name") or "").strip().lower()
    ok, message = await DB.run(_tunnel_work(cloudflare_tunnel.set_active, name))
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    write_log("ACTION", "NETWORK", "Cloudflare tunnel selected to run",
              actor=_admin_name(request), ip=_client_ip(request), target=name)
    return {"status": "ok", "active": name}

@app.post("/api/config/tunnel/route")
async def api_tunnel_route(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("tunnel_manage"))
    if denied:
        return denied
    body = await _json_body(request)
    tunnel = (body.get("tunnel") or "").strip().lower()
    hostname = (body.get("hostname") or "").strip().lower()
    local_host = (body.get("local_host") or "127.0.0.1").strip().lower()
    local_port = body.get("local_port")
    problem = (cloudflare_tunnel.name_problem(tunnel)
               or cloudflare_tunnel.route_problem(hostname, local_host, local_port))
    if problem:
        return JSONResponse(status_code=400, content={"error": problem})

    actor = _admin_name(request)
    ok, message = await DB.run(_tunnel_work(
        cloudflare_tunnel.add_route, tunnel, hostname, local_host, local_port, actor))
    write_log("ACTION" if ok else "WARN", "NETWORK", "Cloudflare tunnel forward",
              actor=actor, ip=_client_ip(request), target=hostname,
              detail=f"{local_host}:{local_port} through {tunnel}; {message}"[:400],
              status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message}

@app.delete("/api/config/tunnel/route/{hostname}")
async def api_tunnel_route_delete(request: Request, hostname: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("tunnel_manage"))
    if denied:
        return denied
    ok, message = await DB.run(_tunnel_work(cloudflare_tunnel.remove_route, hostname))
    write_log("ACTION" if ok else "WARN", "NETWORK", "Cloudflare tunnel forward removed",
              actor=_admin_name(request), ip=_client_ip(request), target=hostname,
              detail=message[:400], status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message}

@app.post("/api/config/tunnel/service")
async def api_tunnel_service(request: Request):
    """Install, start, stop, restart or remove the service that runs the tunnel."""
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("tunnel_manage"))
    if denied:
        return denied
    body = await _json_body(request)
    action = (body.get("action") or "").strip().lower()
    if action == "install":
        ok, message = await DB.run(_tunnel_work(cloudflare_tunnel.install_service))
    elif action == "uninstall":
        ok, message = await DB.run(cloudflare_tunnel.uninstall_service)
    elif action in ("start", "stop", "restart"):
        ok, message = await DB.run(cloudflare_tunnel.service_action, action)
    else:
        return JSONResponse(status_code=400,
                            content={"error": "That is not something the tunnel can be asked to do."})
    write_log("ACTION" if ok else "WARN", "NETWORK", f"Cloudflare tunnel {action}",
              actor=_admin_name(request), ip=_client_ip(request),
              target=cloudflare_tunnel.SERVICE_NAME, detail=message[:400],
              status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message}

# ---- Mail ----
# Mail is not gated on a grant: everybody with an account gets the tab, and what
# they see is decided by which mailboxes are theirs. The admin is the only one who
# can configure anything or hand an address out, so those endpoints check for the
# admin and the rest filter by ownership. visible_boxes is the single place that
# decision is made, and every read passes its result through as the box filter,
# so there is no path that reads a mailbox somebody does not own.
def _mail_work(fn, *args, **kwargs):
    def work():
        conn = DB.get_connection()
        try:
            mail.ensure_schema(conn)
            return fn(conn, *args, **kwargs)
        finally:
            DB.release_connection(conn)
    return work

def _mail_identity(perms):
    return perms.get("username") or "", perms.get("role") == "admin"

def _mail_faces(conn, boxes=None):
    """Which addresses on this system have a face, and what to write when they
    do not.

    Built once per overview rather than per message: a mailbox belongs to a panel
    account, that account may have a picture, and a message from that address
    should show it. Mail from outside has no account and so gets initials, which
    is the honest answer, not a missing image.

    Only the boxes the caller may read are described, so a staff account is not
    handed the display names and pictures of everybody else's addresses.
    """
    people = identity.everyone(conn)
    out = {}
    for box in (mail.boxes(conn) if boxes is None else boxes):
        owner = box["owner"]
        who = people.get(owner, {}) if owner else {}
        name = box["full_name"] or who.get("full_name") or box["local_part"]
        out[box["address"]] = {
            "name": name,
            "initials": identity.initials(name, box["local_part"]),
            "avatar": (f"{MGMT_BASE}/api/account/avatar/{owner}"
                       f"?v={who.get('avatar_hash', '')[:16]}") if who.get("has_avatar") else "",
        }
    return out

def _public_origin(request: Request) -> str:
    """The address this panel is being looked at from, or "" if it is a local one.

    Used only to suggest a DNS value to the admin reading the page, never to
    fetch anything and never in a redirect, which is what makes it safe to read
    the Host header here: the worst a forged one can do is print the wrong
    suggestion back to the person who forged it.
    """
    host = (request.headers.get("host") or "").strip()
    if not host or not re.fullmatch(r"[A-Za-z0-9.\-]+(:\d{1,5})?", host):
        return ""
    name = host.split(":")[0].lower()
    if name in ("localhost", "127.0.0.1", "::1") or name.endswith(".local"):
        return ""
    scheme = "https" if _is_https(request) else "http"
    return f"{scheme}://{host}"

def _bimi_state(conn, username, domain, public_origin=""):
    """Whether this account's picture can be published as its mail logo, and the
    DNS value that would do it.

    Kept honest on purpose: BIMI wants a square SVG, most pictures are neither,
    and a record pointing at a logo a receiver cannot draw is worse than not
    publishing one. So the reason is reported rather than the record.
    """
    url = f"{public_origin}{MGMT_BASE}/bimi/{username}.svg" if public_origin else ""
    kind, data, _digest = identity.avatar(conn, username)
    if not kind:
        return {"ready": False, "problem": "This account has no picture yet.",
                "url": url, "record": ""}
    problem = identity.bimi_problem(kind, data or b"")
    if problem:
        return {"ready": False, "problem": problem, "url": url, "record": ""}
    if not domain:
        return {"ready": False, "problem": "Set the mail domain first.",
                "url": url, "record": ""}
    if not url:
        return {"ready": False, "problem": ("A logo has to be fetched over HTTPS from "
                                            "outside, so the panel needs a public "
                                            "address before it can publish one."),
                "url": "", "record": ""}
    return {"ready": True, "problem": "", "url": url,
            "record": identity.bimi_record(url)}

def _mail_overview(conn, username, is_admin, public_origin=""):
    cfg = mail.config(conn)
    mine = mail.visible_boxes(conn, username, is_admin)
    # A real address is the better default to write from, but a local one is
    # still an address: it delivers inside the panel with no mail server at all.
    preferred = (next((b["address"] for b in mine if not b["local_only"]), "")
                 or (mine[0]["address"] if mine else ""))
    out = {
        "configured": cfg["configured"],
        "domain": cfg["domain"],
        "local_domain": cfg["local_domain"],
        "local_only": cfg["local_only"],
        "local_sender": (preferred or
                         f"{mail.local_part_for(username)}@{cfg['local_domain']}"),
        "is_admin": is_admin,
        "username": username,
        "boxes": mine,
        "unread": mail.unread_count(conn, [b["id"] for b in mine]),
        "outbound_ready": cfg["outbound_ready"],
        "faces": _mail_faces(conn, mine),
        "me": identity.get(conn, username),
    }
    if is_admin:
        out["config"] = cfg
        out["all_boxes"] = mail.boxes(conn)
        out["inbound"] = mailcow.status(conn, cfg["domain"])
        out["bimi"] = _bimi_state(conn, username, cfg["domain"], public_origin)
        out["dns"] = mailcow.dns_help(cfg["domain"], out["bimi"]["record"])
        out["staff"] = [u["username"] for u in panel_users.list_users(conn)]
    return out

@app.get("/api/mail/overview")
async def api_mail_overview(request: Request):
    if not _authed(request):
        return _need_auth()
    perms = await _current_permissions(request)
    username, is_admin = _mail_identity(perms)
    return await DB.run(_mail_work(_mail_overview, username, is_admin,
                                   _public_origin(request)))

@app.get("/api/mail/unread")
async def api_mail_unread(request: Request):
    """Just the number behind the tab, so the badge does not cost a full read."""
    if not _authed(request):
        return _need_auth()
    perms = await _current_permissions(request)
    username, is_admin = _mail_identity(perms)

    def work(conn):
        mine = mail.visible_boxes(conn, username, is_admin)
        return {"unread": mail.unread_count(conn, [b["id"] for b in mine]),
                "boxes": len(mine)}
    return await DB.run(_mail_work(work))

@app.get("/api/mail/messages")
async def api_mail_messages(request: Request, folder: str = "inbox",
                            box: str = "", page: int = 1):
    if not _authed(request):
        return _need_auth()
    perms = await _current_permissions(request)
    username, is_admin = _mail_identity(perms)

    def work(conn):
        mine = mail.visible_boxes(conn, username, is_admin)
        ids = [b["id"] for b in mine]
        if box:
            # A box filter can only ever narrow what the caller may already read.
            ids = [b["id"] for b in mine if b["address"] == box.strip().lower()]
        return mail.messages(conn, ids, folder=folder, page=page)
    return await DB.run(_mail_work(work))

@app.post("/api/mail/read")
async def api_mail_read(request: Request):
    if not _authed(request):
        return _need_auth()
    perms = await _current_permissions(request)
    username, is_admin = _mail_identity(perms)
    body = await _json_body(request)
    try:
        message_id = int(body.get("id"))
    except (TypeError, ValueError):
        return JSONResponse(status_code=400, content={"error": "Which message?"})
    read = bool(body.get("read", True))

    def work(conn):
        mine = mail.visible_boxes(conn, username, is_admin)
        return mail.mark_read(conn, message_id, [b["id"] for b in mine], read)
    if not await DB.run(_mail_work(work)):
        return JSONResponse(status_code=404, content={"error": "No such message."})
    return {"status": "ok"}

@app.delete("/api/mail/message/{message_id}")
async def api_mail_delete(request: Request, message_id: int):
    if not _authed(request):
        return _need_auth()
    perms = await _current_permissions(request)
    username, is_admin = _mail_identity(perms)

    def work(conn):
        mine = mail.visible_boxes(conn, username, is_admin)
        return mail.delete_message(conn, message_id, [b["id"] for b in mine])
    if not await DB.run(_mail_work(work)):
        return JSONResponse(status_code=404, content={"error": "No such message."})
    return {"status": "ok"}

@app.post("/api/mail/send")
async def api_mail_send(request: Request):
    if not _authed(request):
        return _need_auth()
    perms = await _current_permissions(request)
    username, is_admin = _mail_identity(perms)
    body = await _json_body(request)
    from_address = (body.get("from") or "").strip().lower()
    route = (body.get("route") or "").strip().lower()

    def work(conn):
        mine = mail.visible_boxes(conn, username, is_admin)
        address = from_address
        if address and address not in {b["address"] for b in mine}:
            return False, "That is not one of your addresses.", ""
        if not address:
            # No address assigned is not a reason to stop: local mail works, so
            # the account gets one under the local domain the first time it
            # sends. It is never presented as a real address on the mail domain.
            if mine:
                address = mine[0]["address"]
            else:
                box = mail.ensure_box(conn, username,
                                      identity.display_name(conn, username))
                if not box:
                    return False, ("This account has no address, and a local one "
                                   "could not be created for it."), ""
                address = box["address"]
        # A named address speaks for itself: mail from sales@ says "Sales Desk",
        # not the name of whoever happens to be holding it. An address with no
        # name of its own borrows the name of the person sending from it.
        display = (next((b["full_name"] for b in mine
                         if b["address"] == address), "")
                   or identity.display_name(conn, username))
        return mail.send(conn, address, body.get("to") or "",
                         body.get("subject") or "", body.get("body") or "",
                         route, actor=username, from_name=display)

    ok, message, used = await DB.run(_mail_work(work))
    write_log("ACTION" if ok else "WARN", "MAIL", "Mail sent", actor=username,
              ip=_client_ip(request), target=(body.get("to") or "")[:200],
              detail=f"{used or route}: {message}"[:400],
              status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message, "route": used}

# ---- Mail configuration and mailboxes, admin only ----
@app.post("/api/mail/domain")
async def api_mail_domain(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    domain = (body.get("domain") or "").strip().lower()
    actor = _admin_name(request)
    ok, message = await DB.run(_mail_work(mail.set_domain, domain, actor))
    write_log("ACTION" if ok else "WARN", "MAIL", "Mail domain set", actor=actor,
              ip=_client_ip(request), target=domain, detail=message[:300],
              status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message}

@app.post("/api/mail/relay")
async def api_mail_relay(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    actor = _admin_name(request)
    ok, message = await DB.run(_mail_work(
        mail.set_relay, body.get("host") or "", body.get("port") or mail.DEFAULT_RELAY_PORT,
        body.get("user") or "", body.get("password") or "",
        bool(body.get("starttls", True)), body.get("from") or "", actor))
    write_log("ACTION" if ok else "WARN", "MAIL", "Outbound relay configured",
              actor=actor, ip=_client_ip(request),
              target=(body.get("host") or "")[:200], detail=message[:300],
              status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message}

@app.post("/api/mail/relay/check")
async def api_mail_relay_check(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    ok, detail = await DB.run(_mail_work(mail.check_relay))
    write_log("ACTION" if ok else "WARN", "MAIL", "Relay check", actor=_admin_name(request),
              ip=_client_ip(request), detail=detail[:300], status="ok" if ok else "failed")
    return {"status": "ok" if ok else "failed", "ok": ok, "detail": detail}

@app.post("/api/mail/box")
async def api_mail_box_create(request: Request):
    """Create an address and hand it to somebody.

    With a mail domain configured, the address is created at mailcow too when
    mailcow is reachable, so the same address exists in both places. Without
    one it is a local address: it delivers inside this panel and needs no mail
    server at all.
    """
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    local_part = (body.get("local_part") or "").strip().lower()
    owner = (body.get("owner") or "").strip()
    full_name = body.get("full_name") or ""
    actor = _admin_name(request)
    problem = mail.local_part_problem(local_part)
    if problem:
        return JSONResponse(status_code=400, content={"error": problem})

    def work(conn):
        cfg = mail.config(conn)
        # Without a mail domain the address is local: it delivers inside the
        # panel and nothing pretends it can receive from the internet.
        local_only = not cfg["configured"]
        secret = "" if local_only else secrets.token_urlsafe(18)
        server_side, note = False, ""
        if not local_only and mailcow.api_ready(conn):
            made, detail = mailcow.add_mailbox(conn, local_part, cfg["domain"],
                                               secret, full_name)
            server_side = bool(made)
            if not made:
                note = f" mailcow would not create it: {detail}"
        ok, message, _box_id = mail.create_box(conn, local_part, owner, full_name,
                                               actor, secret=secret,
                                               server_side=server_side,
                                               local_only=local_only)
        return ok, message + note, ("server" if server_side
                                    else "local" if local_only else "panel")

    ok, message, where = await DB.run(_mail_work(work))
    write_log("ACTION" if ok else "WARN", "MAIL", "Mailbox created", actor=actor,
              ip=_client_ip(request), target=local_part[:100],
              detail=f"{where}; owner={owner or 'admin'}; {message}"[:400],
              status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message, "where": where}

@app.post("/api/mail/box/assign")
async def api_mail_box_assign(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    address = (body.get("address") or "").strip().lower()
    owner = (body.get("owner") or "").strip()

    def work(conn):
        if owner and not panel_users.get_user(conn, owner):
            return False, f"There is no account called {owner}."
        return mail.assign_box(conn, address, owner)

    ok, message = await DB.run(_mail_work(work))
    write_log("ACTION" if ok else "WARN", "MAIL", "Mailbox assigned",
              actor=_admin_name(request), ip=_client_ip(request), target=address,
              detail=message[:300], status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message}

@app.post("/api/mail/box/name")
async def api_mail_box_name(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    ok, message = await DB.run(_mail_work(
        mail.set_box_name, (body.get("address") or "").strip().lower(),
        body.get("full_name") or ""))
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message}

@app.delete("/api/mail/box/{address}")
async def api_mail_box_delete(request: Request, address: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    address = (address or "").strip().lower()

    def work(conn):
        if mailcow.api_ready(conn):
            mailcow.delete_mailbox(conn, address)
        return mail.delete_box(conn, address)

    ok, message = await DB.run(_mail_work(work))
    write_log("ACTION" if ok else "WARN", "MAIL", "Mailbox deleted",
              actor=_admin_name(request), ip=_client_ip(request), target=address,
              detail=message[:300], status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message}

@app.post("/api/mail/inbound/prepare")
async def api_mail_inbound_prepare(request: Request):
    """Set up mailcow for the domain, and open the one port mail arrives on.

    Port 25 is opened here rather than left to the operator because a mail server
    nothing can reach is not a mail server, and this is the moment the intent is
    unambiguous.
    """
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    domain = (body.get("domain") or "").strip().lower()
    actor = _admin_name(request)

    def work(conn):
        ok, message = mail.set_domain(conn, domain, actor)
        if not ok:
            return False, message, {}
        started, note = mailcow.prepare(domain)
        opened, detail = firewall.set_rule(
            conn, mailcow.SMTP_PORT, "tcp", "in", True,
            note="inbound mail", auto=True, created_by=actor)
        return started, f"{message} {note}", {"port_opened": bool(opened),
                                              "port_detail": detail}

    try:
        ok, message, extra = await DB.run(_mail_work(work))
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})
    write_log("ACTION" if ok else "WARN", "MAIL", "Inbound mail prepared",
              actor=actor, ip=_client_ip(request), target=domain,
              detail=message[:400], status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message, **extra}

@app.post("/api/mail/inbound/{action}")
async def api_mail_inbound_action(request: Request, action: str):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    if action == "start":
        domain = await DB.run(_mail_work(lambda c: mail.config(c).get("domain", "")))
        ok, message = mailcow.start_stack(domain)
    elif action == "stop":
        ok, message = mailcow.stop_stack()
    elif action == "key":
        body = await _json_body(request)
        ok, message = await DB.run(_mail_work(mail.set_mailcow_key,
                                              body.get("key") or "",
                                              _admin_name(request)))
    else:
        return JSONResponse(status_code=400,
                            content={"error": "That is not something inbound mail can be asked to do."})
    write_log("ACTION" if ok else "WARN", "MAIL", f"Inbound mail {action}",
              actor=_admin_name(request), ip=_client_ip(request),
              detail=message[:300], status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message}

@app.post("/api/system/install")
async def api_system_install(request: Request):
    """Install a missing system component the panel knows how to install.

    The body names a component, never a package: the name is looked up in
    provision.COMPONENTS and only that entry's own fixed package list is handed
    to the package manager, so nothing from a request reaches a command line.
    """
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await _json_body(request)
    raw = body.get("components") or ([body["component"]] if body.get("component") else [])
    wanted = [c for c in raw if isinstance(c, str) and c in provision.COMPONENTS]
    if not wanted:
        return JSONResponse(status_code=400,
                            content={"error": "That is not something the panel can install."})
    started, message = provision.install_async(wanted)
    write_log("ACTION" if started else "WARN", "SYSTEM", "Install missing packages",
              actor=_admin_name(request), ip=_client_ip(request),
              target=",".join(wanted), detail=message[:300],
              status="ok" if started else "busy")
    if not started:
        return JSONResponse(status_code=409, content={"error": message})
    return {"status": "ok", "message": message}

@app.get("/api/system/install")
async def api_system_install_state(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    state = provision.job_state()
    state["missing"] = provision.missing()
    state["can_install"] = provision.escalation() is not None
    return state

@app.get("/api/mail/inbound-job")
async def api_mail_inbound_job(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    return mailcow.job_state()

@app.post("/api/mail/sync")
async def api_mail_sync(request: Request):
    """Collect what has arrived at a mailbox on the mail server into the panel."""
    if not _authed(request):
        return _need_auth()
    perms = await _current_permissions(request)
    username, is_admin = _mail_identity(perms)
    body = await _json_body(request)
    address = (body.get("address") or "").strip().lower()

    def work(conn):
        mine = mail.visible_boxes(conn, username, is_admin)
        if address not in {b["address"] for b in mine}:
            return False, "That is not one of your addresses.", 0
        return mailcow.sync_box(conn, address)

    ok, message, added = await DB.run(_mail_work(work))
    if not ok:
        return JSONResponse(status_code=400, content={"error": message})
    return {"status": "ok", "message": message, "added": added}

@app.get("/api/system/ssh-status")
async def api_ssh_status(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    try:
        active = subprocess.run(["systemctl", "is-active", "ssh"], capture_output=True, text=True).stdout.strip()
        enabled = subprocess.run(["systemctl", "is-enabled", "ssh"], capture_output=True, text=True).stdout.strip()
    except FileNotFoundError:
        return JSONResponse(status_code=503, content={"error": "systemctl not available"})
    return {"active": active == "active", "state": active or "unknown", "enabled": enabled or "unknown"}

@app.post("/api/system/ssh-toggle")
async def api_ssh_toggle(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _is_admin)
    if denied:
        return denied
    body = await request.json()
    enable = bool(body.get("enable"))
    cmds = ([["systemctl", "enable", "ssh"], ["systemctl", "start", "ssh"]] if enable
            else [["systemctl", "stop", "ssh"], ["systemctl", "disable", "ssh"]])
    errors = []
    try:
        for c in cmds:
            r = subprocess.run(c, capture_output=True, text=True)
            if r.returncode != 0:
                msg = (r.stderr or r.stdout or "").strip()
                if msg:
                    errors.append(msg)
        active = subprocess.run(["systemctl", "is-active", "ssh"], capture_output=True, text=True).stdout.strip()
    except FileNotFoundError:
        return JSONResponse(status_code=503, content={"error": "systemctl not available"})
    ok = (active == "active") if enable else (active != "active")
    write_log("ACTION" if ok else "ERROR", "SERVICE", "SSH " + ("enable" if enable else "disable"),
              actor=_admin_name(request), ip=_client_ip(request), target="ssh.service",
              detail=("ok" if ok else "FAILED: " + "; ".join(errors))[:300], status="ok" if ok else "failed")
    if not ok:
        return JSONResponse(status_code=500, content={"error": "SSH toggle failed: " + ("; ".join(errors) or "unknown")})
    return {"status": "ok", "active": active == "active", "enable": enable}

# ---- terminal: PTY WebSocket (ported from Main.py) ----
_TERMS = {}
_TERM_BUF_MAX = 256 * 1024
# A browser that stops reading must not grow its queue without limit. 64
# chunks is about 4MB of pending output; past that the client is dropped
# instead of the panel holding the backlog in memory forever.
_TERM_QUEUE_MAX_CHUNKS = 64

# ---------------------------------------------------------------------------
# Telegram bot.
#
# One public endpoint and a handful of admin ones. The public endpoint is the
# only route in this file that answers without a session, so it authenticates
# the caller a different way: Telegram is told a secret when the webhook is
# installed, sends it back on every delivery, and a POST arriving without it is
# dropped before the body is even read as an update.
# ---------------------------------------------------------------------------
def _tg_work(fn, *args, **kwargs):
    def work():
        conn = DB.get_connection()
        try:
            return fn(conn, *args, **kwargs)
        finally:
            DB.release_connection(conn)
    return work

@app.get("/api/config/telegram")
async def api_telegram_get(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("telegram_manage"))
    if denied:
        return denied
    return await DB.run(_tg_work(telegram_bot.status))

@app.post("/api/config/telegram")
async def api_telegram_set(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("telegram_manage"))
    if denied:
        return denied
    body = await _json_body(request)
    actor = _admin_name(request)
    ok, detail = await DB.run(_tg_work(
        telegram_bot.set_config,
        bot_token=body.get("token", ""),
        domain=body.get("domain"),
        notify_email=body.get("notify_email"),
        actor=actor))
    write_log("ACTION" if ok else "WARN", "NETWORK", "Telegram bot settings saved",
              actor=actor, ip=_client_ip(request), detail=detail,
              status="ok" if ok else "failed")
    return JSONResponse(status_code=200 if ok else 400,
                        content={"ok": ok, "detail": detail})

@app.post("/api/config/telegram/connect")
async def api_telegram_connect(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("telegram_manage"))
    if denied:
        return denied
    actor = _admin_name(request)
    ok, detail = await DB.run(_tg_work(telegram_bot.install_webhook, actor=actor))
    write_log("ACTION" if ok else "ERROR", "NETWORK", "Telegram webhook installed",
              actor=actor, ip=_client_ip(request), detail=detail,
              status="ok" if ok else "failed")
    return JSONResponse(status_code=200 if ok else 400,
                        content={"ok": ok, "detail": detail})

@app.post("/api/config/telegram/disconnect")
async def api_telegram_disconnect(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("telegram_manage"))
    if denied:
        return denied
    actor = _admin_name(request)
    ok, detail = await DB.run(_tg_work(telegram_bot.remove_webhook, actor=actor))
    write_log("ACTION", "NETWORK", "Telegram webhook removed", actor=actor,
              ip=_client_ip(request), detail=detail,
              status="ok" if ok else "failed")
    return JSONResponse(status_code=200 if ok else 400,
                        content={"ok": ok, "detail": detail})

@app.post("/api/config/telegram/allow")
async def api_telegram_allow(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("telegram_manage"))
    if denied:
        return denied
    body = await _json_body(request)
    actor = _admin_name(request)
    ok, detail = await DB.run(_tg_work(
        telegram_bot.allow, body.get("telegram_id"),
        (body.get("role") or telegram_bot.ROLE_USER),
        body.get("panel_user", ""), actor))
    write_log("ACTION" if ok else "WARN", "SECURITY", "Telegram access changed",
              actor=actor, ip=_client_ip(request),
              target=str(body.get("telegram_id", "")), detail=detail,
              status="ok" if ok else "failed")
    return JSONResponse(status_code=200 if ok else 400,
                        content={"ok": ok, "detail": detail})

@app.post("/api/config/telegram/revoke")
async def api_telegram_revoke(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("telegram_manage"))
    if denied:
        return denied
    body = await _json_body(request)
    actor = _admin_name(request)
    ok, detail = await DB.run(_tg_work(telegram_bot.revoke,
                                       body.get("telegram_id"), actor))
    write_log("ACTION" if ok else "WARN", "SECURITY", "Telegram access revoked",
              actor=actor, ip=_client_ip(request),
              target=str(body.get("telegram_id", "")), detail=detail,
              status="ok" if ok else "failed")
    return JSONResponse(status_code=200 if ok else 400,
                        content={"ok": ok, "detail": detail})

@app.get("/api/config/telegram/log")
async def api_telegram_log(request: Request, limit: int = 200, telegram_id: str = ""):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("telegram_manage"))
    if denied:
        return denied
    who = telegram_id if telegram_id.strip().lstrip("-").isdigit() else None
    rows = await DB.run(_tg_work(telegram_bot.recent, limit, who))
    return {"log": rows}

@app.post("/api/config/telegram/log/clear")
async def api_telegram_log_clear(request: Request):
    if not _authed(request):
        return _need_auth()
    perms, denied = await _require(request, _grant("telegram_manage"))
    if denied:
        return denied
    ok, detail = await DB.run(_tg_work(telegram_bot.clear_log))
    write_log("ACTION", "NETWORK", "Telegram conversation log cleared",
              actor=_admin_name(request), ip=_client_ip(request))
    return {"ok": ok, "detail": detail}

@app.post("/bot")
async def telegram_webhook(request: Request):
    """Where Telegram delivers. Public by necessity, guarded by the secret it
    was given when the webhook was installed.

    It always answers 200 once the secret checks out. Telegram retries anything
    else, so a command that raised would otherwise be replayed forever.
    """
    def gate():
        conn = DB.get_connection()
        try:
            return telegram_bot.enabled(conn), telegram_bot.webhook_secret(conn)
        finally:
            DB.release_connection(conn)

    on, secret = await DB.run(gate)
    if not on or not secret:
        return JSONResponse(status_code=404, content={"error": "not found"})
    sent = request.headers.get("x-telegram-bot-api-secret-token", "")
    if not hmac.compare_digest(sent, secret):
        write_log("WARN", "SECURITY", "Telegram webhook called without the secret",
                  actor="unknown", ip=_client_ip(request), status="blocked")
        return JSONResponse(status_code=403, content={"error": "forbidden"})
    try:
        update = await request.json()
    except Exception:
        return {"ok": True}

    ip = _client_ip(request)

    def audit(person, perms, text):
        write_log("ACTION", "SYSTEM", "Telegram command",
                  actor=f"tg:{person['telegram_id']}", ip=ip,
                  target=perms.get("username", ""), detail=(text or "")[:200])

    try:
        await DB.run(_tg_work(telegram_bot.handle_update, update, audit))
    except Exception as e:
        logging.error(f"telegram update failed: {e}")
    return {"ok": True}

def _safe_int(v, default):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default

# A browser cannot ask for a 100000-column pty: the winsize fields are 16 bit
# and a huge grid only makes the shell allocate and redraw for nothing.
_TERM_ROWS_MIN, _TERM_ROWS_MAX = 1, 1000
_TERM_COLS_MIN, _TERM_COLS_MAX = 1, 2000


def _clamp_term_dims(rows, cols):
    """Return (rows, cols) safe for TIOCSWINSZ, with the usual defaults.

    Anything unparsable keeps the old 24x80 default, and an absurd or negative
    value is pulled into range instead of reaching the ioctl.
    """
    r = _safe_int(rows, 24)
    c = _safe_int(cols, 80)
    r = max(_TERM_ROWS_MIN, min(_TERM_ROWS_MAX, r))
    c = max(_TERM_COLS_MIN, min(_TERM_COLS_MAX, c))
    return r, c

class _ManagedTerm:
    def __init__(self, sid, persist, rows, cols, owner="", run_as=None, jail=False):
        self.sid = sid
        self.persist = bool(persist)
        self.owner = owner
        self.run_as = run_as
        self.jail = bool(jail)
        self.sess = System.PtySession(run_as=run_as, jail=jail)
        self.sess.spawn(rows=rows, cols=cols)
        self.rows, self.cols = rows, cols
        self.buffer = bytearray()
        self.subscribers = set()
        self.dead = False
        self.created = time.time()
        self.loop = asyncio.get_running_loop()
        self._start_reader()

    def _start_reader(self):
        def _on_readable():
            try:
                data = os.read(self.sess.fd, 65536)
            except (BlockingIOError, InterruptedError):
                # The master is non-blocking: a wakeup with nothing to read is
                # normal, not the shell exiting.
                return
            except OSError:
                data = b""
            if not data:
                self.dead = True
                try:
                    self.loop.remove_reader(self.sess.fd)
                except Exception:
                    pass
                if not self.subscribers:
                    # Nobody is watching, so no pump will ever notice the
                    # exit. Release the fd and the child now instead of
                    # holding them in _TERMS until some future reconnect.
                    # The identity check makes a session respawned under the
                    # same sid before this runs untouched.
                    try:
                        self.loop.call_soon(_term_close_if, self.sid, self)
                    except Exception:
                        # A loop that is already shutting down refuses new
                        # callbacks; release the session now instead.
                        _term_close_if(self.sid, self)
                for q in list(self.subscribers):
                    q.put_nowait(None)
                return
            overflow = len(self.buffer) + len(data) - _TERM_BUF_MAX
            if overflow > 0:
                del self.buffer[:overflow]
            self.buffer += data
            for q in list(self.subscribers):
                if getattr(q, "_term_overflowed", False):
                    # Already told to stop; later reads must not grow it again.
                    continue
                if q.qsize() >= _TERM_QUEUE_MAX_CHUNKS:
                    # This viewer stopped draining. Cap its backlog and wake
                    # its pump with the normal end sentinel so it drains and
                    # closes; the shell and other viewers are unaffected.
                    q._term_overflowed = True
                    q.put_nowait(None)
                    continue
                q.put_nowait(data)
        try:
            self.loop.add_reader(self.sess.fd, _on_readable)
        except Exception as e:
            logging.error(f"terminal reader add failed: {e}")
            self.dead = True

    def write(self, data):
        self.sess.write(data)

    def resize(self, rows, cols):
        # Only remember a size the pty actually accepted, so a failed ioctl
        # cannot make the panel report a grid the shell never got.
        if self.sess.set_winsize(rows, cols):
            self.rows, self.cols = rows, cols

    def close(self):
        self.dead = True
        try:
            self.loop.remove_reader(self.sess.fd)
        except Exception:
            pass
        # A server-side close (key rotation, revoked panel) must wake any
        # websocket waiting on this session, not just stop the PTY.
        for q in list(self.subscribers):
            if getattr(q, "_term_overflowed", False):
                # Its sentinel is already queued; a second one is pointless.
                continue
            try:
                q.put_nowait(None)
            except Exception:
                pass
        self.subscribers.clear()
        try:
            self.sess.close()
        except Exception:
            pass

def _term_close(sid):
    mt = _TERMS.pop(sid, None)
    if mt:
        mt.close()

def _term_close_if(sid, mt):
    """Close by sid only while that sid still maps to this session.

    A reconnect can replace a session under the same sid (a narrowed grant
    respawns it), and an old handler's finally must not kill the replacement.
    """
    if _TERMS.get(sid) is mt:
        _term_close(sid)


# Live outbound linked terminals, keyed by the linked server's row id.
# Deleting the row cannot reach a proxy that is already connected, so the
# delete route looks them up here and asks each remote shell to end.
_MERGE_LIVE = {}

# Incoming linked sessions are approved once, then accepted before their PTY is
# registered. A deny or key replacement in that window is invisible to the
# _TERMS sweep, so each issuer also carries a generation those actions bump.
_MERGE_REVOKE_GEN = {}
_MERGE_WS_MAX = 1024 * 1024
_MERGE_SID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _merge_revoke_gen(issuer):
    key = str(issuer or "")
    return _MERGE_REVOKE_GEN.setdefault(key, 0)


def _merge_revoke_bump(issuer):
    key = str(issuer or "")
    _MERGE_REVOKE_GEN[key] = _MERGE_REVOKE_GEN.get(key, 0) + 1


def _merge_revoke_all():
    for key in list(_MERGE_REVOKE_GEN):
        _MERGE_REVOKE_GEN[key] += 1


class _MergeProxy:
    __slots__ = ("server_id", "browser", "remote", "sid", "owner", "gone")

    def __init__(self, server_id, browser, sid, owner=""):
        self.server_id = server_id
        self.browser = browser
        self.remote = None
        self.sid = sid
        self.owner = owner
        self.gone = False


def _merge_proxy_open(server_id, browser, sid, owner=""):
    proxy = _MergeProxy(server_id, browser, sid, owner)
    _MERGE_LIVE.setdefault(server_id, []).append(proxy)
    return proxy


def _merge_proxy_done(proxy):
    live = _MERGE_LIVE.get(proxy.server_id)
    if not live:
        return
    if proxy in live:
        live.remove(proxy)
    if not live:
        _MERGE_LIVE.pop(proxy.server_id, None)


async def _end_merge_proxy(proxy):
    """Ask the remote panel to end this proxy's shell, then drop the link.

    The proxy's own finally closes the browser side once the outbound socket
    is gone. A proxy that is still opening is only flagged; its handler closes
    the link as soon as the connection is up.
    """
    remote = proxy.remote
    if remote is None:
        proxy.gone = True
        return
    try:
        await remote.send(json.dumps({"kill": True, "force": True}))
    except Exception:
        pass
    try:
        await remote.close()
    except Exception:
        pass


async def _end_merge_proxies(server_id):
    """Close the live outbound terminals of a linked server that was removed."""
    for proxy in list(_MERGE_LIVE.get(server_id, ())):
        await _end_merge_proxy(proxy)


async def _close_merge_proxies(username=None):
    """Close outbound linked terminals opened by a panel account.

    The shell lives on the other panel, so dropping the browser socket alone
    would leave it running. Ask the peer to kill it first, the same way a
    deleted linked server is handled. Local PTY tabs are left to
    _close_local_terminals.
    """
    for server_id in list(_MERGE_LIVE):
        for proxy in list(_MERGE_LIVE.get(server_id, ())):
            if username is not None and proxy.owner != username:
                continue
            await _end_merge_proxy(proxy)
            try:
                await proxy.browser.close()
            except Exception:
                pass

def _close_merge_terminals(issuer=""):
    """Close inbound linked sessions, all of them or just one issuer."""
    prefix = f"merge:{issuer}:" if issuer else "merge:"
    for sid, mt in list(_TERMS.items()):
        if str(getattr(mt, "owner", "")).startswith(prefix):
            _term_close(sid)

def _close_local_terminals(username=None):
    """Close local PTY sessions, all of them or just one account's.

    Inbound linked sessions are not local tabs and are closed by
    _close_merge_terminals instead.
    """
    for sid, mt in list(_TERMS.items()):
        owner = str(getattr(mt, "owner", ""))
        if owner.startswith("merge:"):
            continue
        if username is None or owner == username:
            _term_close(sid)

@app.get("/api/system/terminals")
async def list_terminals(request: Request):
    if not _authed(request):
        return _need_auth()
    username = _admin_name(request)
    perms = await DB.run(_resolve_permissions, username)
    if perms.get("terminal", panel_users.TERMINAL_NONE) == panel_users.TERMINAL_NONE:
        return JSONResponse(status_code=403, content={"error": "Not permitted."})
    # Only this account's live local sessions are tabs here. Inbound linked
    # sessions are owned by another panel, and another account's session id is
    # not this caller's to see or reattach to.
    return {"sessions": [
        {"id": sid, "persist": mt.persist, "alive": not mt.dead,
         "rows": mt.rows, "cols": mt.cols, "created": int(mt.created)}
        for sid, mt in _TERMS.items()
        if not mt.dead and str(getattr(mt, "owner", "")) == username
        and not str(getattr(mt, "owner", "")).startswith("merge:")]}

async def _term_pump_out(websocket: WebSocket, q: asyncio.Queue):
    """Forward PTY output to the browser, then close the socket.

    The reader queues None when the shell exits, and a send can fail when the
    browser is gone. Either way the handler's receive loop has nothing left to
    wait for: closing makes the browser run onclose, and the handler's finally
    can drop the session instead of holding the fd and the scrollback buffer
    until the tab is closed. A close that was already sent is harmless.
    """
    while True:
        chunk = await q.get()
        if chunk is None:
            try:
                await websocket.send_bytes(b"\r\n\x1b[90m[session ended]\x1b[0m\r\n")
            except Exception:
                pass
            break
        try:
            await websocket.send_bytes(chunk)
        except Exception:
            break
    try:
        await websocket.close()
    except Exception:
        pass


class _StatsBroadcaster:
    """One telemetry sampler shared by every stats websocket.

    System.live_stats() is blocking, so the sample runs in a worker thread. A
    small bounded queue per subscriber means a slow browser drops old samples
    instead of holding up the sampler or the other clients. The loop starts with
    the first subscriber and is cancelled when the last one leaves.
    """

    def __init__(self):
        self._subscribers = set()
        self._task = None
        self._latest = None

    def subscribe(self):
        queue = asyncio.Queue(maxsize=2)
        self._subscribers.add(queue)
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run())
        elif self._latest is not None:
            queue.put_nowait(self._latest)
        return queue

    async def unsubscribe(self, queue):
        self._subscribers.discard(queue)
        if self._subscribers:
            return
        task = self._task
        self._task = None
        if task is not None:
            task.cancel()
            try:
                await task
            except BaseException:
                pass

    def _publish(self, stats):
        self._latest = stats
        for queue in list(self._subscribers):
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(stats)
            except asyncio.QueueFull:
                pass

    async def _run(self):
        try:
            while self._subscribers:
                try:
                    stats = await asyncio.to_thread(System.live_stats)
                except Exception:
                    stats = None
                if stats is not None:
                    self._publish(stats)
                await asyncio.sleep(1.0)
        finally:
            if self._task is asyncio.current_task():
                self._task = None


_STATS_WS = _StatsBroadcaster()


async def _stats_ws_push(websocket, scopes=None, issuer=None, revoke_gen=0):
    """Send static once, then one stats envelope per broadcaster sample.

    scopes is None for a local browser and a set for a linked panel. It only
    changes the metric filter, never the two envelope types. issuer and
    revoke_gen are set for a linked panel: a deny or key rotation bumps the
    generation while this socket is open, and the next sample ends it instead
    of streaming a revoked link forever.
    """
    queue = _STATS_WS.subscribe()
    try:
        static = await asyncio.to_thread(System.static_info)
        await websocket.send_text(json.dumps({"type": "static", "data": static}))
        while True:
            stats = await queue.get()
            if issuer and _MERGE_REVOKE_GEN.get(issuer, 0) != revoke_gen:
                return
            data = stats if scopes is None else _merge_stats_payload(stats, scopes)
            await websocket.send_text(json.dumps({"type": "stats", "data": data}))
    finally:
        await _STATS_WS.unsubscribe(queue)


@app.websocket("/ws/system/stats")
async def system_stats_ws(websocket: WebSocket):
    """Push local telemetry to a signed-in browser.

    Authentication is the same session cookie /ws/terminal uses; any valid
    session may read metrics, no terminal grant is needed. The Cloudflare
    ingress gate runs before the cookie is read. This path writes neither the
    access log nor the management log, because a socket would otherwise add
    rows per frame or per tick.
    """
    if _CF_GATE_ON:
        peer = websocket.client.host if websocket.client else ""
        if not _ingress_allowed(peer):
            await websocket.close(code=1008)
            return
    if _get_token_data(websocket.cookies.get("session", "")) is None:
        await websocket.close(code=1008)
        return
    await websocket.accept()
    try:
        await _stats_ws_push(websocket)
    except WebSocketDisconnect:
        pass
    except asyncio.CancelledError:
        raise
    except Exception:
        pass


@app.websocket("/ws/merge-stats")
async def merge_stats_proxy_ws(websocket: WebSocket):
    """Relay a linked server's telemetry to this browser.

    The browser authenticates with its session cookie; this panel then checks
    the server approval and the account's metric scopes before dialing. The
    bearer token stays in a header and no access or management log row is
    written for the connect, the frames or the close.
    """
    if _CF_GATE_ON:
        peer = websocket.client.host if websocket.client else ""
        if not _ingress_allowed(peer):
            await websocket.close(code=1008)
            return
    token_data = _get_token_data(websocket.cookies.get("session", ""))
    if token_data is None:
        await websocket.close(code=1008)
        return
    username = token_data.get("username", "")
    perms = await DB.run(_resolve_permissions, username)
    server_id = (websocket.query_params.get("server") or "").strip()
    server = await DB.run(merge_servers.get_server, server_id, False) if server_id else None
    if not server or not server.get("approved"):
        await websocket.close(code=1008)
        return
    has_access, scopes = merge_servers.access_for_user(
        username, perms.get("role", ""), server)
    if not has_access:
        await websocket.close(code=1008)
        return
    token = merge_servers.make_server_token(
        server, subject=username, role=perms.get("role", ""), scopes=scopes,
        purpose="api", ttl=120)
    url = merge_servers.server_ws_url(server, "/ws/merge/stats")
    await websocket.accept()
    remote = None
    tasks = []
    try:
        import inspect
        import websockets
        # Same keyword across websockets 12.x and 14.x as merge_terminal_ws.
        try:
            params = inspect.signature(websockets.connect).parameters
        except (TypeError, ValueError):
            params = {}
        header_kw = ("additional_headers" if "additional_headers" in params
                     else "extra_headers")
        remote = await websockets.connect(
            url, max_size=_MERGE_WS_MAX, open_timeout=12, close_timeout=3,
            **{header_kw: {"Authorization": "Bearer " + token}})

        async def browser_to_remote():
            while True:
                msg = await websocket.receive()
                if msg.get("type") == "websocket.disconnect":
                    return
                text = msg.get("text")
                if text is not None:
                    await remote.send(text)
                blob = msg.get("bytes")
                if blob is not None:
                    await remote.send(blob)

        async def remote_to_browser():
            async for message in remote:
                if isinstance(message, bytes):
                    continue
                await websocket.send_text(message)

        tasks = [asyncio.create_task(browser_to_remote()),
                 asyncio.create_task(remote_to_browser())]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    except Exception:
        try:
            await websocket.close(code=1011)
        except Exception:
            pass
    finally:
        for task in tasks:
            task.cancel()
        for task in tasks:
            try:
                await task
            except BaseException:
                pass
        if remote is not None:
            try:
                await remote.close()
            except Exception:
                pass
        try:
            await websocket.close()
        except Exception:
            pass


@app.websocket("/ws/merge/stats")
async def merge_remote_stats_ws(websocket: WebSocket):
    """Push this panel's metrics to a linked panel.

    Authentication is the server JWT in the Authorization header or token
    query, verified exactly like /ws/merge/terminal. Any valid link token is
    accepted, including an access-only link with no scopes, which gets only the
    always-visible fields. The per-connection filter is the same helper the
    HTTP route uses. Nothing here writes the access or management log.
    """
    token = merge_servers._ws_token(websocket)
    ident = await _merge_local_identity()
    # Capture the issuer's generation before the verify await. A deny that
    # lands while verification is in flight must not be missed by the socket
    # that was about to be accepted.
    hinted_issuer = str(
        merge_servers._unverified_claims(token).get("iss") or "")
    revoke_gen = _MERGE_REVOKE_GEN.get(hinted_issuer, 0)
    data, err = await DB.run(merge_servers.verify_incoming, token, "api",
                             False, True, ident)
    if err or not data:
        await websocket.close(code=1008)
        return
    scopes = set(data.get("scopes") or [])
    issuer = str(data.get("iss") or "")
    if _MERGE_REVOKE_GEN.get(issuer, 0) != revoke_gen:
        await websocket.close(code=1008)
        return
    await websocket.accept()
    try:
        await _stats_ws_push(websocket, scopes, issuer, revoke_gen)
    except WebSocketDisconnect:
        pass
    except asyncio.CancelledError:
        raise
    except Exception:
        pass


@app.websocket("/ws/terminal")
async def terminal_ws(websocket: WebSocket):
    if _CF_GATE_ON:
        peer = websocket.client.host if websocket.client else ""
        if not _ingress_allowed(peer):
            await websocket.close(code=1008)
            return
    token_data = _get_token_data(websocket.cookies.get("session", ""))
    if token_data is None:
        await websocket.close(code=1008)
        return
    username = token_data.get("username", "")
    perms = await DB.run(_resolve_permissions, username)
    terminal_access = perms.get("terminal", "none")
    if terminal_access == panel_users.TERMINAL_NONE:
        await websocket.close(code=1008)
        return
    limited = terminal_access == panel_users.TERMINAL_LIMITED
    run_as = perms.get("os_username") if limited else None
    if limited and not run_as:
        # Without an OS account there is nothing to jail the shell to, and
        # PtySession would silently fall back to an unconfined panel-user shell.
        await websocket.close(code=1008)
        return
    if limited and not System.jail_available():
        # A limited terminal is meant to be confined to its own home directory.
        # Install what does that rather than quietly handing out a shell that can
        # read the whole machine; this session still starts inside their home
        # with a cd that refuses to leave it, and the next one is contained.
        provision.install_async(["jail"])

    await websocket.accept()
    qp = websocket.query_params
    sid = (qp.get("sid") or "").strip()[:64]
    persist = (qp.get("persist") or "") in ("1", "true", "yes", "on")
    rows, cols = _clamp_term_dims(qp.get("rows"), qp.get("cols"))
    mt = _TERMS.get(sid) if sid else None
    if mt is not None and mt.owner != username:
        # A session belongs to the account that opened it, admin included.
        # Guessing or reusing somebody else's sid is refused rather than
        # answered with a fresh session whose id the caller never learns.
        await websocket.close(code=1008)
        return
    if mt is not None and mt.dead:
        _term_close(sid)
        mt = None
    if (mt is not None
            and not str(getattr(mt, "owner", "")).startswith("merge:")
            and (mt.run_as != run_as
                 or bool(getattr(mt, "jail", False)) != limited)):
        # The terminal grant changed since this shell was opened. A narrowed
        # account must not keep a privileged PTY just by reconnecting, so close
        # it and spawn under the privilege resolved for this connection, keeping
        # the same sid so the browser reconnects cleanly.
        _term_close(sid)
        mt = None
    if mt is None:
        if not sid:
            sid = secrets.token_hex(8)
        try:
            mt = _ManagedTerm(sid, persist, rows, cols, owner=username,
                              run_as=run_as, jail=limited)
        except Exception as e:
            logging.error(f"terminal spawn failed: {e}")
            await websocket.close(code=1011)
            return
        _TERMS[sid] = mt
    else:
        if persist and not mt.persist:
            # Attaching must not downgrade Stay. The window that asked for it
            # is not the one that just connected, and only an explicit persist
            # control message may turn it off.
            mt.persist = True
        # Re-attaching to a session that outlived its first browser: only take
        # the connecting view's size when nobody else is watching. Resizing a
        # pty another browser is actively using would reflow its screen.
        if not mt.subscribers:
            mt.resize(rows, cols)
    # Snapshot the buffer and subscribe in one synchronous block: the reader
    # runs on this loop, so nothing can be produced between the two. Output
    # before the snapshot is replayed once, output after it is only queued.
    q: asyncio.Queue = asyncio.Queue()
    snapshot = bytes(mt.buffer)
    mt.subscribers.add(q)
    try:
        await websocket.send_text(json.dumps({"sid": sid, "persist": mt.persist}))
        if snapshot:
            await websocket.send_bytes(snapshot)
    except Exception:
        pass

    out_task = asyncio.create_task(_term_pump_out(websocket, q))
    try:
        # Those sends awaited, and a revoke or key rotation can close the
        # session in that window. Re-read the mapping before using it again and
        # leave nothing waiting on a pty that is already gone.
        while _TERMS.get(sid) is mt and not mt.dead:
            msg = await websocket.receive()
            if msg.get("type") == "websocket.disconnect":
                break
            b = msg.get("bytes")
            if b is not None:
                mt.write(b)
                continue
            t = msg.get("text")
            if not t:
                continue
            try:
                ctrl = json.loads(t)
            except Exception:
                mt.write(t)
                continue
            if not isinstance(ctrl, dict):
                continue
            if "resize" in ctrl:
                # A newly opened view fits its own screen and reports that as
                # "initial". It must not resize a shell another view already
                # uses; untagged resizes are real local fits and still apply.
                if not (ctrl.get("initial") and len(mt.subscribers) > 1):
                    try:
                        r, c = ctrl["resize"]
                        mt.resize(*_clamp_term_dims(r, c))
                    except Exception:
                        pass
            if "persist" in ctrl:
                mt.persist = bool(ctrl["persist"])
            if ctrl.get("kill"):
                if not ctrl.get("force") and len(mt.subscribers) > 1:
                    # Another window is attached to this shell. Closing one
                    # view of it must not end the session it is using. A
                    # forced kill (linked server deleted) ends it regardless.
                    break
                _term_close_if(sid, mt)
                break
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logging.error(f"terminal_ws closed: {type(e).__name__}: {e}")
    finally:
        mt.subscribers.discard(q)
        out_task.cancel()
        kept = mt.persist and not mt.dead
        if not kept and not mt.subscribers:
            _term_close_if(sid, mt)
        write_log("ACTION", "TERMINAL", "PTY session " + ("detached (kept alive)" if kept else "ended"),
                  actor="terminal", ip=_client_ip_ws(websocket), target=f"sid={sid}")

# ---------------------------------------------------------------------------
# Linked terminal. The browser only ever talks to this panel; this panel holds
# the server key and opens a second websocket to the linked panel. A staff
# account is refused here, before any remote connection is made.
# ---------------------------------------------------------------------------
@app.websocket("/ws/merge-terminal")
async def merge_terminal_ws(websocket: WebSocket):
    if _CF_GATE_ON:
        peer = websocket.client.host if websocket.client else ""
        if not _ingress_allowed(peer):
            await websocket.close(code=1008)
            return
    token_data = _get_token_data(websocket.cookies.get("session", ""))
    if token_data is None:
        await websocket.close(code=1008)
        return
    username = token_data.get("username", "")
    perms = await DB.run(_resolve_permissions, username)
    if perms.get("role") != "admin":
        await websocket.close(code=1008)
        return
    server_id = (websocket.query_params.get("server") or "").strip()
    server = await DB.run(merge_servers.get_server, server_id, False)
    if not server or not server.get("approved"):
        await websocket.close(code=1008)
        return
    sid = (websocket.query_params.get("sid") or "").strip()
    if sid and not _MERGE_SID_RE.fullmatch(sid):
        await websocket.close(code=1008)
        return
    if not sid:
        sid = secrets.token_hex(8)
    rows, cols = _clamp_term_dims(websocket.query_params.get("rows"),
                                  websocket.query_params.get("cols"))
    # Persist belongs to local tabs, which their owner can reattach to. A
    # linked session has no local record here, so never ask the peer to keep
    # its PTY alive after this browser leaves.
    token = merge_servers.make_server_token(
        server, subject=username, role="admin", scopes=merge_servers.ADMIN_SCOPES,
        purpose="api", ttl=120)
    from urllib.parse import urlencode
    url = merge_servers.server_ws_url(server, "/ws/merge/terminal") + "?" + urlencode({
        "sid": f"mt_{sid}", "rows": rows, "cols": cols, "persist": "0"})
    # Register before the accept/dial so a delete in that window can flag this
    # proxy instead of missing a session that has no live entry yet.
    proxy = _merge_proxy_open(server_id, websocket, sid, owner=username)
    remote = None
    try:
        await websocket.accept()
        # Also re-read after the accept, for a row removed just before this
        # proxy was registered. Either way the handler self-closes.
        if not await DB.run(merge_servers.get_server, server_id, False):
            proxy.gone = True
        if proxy.gone:
            await _end_merge_proxy(proxy)
            try:
                await websocket.send_text(
                    "\r\n\x1b[31mThat server was removed.\x1b[0m\r\n")
            except Exception:
                pass
            await websocket.close(code=1008)
            _merge_proxy_done(proxy)
            return
        import inspect
        import websockets
        # The bearer token stays in a header so it cannot end up in a proxy or
        # access log the way a query string can. websockets renamed this keyword
        # in 14.0, while requirements still allow 12.x.
        try:
            params = inspect.signature(websockets.connect).parameters
        except (TypeError, ValueError):
            params = {}
        header_kw = ("additional_headers" if "additional_headers" in params
                     else "extra_headers")
        remote = await websockets.connect(
            url, max_size=_MERGE_WS_MAX, open_timeout=12, close_timeout=3,
            **{header_kw: {"Authorization": "Bearer " + token}})
    except Exception as e:
        _merge_proxy_done(proxy)
        logging.warning(f"linked terminal connect failed: {e}")
        try:
            await websocket.send_text(f"\r\n\x1b[31mThat server terminal is unreachable.\x1b[0m\r\n")
        except Exception:
            pass
        await websocket.close(code=1011)
        return

    proxy.remote = remote

    async def browser_to_remote():
        while True:
            msg = await websocket.receive()
            if msg.get("type") == "websocket.disconnect":
                return
            b = msg.get("bytes")
            if b is not None:
                await remote.send(b)
                continue
            t = msg.get("text")
            if t:
                await remote.send(t)

    async def remote_to_browser():
        try:
            async for msg in remote:
                if isinstance(msg, bytes):
                    await websocket.send_bytes(msg)
                else:
                    await websocket.send_text(msg)
        except Exception as e:
            code = getattr(e, "code", None)
            if code is None:
                code = getattr(getattr(e, "rcvd", None), "code", None)
            text = str(e).lower()
            if code == 1009 or "too big" in text or "1009" in text:
                logging.warning(
                    f"linked terminal: peer message exceeded {_MERGE_WS_MAX} "
                    "bytes; closing proxy")
                return
            raise

    tasks = []
    try:
        if proxy.gone:
            # The row was deleted while this link was still opening. End the
            # remote shell now instead of leaving it behind the removed server.
            await _end_merge_proxy(proxy)
        tasks = [asyncio.create_task(browser_to_remote()),
                 asyncio.create_task(remote_to_browser())]
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        for task in pending:
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
    finally:
        for task in tasks:
            task.cancel()
        try:
            await remote.close()
        except Exception:
            pass
        try:
            await websocket.close()
        except Exception:
            pass
        _merge_proxy_done(proxy)
        write_log("ACTION", "TERMINAL", "Linked terminal closed", actor=username,
                  ip=_client_ip_ws(websocket), target=f"server={server_id} sid={sid}")


@app.websocket("/ws/merge/terminal")
async def merge_remote_terminal_ws(websocket: WebSocket):
    """The receiving side of a linked terminal. Authenticated by the server JWT
    in the Authorization header, not by a browser session cookie. The token must
    be signed with the key this panel bound for that peer at handshake time."""
    token = merge_servers._ws_token(websocket)
    ident = await _merge_local_identity()
    # Capture the issuer's revocation generation before the verify await. A
    # deny or key rotation that lands while verification is in flight bumps it
    # and sweeps _TERMS, which does not contain this PTY yet. Comparing the
    # captured value after registration closes that window.
    hinted_issuer = str(
        merge_servers._unverified_claims(token).get("iss") or "")
    revoke_gen = _MERGE_REVOKE_GEN.get(hinted_issuer, 0)
    data, err = await DB.run(merge_servers.verify_incoming, token, "api",
                             False, True, ident)
    if err or not data:
        await websocket.close(code=1008)
        return
    scopes = data.get("scopes") or []
    if "terminal" not in scopes or data.get("role") != "admin":
        await websocket.close(code=1008)
        return
    qp = websocket.query_params
    sid = "mr_" + (qp.get("sid") or secrets.token_hex(8)).strip()[:64]
    rows, cols = _clamp_term_dims(qp.get("rows"), qp.get("cols"))
    persist = (qp.get("persist") or "") in ("1", "true", "yes", "on")
    owner = f"merge:{data.get('iss')}:{data.get('sub')}"
    await websocket.accept()
    mt = _TERMS.get(sid)
    if mt is not None and mt.owner != owner:
        # The sid is already bound to a different linked account. Reassigning
        # it would orphan the original session, so refuse this attachment.
        await websocket.close(code=1008)
        return
    if mt is not None and mt.dead:
        _term_close(sid)
        mt = None
    # Linked sessions never stay on. Their issuer has no record of this PTY and
    # cannot reattach to it, so a kept shell would only be orphaned here. A
    # local tab is different: its owner can reconnect to it.
    persist = False
    if mt is None:
        try:
            mt = _ManagedTerm(sid, persist, rows, cols, owner=owner)
        except Exception as e:
            logging.error(f"linked terminal spawn failed: {e}")
            await websocket.close(code=1011)
            return
        _TERMS[sid] = mt
    else:
        # A linked session created before this rule may still have persist on;
        # force it off so it cannot outlive this browser either.
        mt.persist = False
        # Re-attaching to a session that outlived its first browser: only take
        # the connecting view's size when nobody else is watching. Resizing a
        # pty another browser is actively using would reflow its screen.
        if not mt.subscribers:
            mt.resize(rows, cols)
    if _MERGE_REVOKE_GEN.get(str(data.get("iss") or ""), 0) != revoke_gen:
        # Approval was withdrawn or the key rotated while this socket was being
        # verified or accepted, before the sweep could see the session. End it
        # now.
        _term_close_if(sid, mt)
        try:
            await websocket.close(code=1008)
        except Exception:
            pass
        return
    # Snapshot and subscribe in one synchronous block so the replay cannot
    # overlap the live queue, then send the handshake and that snapshot.
    q: asyncio.Queue = asyncio.Queue()
    snapshot = bytes(mt.buffer)
    mt.subscribers.add(q)
    try:
        await websocket.send_text(json.dumps({"sid": sid, "persist": mt.persist}))
        if snapshot:
            await websocket.send_bytes(snapshot)
    except Exception:
        pass

    out_task = asyncio.create_task(_term_pump_out(websocket, q))
    try:
        # Re-read the mapping after those awaits: the linked session may have
        # been closed (revoked, key rotated) while the frames were in flight.
        while _TERMS.get(sid) is mt and not mt.dead:
            msg = await websocket.receive()
            if msg.get("type") == "websocket.disconnect":
                break
            b = msg.get("bytes")
            if b is not None:
                mt.write(b)
                continue
            t = msg.get("text")
            if not t:
                continue
            try:
                ctrl = json.loads(t)
            except Exception:
                mt.write(t)
                continue
            if not isinstance(ctrl, dict):
                continue
            if "resize" in ctrl:
                # A newly opened view fits its own screen and reports that as
                # "initial". It must not resize a shell another view already
                # uses; untagged resizes are real local fits and still apply.
                if not (ctrl.get("initial") and len(mt.subscribers) > 1):
                    try:
                        r, c = ctrl["resize"]
                        mt.resize(*_clamp_term_dims(r, c))
                    except Exception:
                        pass
            # persist is deliberately ignored for linked sessions; they end
            # with their browser.
            if ctrl.get("kill"):
                if not ctrl.get("force") and len(mt.subscribers) > 1:
                    # Another view of this linked shell is attached; closing
                    # this one must not end the shell it is using. A forced
                    # kill ends it regardless.
                    break
                _term_close_if(sid, mt)
                break
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logging.error(f"linked terminal closed: {type(e).__name__}: {e}")
    finally:
        mt.subscribers.discard(q)
        out_task.cancel()
        # A linked PTY is never kept for a later attachment; see the persist
        # note above. The last view always ends it.
        kept = False
        if not kept and not mt.subscribers:
            _term_close_if(sid, mt)
        write_log("ACTION", "TERMINAL",
                  "Linked PTY " + ("detached (kept alive)" if kept else "ended"),
                  actor=owner, ip=_client_ip_ws(websocket), target=f"sid={sid}")


@app.get("/healthz")
async def healthz():
    return {"ok": True, "service": "management"}

# ===========================================================================
if __name__ == "__main__":
    try:
        HOST, PORT = get_mgmt_config()
    except Exception:
        HOST, PORT = "0.0.0.0", 80
    SERVER_RUNTIME["host"], SERVER_RUNTIME["port"] = HOST, PORT
    FALLBACK_PORT = 4042
    # proxy_headers=False on purpose: see _hop_ip. Uvicorn would otherwise take
    # X-Forwarded-For as the socket peer, which is the visitor's address behind a
    # tunnel, and the ingress gate would refuse every forwarded request.
    # server_header=False drops the "server: uvicorn" banner, so a caller
    # learns nothing about the stack from the response headers.
    try:
        uvicorn.run(app, host=HOST, port=PORT, log_level="info",
                    proxy_headers=False, server_header=False)
    except (PermissionError, OSError) as e:
        logging.error(f"Bind {HOST}:{PORT} failed ({e}); falling back to :{FALLBACK_PORT}")
        SERVER_RUNTIME["port"] = FALLBACK_PORT
        uvicorn.run(app, host=HOST, port=FALLBACK_PORT, log_level="info",
                    proxy_headers=False, server_header=False)
