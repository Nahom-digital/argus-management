# Server detail system, research and build spec

Date: 2026-12-05
Tree: commit `f596c8e`
Scope: the four Server metric drill-downs (CPU, Memory, Network, Disk). No application code was changed by this research; this file is the only write.

Line numbers are from the working tree at the commit above. Re-check them before editing if the tree has moved.

## 0. Summary of what exists

The four metric cards are server rendered in `panel.py:1565-1587`. Each card calls `openServerDetail(kind)` and all four share one modal, `#srv-detail-overlay` (`panel.py:1816`). The renderer for each kind is JS only:

- `cpu`, `mem`: `renderProcDetail(by)` at `static_mgmt/management.js:1465`, a plain six column table, no polling, no actions.
- `net`: `renderNetDetail(silent)` at `static_mgmt/management.js:1692`, a live per-socket table polling every second, with long explanatory paragraphs and no actions.
- `disk`: `browseDir(path)` at `static_mgmt/management.js:2127`, a file browser with a right-click menu (`fbOpenMenu` at 1872), clipboard, properties drawer (`fbShowProps` at 2079) and confirmations.

There is no graph in the modal, no process control endpoint, no per-process power reading, no per-socket forward control, and no Tap view. Those are all new.

---

## A. Architecture

### A1. App object, route registration, where new endpoints go

- `app = FastAPI(title="Management", lifespan=lifespan)` at `panel.py:2262`.
- Four middlewares are added at `panel.py:2263-2269` (`_AccessLog`, `_SecurityHeaders`, `_CloudflareOnly`, `_BasePathStrip`).
- Every route is a module level decorator on `app`. There is no `APIRouter`, no `include_router`, no `routes/` package, and no router file anywhere in the repo. Confirmed by grep for `APIRouter` and `include_router`: zero hits.
- Route order in the file: account and auth (`panel.py:2314-2894`), dashboard and system (`3005-3460`), server config (`3498-3730`), linked server handshake and receive endpoints (`3746-4139`), linked server proxies (`4190-4498`), services (`4500-4564`), SSH config (`4566-4700`), users and grants (`4702-4886`), DB viewer (`4888-5119`), proxy (`5121-5217`), logs and security (`5219-5480`), firewall (`5499-5609`), tunnel (`5611-5906`), mail (`5908-6303`), install and SSH toggle (`6235-6373`), telegram (`6375-6494`), websocket `/bot` (`6496`), `/api/system/terminals` (`6798`), `/healthz` (`7283`).

Two placement options for new endpoints:

1. Recommended, one new module per feature with an `APIRouter` and an `install(app)` function. `panel.py` gets three one-line calls. This avoids four agents editing one 330 KB file. The module does not import `panel` at module scope. Handlers do `import panel` inside the function so tests can monkeypatch `panel._merge_incoming` the way `tests/test_merge_file_ops.py:29-35` already does. Example shape:

   ```python
   from fastapi import APIRouter, Request

   router = APIRouter()

   def _p():
       import panel
       return panel

   def install(app):
       app.include_router(router)
   ```

2. Inline in `panel.py`, immediately after `api_connections` (`panel.py:3141-3151`) or after the fan block (`panel.py:3038-3127`). This is one insertion point per feature and it will conflict if two agents edit it in parallel.

The recommended install location in `panel.py` is directly after `_need_auth()` at `panel.py:2272-2273`, before the static assets comment, because every helper the handlers need (`_authed`, `_need_auth`, `_require`, `_grant`, `_current_permissions`, `_json_body`, `write_log`) is defined before that line.

### A2. Static assets and the page shells

- `_STATIC_DIR = os.path.join(_PROJECT_DIR, "static_mgmt")` at `panel.py:73`.
- `_read_static(name)` at `panel.py:845`; `_ICON_SPRITE = _read_static("sprite.html")` at `panel.py:853`.
- `_STATIC_FILES = {"dash.css": "text/css", "management.js": "application/javascript"}` at `panel.py:2280`. This dict is an allowlist. A file that is not in it returns 404 from `serve_static` (`panel.py:2283-2294`), even if it exists on disk.
- `serve_static` sends `Cache-Control: no-cache` (`panel.py:2293`), so a new file needs no version query string.
- The dashboard HTML is built by `_dashboard_html(mobile, user, perms, me)` at `panel.py:2003-2031`. The stylesheet link is at `panel.py:2026`, the single script tag is at `panel.py:2030`. There is one shell for desktop and mobile: `shell = "mgmt-mobile"` or `"mgmt-desktop"` at `panel.py:2004`. Mobile only adds the class and `_mobile_tabbar(nav)` (`panel.py:1958`, used at 2029).
- Adding a new JS or CSS file therefore needs exactly two edits: an entry in `_STATIC_FILES` (`panel.py:2280`), and a tag in `_dashboard_html` (`panel.py:2026` for CSS, `panel.py:2030` for JS). Both desktop and mobile get it because there is no second builder.
- The modal markup lives in `_PANES_TEMPLATE`, which starts at `panel.py:1553`. The modal is outside the panes, so it is present in both shells.
- `window.MGMT_BASE` and `window.MGMT_PERMS` are injected at `panel.py:2027`. `MGMT_PERMS` contains every key in `panel_users.GRANT_KEYS` plus `role`, `username`, `fullName` (`panel.py:2013-2020`). A new grant therefore reaches the browser with no extra plumbing.

### A3. Modal markup and ids

`panel.py:1816-1826`:

- `#srv-detail-overlay`, click on the backdrop calls `closeServerDetail()`. No `aria-hidden`, no Escape handler.
- `#srv-detail-modal`
- `#srv-detail-head`
- `#srv-detail-title` (set by `_openServerDetail`, `management.js:1394`, and by the log drill-downs at 2425, 2447, 2449)
- `#srv-upload-btn` (hidden unless the disk view can upload, `management.js:1396-1398`)
- `#fb-upload-input` (asserted by `tests/test_disk_upload.py:219`, keep it)
- `#srv-detail-body`, the only scroll container. Feature renderers replace its `innerHTML` wholesale.

The modal is also used by three log drill-downs (`ip`, `line`, `access`) that open it directly and bypass `_openServerDetail`: `openAccessDetail` at `management.js:2424`, `openIpDetail` at 2446, `openLineDetail` at 2448. Any new shell code must keep those working and must not draw a graph for them.

### A4. CSS that styles the modal

All in `static_mgmt/dash.css`, 2 space indentation throughout:

- `[hidden]` rule that must win: `dash.css:25`.
- Design tokens `:root` at `dash.css:35`, dark theme `[data-theme="dark"]` at `dash.css:63`.
- `.detail-denied` at `dash.css:641-648`.
- `#srv-detail-overlay` at `653-655`, `.open` at `655`.
- `#srv-detail-modal` at `673-675` (width `min(1000px,96vw)`, height `min(86vh,900px)`).
- `#srv-detail-head` at `676-678`, `#srv-detail-title` at `678`, `#srv-detail-body` at `679-682`.
- Sticky table header rule `#srv-detail-body thead th` at `685-699`. The test `test_the_sticky_detail_header_cannot_be_scrolled_over` (`tests/test_css_tokens.py:75-83`) pins `position:sticky`, `z-index`, and `background:var(--white)` in this rule.
- Network table: `.net-tools` to `.net-row-fade` at `700-746`, including the mobile column hiding at `742-746`.
- File browser: `.fb-crumbs` at 747, `.fb-row` at 748, `.fb-name` at 749, `.fb-label` and the stem/ext split at 753-756, `.fb-size` 757, `.fb-format` 758-760, `.fb-hint` 761, `.fb-clip` 762-768, `.fb-cut` 769, `.fb-row-menu` 774, `.fb-menu` 777-780, `.fb-menu-item` 781-791, `.fb-props-*` 792-803.
- `.metric-card` at `1041-1045`, `.metric-head` at `1049`, `.metric-now` at `1052`, `.metric-chart` at `1056`.
- `.app-modal-overlay` and `.app-modal` at `1458-1475`, `z-index:100021`. `.fb-menu` is `z-index:2800`, `#srv-detail-overlay` is `z-index:2000`.
- Color rule: never hardcode status colors. `tests/test_css_tokens.py:85-97` scans `management.js` for `#c0392b`, `#e74c3c`, `#27ae60`, `#1e8449`, `#2980b9`, `#e67e22` and their rgba forms. Use `var(--danger)`, `var(--success)`, `var(--warn)`, `var(--info)`.
- `tests/test_css_tokens.py:37-45` fails on any `var(--token)` that is not defined in `dash.css`. A new CSS file is not scanned by that test, so it can silently use an undefined token. Keep new sheets token only and derived from `dash.css`.

### A5. Permissions

Registry (the single definition):

- `panel_users.PERMISSIONS` at `panel_users.py:38-90`, one `Grant(key, kind, choices, default, group, label, help)` per permission. `GRANT_KEYS` at `panel_users.py:96`.
- Relevant keys: `net_detail` at `panel_users.py:63-64`, `net_proxy` at 65-66, `cpumem_detail` at 68-70, `fan_control` at 71-73, `disk_scope`, `disk_download`, `disk_upload`, `disk_delete`, `disk_manage` at 43-55.
- Admin gets every grant at its widest, computed from the registry (`panel_users.all_grants`, `panel_users.py:138-146`, used by `resolve_permissions` at `panel_users.py:586-617`). There is deliberately no `or is admin` in endpoint checks.
- The admin form is generated from this registry (`panel_users.describe_grants()` at `panel_users.py:150`, served by `/api/config/grants` at `panel.py:4711-4720`), so a new grant needs no hand written form.

Enforcement helpers in `panel.py`:

- `_current_permissions(request)` at `panel.py:2928-2932`.
- `_require(request, check)` at `panel.py:2934-2941`. Returns `(perms, None)` or `(None, 403 {"error": "Not permitted."})`. Every handler calls `_authed(request)` first and returns `_need_auth()` (401) if not signed in. This is the project convention and `tests/test_permission_matrix.py:215-218` checks the 401 case for `/api/system/processes`.
- `_grant(key)` at `panel.py:2955-2962`.
- `_can_browse(perms)` at `panel.py:2964-2965` (`disk_scope != "none"`).
- `_disk_trusted(perms)` at `panel.py:2967-2983` (admin always, own scope always, full scope when all four disk grants are held).
- `_disk_root(perms)` at `panel.py:2991-3001` (`/home/<os_user>` for own scope, else `None`).
- `_is_admin(perms)` at `panel.py:2952-2953`.

Client side mirrors (courtesy only, never a boundary):

- `_SRV_DETAIL_GRANT` at `management.js:1337`, `_SRV_DENIED` at `1365-1370`.
- `_mayOpenDetail(kind)` at `management.js:1342-1348`. For a linked server it checks the link scope, not the local grant.
- `_detailCanUpload(kind)` at `management.js:1349-1354`.
- `applyMetricPermissions()` at `management.js:1419-1431`, called once from the startup IIFE at `management.js:5860`.

What a new action endpoint must check, in this order:

1. `_authed(request)`, return `_need_auth()`.
2. `perms, denied = await _require(request, _grant("<action grant>"))`, return `denied`.
3. Validate the body (`_json_body` at `panel.py:2415-2420`).
4. Re-verify the target (pid exists, process is visible, not the panel itself, not pid 0 or 1).
5. Run the side effect off the event loop (`DB.run` for DB work, `asyncio.to_thread` for syscalls, following `/api/system/fans/{id}/mode` at `panel.py:3081-3106`).
6. `write_log(...)` (`panel.py:537`) with actor, ip, target, detail and status.

Adding a new grant has two test consequences that must be handled in the same change:

- `tests/test_grants.py:9-13` asserts `len(pu.PERMISSIONS) == 20`.
- `tests/test_permission_matrix.py:17-41` has an exact `PROBES` dict and `tests/test_permission_matrix.py:112-117` asserts `set(PROBES) | NO_HTTP_PROBE == set(pu.GRANT_KEYS)`.

Option A (fewest moving parts): reuse `cpumem_detail` for kill and priority, `net_detail` for tap and forward inventory, and delegate actual forwarding changes to the existing `net_proxy`, `tunnel_manage`, `firewall_manage` grants. This respects the current model but means read access to processes implies kill.

Option B (consistent with `svc_status` / `svc_restart` / `svc_stop` and `disk_download` / `disk_delete`): add `proc_kill`, `proc_priority` to group `compute`, and `net_forward` to group `network`. Then update `tests/test_grants.py` and `PROBES`. Recommended for actions that can end a process or change scheduling.

### A6. Linked servers

Receive side (this panel is the target of a linked call):

- `_merge_incoming(request, required_scope=None, purpose="api", allow_pending=False)` at `panel.py:3732-3750`. It verifies the HMAC-SHA256 signed token (`merge_servers.sign_token` at 297-310, `verify_token` at 312-320, `verify_incoming` at 532), and checks the scope claim.
- Scopes: `SCOPES = ("overview", "cpu", "memory", "network", "disk", "terminal")` at `merge_servers.py:38`. Staff accounts can only be given the four in `_USER_SCOPES` at `merge_servers.py:40`.
- `/api/merge/processes` at `panel.py:3873-3894` needs scope `cpu` or `memory`, and strips the column the token does not hold.
- `/api/merge/connections` at `panel.py:3896-3905` needs scope `network`.
- `/api/merge/stats` at `panel.py:3844-3871` returns only the sections the token scopes allow. The remote detail graph can reuse it.
- Destructive receive endpoints read the role from the signed token, not the body: `/api/merge/delete` at `panel.py:4058-4075` takes `role = data.get("role") or "staff"` and passes `staff=role != "admin"` into `System.delete_file`.

Proxy side (this panel calls a linked panel):

- `_merge_access(request, server_id, required=None, admin_only=False, grant=None)` at `panel.py:4143-4172`. It checks: server exists and is approved, the signed in person has an access row, the required scope, and optionally a local grant with `grant=`.
- `merge_servers.call_for_user(server, username, role, path, method, body, required, timeout)` at `merge_servers.py:1544-1592`. It mints a short lived token with exactly the person's scopes (`make_server_token` at 1147) and calls the peer over HTTPS with `http_call` at 1226. A 401 that looks like a link problem triggers one idempotent handshake repair. There is no SSH or agent channel between panels: everything is an HTTP request on the peer's own API, so a new remote action is an HTTP endpoint, not a shell command.
- Proxy route pattern for a destructive action, copy this: `/api/merge/server/{server_id}/delete` at `panel.py:4434-4451`. It calls `_merge_access(request, server_id, "disk", grant="disk_delete")`, then `call_for_user`, then `_merge_failure` (`panel.py:4174-4190`) which maps 401 to 403 denied, 403 to 403 refusal (link stays approved), everything else to 502 down.

Gap worth knowing: the existing remote read proxies `/api/merge/server/{id}/processes` (`panel.py:4248-4263`) and `/api/merge/server/{id}/connections` (`panel.py:4265-4281`) pass no `grant=`. So the local `cpumem_detail` / `net_detail` grant is only enforced in JS (`_mayOpenDetail`) on those two paths. Any new action proxy must pass `grant=` explicitly.

What works remotely today: read only (stats, processes, connections, files, properties). There is no remote kill, priority, proxy or tunnel endpoint. `merge_servers.SCOPES` has no action scope.

Cleanest way to add a remote action:

1. Receive endpoint in the new module, e.g. `POST /api/merge/process/kill`, body `{pid, tree}`, guarded by `_merge_incoming(request, required_scope="cpu")` and the token role.
2. Proxy endpoint, e.g. `POST /api/merge/server/{server_id}/process/kill`, guarded by `_merge_access(request, server_id, "cpu", grant="proc_kill")`, forwarding with `call_for_user`.
3. The peer must run the same release. An older peer answers 404, which `_merge_failure` turns into 502 with an error message. The UI must say "that panel does not support this action" rather than "server down".
4. Priority rules must be stored on the peer that owns the process, not on the panel the person is looking at, otherwise the peer's boot loop cannot reapply them. The receive endpoint should write the rule row on the remote panel.

### A7. Recommended new backend module layout

One `install(app)` module per feature, plus two shared modules owned by the main agent:

- `proc_control.py`, shared safety helpers: `validate_pid`, `kill_one(pid, sig)`, `kill_tree(pid)`, `deny_pid(pid)` (pid 0/1, the panel's own pid, and optionally systemd). No routes.
- `proc_rules.py`, shared priority storage and the reapply loop: `SCHEMA`, `list_rules`, `set_rule`, `delete_rule`, `reapply_all`, `start_keeper`, `stop_keeper`.
- `proc_api.py` (CPU agent): process detail, kill, priority.
- `mem_api.py` (Memory agent): maps, kill tree.
- `net_api.py` (Network agent): connection detail and tap, forward inventory and toggle, peer block.
- `tap_capture.py` (Network agent, optional): bounded tcpdump wrapper.

This keeps `panel.py` to registration edits and `System.py` to two disjoint regions (see F).

---

## B. The disk "smart" model to copy

### B1. Full flow

1. Card: `panel.py:1582` (`onclick="openServerDetail('disk')"`).
2. `openServerDetail('disk')` at `management.js:1372-1375` clears `_srvDetailServer` and calls `_openServerDetail` (`1381-1417`).
3. `_openServerDetail` calls `stopNetDetailPoll()`, `fbCloseMenu()`, `closeFbProps()` (1382-1384), resets `_fbPath` when the server context changed (1388-1391), stores `_srvDetailKind`, sets the title, adds `.open` (1393-1395), shows or hides the upload button (1396-1398), and renders the denied panel when `_mayOpenDetail` is false (1399-1410).
4. `loadServerDetail()` at `1457-1464` dispatches on kind. Disk goes to `browseDir(_fbPath)` (1460).
5. `browseDir` at `2127-2161` fetches `/api/system/files?path=` or `/api/merge/server/{id}/files?path=`, then renders: breadcrumb `div.fb-crumbs`, `div.fb-hint` ("Right-click a file or folder for more actions."), the clipboard bar, the `..` row, then one `div.fb-row` per entry carrying `data-path`, `data-name`, `data-dir`, `data-link`, `data-deletable`, `data-downloadable`. Folders navigate with an inline `onclick="browseDir(this.dataset.path)"`.
6. Right click: a single document level listener at `management.js:1930` calls `fbOnContextMenu` (`1912-1928`). It returns unless kind is `disk` and the overlay is open, finds `.fb-row[data-path]`, and calls `fbOpenMenu(x, y, target, row)`.
7. `fbOpenMenu` at `1872-1905` builds items with `fbMenuBtn` (`1867-1871`), disables the ones the grants forbid, sets `_fbMenuTarget`, positions the fixed menu inside the viewport (`1899-1904`), marks the row (`.fb-row-menu`) and focuses the first enabled item.
8. Item clicks are delegated on the menu element itself (`1855-1864`), which closes the menu then calls `fbRunAction` (`1941-1950`).
9. Any action calls `appToast` (success or error) then `browseDir(_fbPath)` (or `closeFbProps`), so the list refreshes without a full reload.
10. Properties: `fbShowProps` at `2079-2125` opens `#fb-props-overlay` (created lazily by `fbEnsureProps` at 2056-2070), fetches `/api/system/properties` (local, `panel.py:3307-3319`) or `/api/merge/server/{id}/properties` (`panel.py:4300-4332`), and renders `fbPropsRow` pairs in `.fb-props-table`.

Dismissal rules that all work well and should be reused: click outside the menu (`management.js:1931-1934`), Escape (`1935-1937`), scroll (`1938-1940`), click on the overlay backdrop (`panel.py:1816`).

### B2. JS functions, CSS, endpoints

| Concern | JS | CSS | Endpoint |
|---|---|---|---|
| Open and permission gate | `openServerDetail` 1372, `_openServerDetail` 1381, `_mayOpenDetail` 1342 | `.detail-denied` 641 | none |
| List | `browseDir` 2127 | `.fb-crumbs` 747, `.fb-row` 748, `.fb-name` 749, `.fb-label` 753, `.fb-size` 757, `.fb-format` 758 | `GET /api/system/files` 3153 (local), `GET /api/merge/server/{id}/files` 4283 |
| Right click menu | `fbEnsureMenu` 1850, `fbMenuBtn` 1867, `fbOpenMenu` 1872, `fbCloseMenu` 1907, `fbOnContextMenu` 1912, `fbRunAction` 1941 | `.fb-menu` 777, `.fb-menu-item` 781, `.fb-menu-sep` 791 | none |
| Clipboard | `fbClipBar` 1834, `fbClearClip` 1841, `fbSetClip` 1845 | `.fb-clip` 762, `.fb-cut` 769 | none |
| Create folder | `fbMkdir` 1973 | `uiPrompt` uses `.app-dialog` | `POST /api/system/mkdir` 3283, remote 4394 |
| Paste | `fbPaste` 1953 | | `POST /api/system/transfer` 3256, remote 4413 |
| Download | `fbDownload` 1996 | | `GET /api/system/download` 3173, `GET /api/system/archive` 3321, remote 4334 and 4354 |
| Rename | `fbRename` 2007 | | `POST /api/system/rename` 3233, remote 4375 |
| Delete | `fbDelete` 2035 | | `DELETE /api/system/delete` 3190, remote 4434 |
| Upload | `pickUploadFile` 2162, `startUploads` 2267, `uploadFile` 2418, `updateUploadSummary` 2203, `renderUploadList` 2248 | `.upload-*` | `POST /api/system/upload` 3378, remote 4452 |
| Properties | `fbEnsureProps` 2056, `closeFbProps` 2072, `fbPropsRow` 2076, `fbShowProps` 2079 | `.fb-props-modal` 792, `.fb-props-row` 795 | `GET /api/system/properties` 3307, remote 4300 |

### B3. What is actually "smart", and what is not

Present and worth copying:

- Breadcrumb plus a one line hint.
- Server context reset: the path is remembered per server key (`_fbContext`, 1390).
- Grants decide enabled state per menu item: `fbCanManage` 1815, `fbCanDelete` 1819, `fbCanDownload` 1824, `fbCanCut` 1829.
- Menu positioning clamped to the viewport, first item focused, fixed to body so the modal cannot clip it (`1872-1905`, comment at `dash.css:775-776`).
- Properties as a separate overlay so the list keeps its scroll position.
- Confirmation before delete with an explicit "cannot be undone" sentence (`fbDelete`, 2035-2040) using `uiConfirm` (`management.js:118`).
- Toast feedback and a list refresh after every action.
- Loading and empty states: `.empty-state` strings at 2130, 2159, 2160.
- The refresh button in the modal head is generic (`panel.py:1823`) and calls `refreshServerDetail()` (`management.js:1440`).

Not present, so do not claim it: no sortable columns, no multi select, no keyboard row navigation, no search box, no virtual list. The directory listing is server sorted (folders first, then name, `System.py:1544`).

### B4. Reusable JS helpers with lines

- `esc` `management.js:6`, `escAttr` 7, `$` 8.
- `appToast(msg, type, ms)` 15-22. Types `ok`, `err`, `info`.
- `appConfirm` 113, `uiConfirm(title, msg, opts)` 118-122 (danger by default), `uiAlert` 123, `uiPrompt` 126-129. Backed by `_appDialogOpen` 60 and `#app-dialog`.
- `copyVal` 130.
- `api(path, opts)` 146: prefixes `BASE`, redirects to login on 401, returns `null` then. `getJSON` 145.
- `fmtBytes(n)` 2165-2172, `fmtRate(n)` 1484.
- `drawLineChart(id, series, max, colors)` 1279-1311, `pushHist` 1251-1254, `HIST_LEN = 40` 444. Colors may be token names with a leading `--`; the function resolves them through `getComputedStyle`.
- `fileNameParts` 1791, `fileBrowserName` 1796, `fileFormat` 1805.
- `reduceMotion()` 11-13.

Test constraints on helpers: `tests/test_dashboard_render.py:566-583` forbids `window.confirm`, `window.alert` and `window.prompt` in `management.js`. Use `uiConfirm`, `uiAlert`, `uiPrompt`.

---

## C. CPU and memory data and control

### C1. `System.top_processes`

`System.py:1126-1158`.

- Uses `psutil.process_iter(["pid", "name", "username", "memory_percent", "cmdline"])` (1131).
- Primes every process with `p.cpu_percent(None)` (1133-1137), sleeps `0.25` (1137), reads again.
- `ncpu = psutil.cpu_count() or 1` (1138). Row `cpu` is `p.cpu_percent(None) / ncpu`, rounded to one decimal (1146). So CPU is a share of the whole machine, 0 to 100, not the per-core psutil value.
- `mem` is `memory_percent` rounded to one decimal (1147).
- `cmd` is `" ".join(cmdline)` or the name, truncated to 160 chars (1148).
- Returns `{"by": "cpu"|"mem", "processes": [...]}` sorted descending and cut to `limit` (default 25) (1154-1158).
- Rows are `pid`, `name`, `user`, `cpu`, `mem`, `cmd`.
- Cost: one full enumeration plus a 0.25 s sleep per call. Endpoint `/api/system/processes` at `panel.py:3129-3139` runs it through `DB.run` and does not pass `limit`. Remote `/api/merge/processes` at `panel.py:3873-3894` also calls it with the default limit.

Missing fields that are one extra attribute away in the same `process_iter` call (verified against psutil 7.0.0 on this host): `ppid`, `exe`, `create_time`, `status`, `num_threads`, `nice`, `memory_info` (rss, vms, shared), `cpu_times`, `uids`. `memory_full_info()` adds `uss` and `pss` but is more expensive and needs root for other users.

Recommended addition: request `["pid","name","username","memory_percent","cmdline","exe","ppid","create_time","status","num_threads","nice","memory_info"]` and return `start` (epoch), `exe`, `ppid`, `state`, `threads`, `rss` (bytes) and `nice` next to the existing keys. Do not remove or rename existing keys: `/api/merge/processes` strips `cpu` and `mem` by key name (`panel.py:3889-3893`) and the remote page depends on the current shape.

### C2. Existing process action endpoints

None. Confirmed:

- No `/api/system/process/kill`, no nice or renice route anywhere in `panel.py`.
- The only `os.kill` in the application code is `System.PtySession._reap_shell` (`System.py:1063-1096`, signal at 1076). It is a good model for signal escalation (HUP, TERM, KILL with a grace period) but it is child process reaping, not general process control.
- The only process control UI is the Services page (`control_service` at `System.py:643-658`, route `panel.py:4526-4562`, action grants map at `panel.py:4521-4525`).
- There is no psutil `Process.terminate()` or `kill()` call anywhere.

So kill, tree kill and priority are all new code. Keep the escalation shape from `_reap_shell` and the validation shape from `control_service`.

### C3. Power and energy sensors

Nothing exists today. Grep for `rapl`, `powercap`, `energy_uj`, `power_now`, `watt` across all non vendor Python returns zero hits.

What is available on this host (verified):

- `/sys/class/powercap/intel-rapl:0/energy_uj` and `max_energy_range_uj` are readable. `name` is `package-0`. Subzones `intel-rapl:0:0` (`core`) and `intel-rapl:0:1` (`uncore`) exist.
- `constraint_0_power_limit_uw` and `constraint_0_max_power_uw` both read 35000000 (35 W).
- A 1.0 s delta sample produced 5.46 W, so package watts are measurable with a simple two sample read.
- `/sys/class/hwmon/hwmon0` (acpitz) and `hwmon3` (coretemp) publish `temp*_input` only. No `power1_input` on this box.
- `/sys/class/power_supply` has `AC` only, no battery. Laptops would expose `BAT*/power_now` (microwatts) but that path is untested here.

Models and hard limits:

- Per process watts are not measurable on Linux. RAPL is package and subzone level. Intel per core MSR energy counters need the `msr` module and raw MSR reads, which is not portable and is not worth it here.
- The only honest per process number is an estimate: `package_watts * (process_cpu_machine_percent / 100)`. It must be labelled "estimated", with the package total shown separately. Do not present it as measured.
- Package watts need at least about 1 s between samples for a useful delta, and must handle the `max_energy_range_uj` wraparound (the counter wraps, it does not reset).

Implementation shape, following `System.cpu_temp` (`System.py:217-270`) and `fan_control` (`fan_control.py:1-60`):

- `System.power_watts()` reads the first `intel-rapl:*` package (skip subzones by requiring no colon after the zone number), keeps `{t, energy, max}` in a module global under a lock, returns `None` on the first call and `{"watts": float, "source": name}` after. All reads in `try/except OSError`, never raise.
- Add the reading to `System._sample_live_stats()` (`System.py:460-535`) as a top level `"power"` key so local and remote pages share one sample. The sampler already runs once a second in a daemon thread (`System.py:528-540`), which is exactly the cadence RAPL needs. `System.live_stats()` at `System.py:553` serves the cached snapshot.
- `/api/merge/stats` (`panel.py:3844-3871`) must include `power` only when the `cpu` scope is present.

### C4. Does the panel run as root

Production: yes.

- `management.py:2001-2021` builds the unit. `User=root` at `management.py:2015`, `ExecStart=... management.py --serve` at `management.py:2015`.
- `deploy.json` has no user field (db host, db port, db user, db name, host, port, base_path only).
- `System._is_root()` exists at `System.py:188-193` and is reported in `static_info` (`System.py:162`).

Consequences: kill, negative nice, RAPL, `/proc/<pid>/maps` of other users, and tcpdump all work in production. A development run as a normal user will fail with `PermissionError` or `AccessDenied`, so every new syscall path needs a clear error message rather than a 500.

### C5. Storage for priority rules and boot reapply

What exists:

- `system_settings` KV table, created by `management.py:1350-1355`, exposed as `DB.get_setting` / `DB.set_setting` (`DB.py:253-272`). It is used for the active tunnel (`cloudflare_tunnel.py:575-590`) and telegram config (`telegram_bot.py:96-110`). It is listed as an editable table at `panel.py:4878`.
- Feature tables are created at boot by `_ensure_feature_tables()` (`panel.py:2179-2195`) from the `SCHEMA` tuples of `cloudflare_tunnel`, `mail`, `identity`, `telegram_bot`, `merge_servers`. Add a new module's `SCHEMA` to that tuple list at `panel.py:2189-2191`.
- Background tasks live in `lifespan` (`panel.py:2217-2257`): `_epoch_refresh_loop` (`panel.py:191-223`) and `_merge_status_loop` (`panel.py:2197-2215`), created at `panel.py:2243-2244` and cancelled at `2246-2255`. This is the place to start and stop a priority keeper.
- No process settings are persisted anywhere today, and nothing reapplies anything to processes at boot. Runtime state lives in PostgreSQL. The only file state in the project is small secrets and config (`deploy.json`, `.env`, `.session_secret`, `.vault_key`, `.recovery`), none of which fits a list of priority rules.

Recommended schema (new module `proc_rules.py`, added to `_ensure_feature_tables`):

```sql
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
);
CREATE INDEX IF NOT EXISTS idx_proc_priority_exe ON proc_priority(match_exe);
```

Why a table and not `system_settings`: there are many rules, each needs an owner and an applied timestamp, and a JSON blob in one TEXT value cannot be queried or partially updated without a read, modify, write race.

Keeper loop: every 3 to 5 seconds, `psutil.process_iter(["pid","exe","cmdline","nice","uids"])`, match rules by `exe` (realpath, exact) and optional cmdline prefix, and call `os.setpriority(os.PRIO_PROCESS, pid, nice)` only when the current nice differs. Skip pid 0, pid 1, `os.getpid()`, and any rule that would target the panel's own process tree. Run it in a daemon thread with a lock, started from `lifespan`, so a slow pass cannot stall the event loop. Log the first application of a rule (not every pass).

"Reapplied when the program returns" is exactly this loop. It cannot catch a process that starts and exits inside one interval, which is fine for long running software.

### C6. Memory details

- `psutil.Process(pid).memory_full_info()` returns `rss`, `vms`, `shared`, `text`, `lib`, `data`, `dirty`, `uss`, `pss`, `swap` as root (verified on this host). Use `pss` as the "total memory used" headline and show `rss` and `uss` beside it.
- `/proc/<pid>/maps` is readable as root. Format: address range, perms, offset, dev, inode, pathname. No parser exists in `System.py` today.
- `/proc/<pid>/smaps_rollup` gives `Rss`, `Pss`, `Pss_Anon`, `Pss_File`, `Shared_Clean`, `Private_Dirty` and more as a single block. Verified readable.
- Existing parsers in `System.py` are `/proc/cpuinfo` (`System.py:124-130`) and `/proc/acpi/ibm/fan` (`System.py:273-284`). There is no maps or smaps parser and no `/proc/<pid>/status` parser. Both are new.
- Bound the response: cap the region list at about 400 entries, include a per path aggregate (total KB, region count) plus the raw regions, and add a `truncated` flag. The disk properties code already uses this `truncated` / `partial` idiom (`System.py:2156`, `2169-2201`).

Suggested response shape:

```json
{"pid": 123, "exe": "/usr/bin/nginx", "pss": 12345678, "rss": 23456789,
 "uss": 10000000, "swap": 0, "regions": [{"range": "...", "perms": "r-xp",
 "path": "/usr/lib/...", "kb": 128, "private_kb": 4}], "truncated": false}
```

---

## D. Network

### D1. `System.net_connections`

`System.py:1306-1399`.

- Source of sockets: `psutil.net_connections(kind="inet")` (1315). As root this sees every process. A non root run can raise `AccessDenied`, which is caught and returned as `{"error": ..., "connections": []}` (1316-1318).
- Per socket counters: `ss -tinp -H state established` via `_ss_established()` (`System.py:1215-1234`), 3 s timeout. Errors become a `rate_error` string, never an exception.
- Parser `_parse_ss_established` (`System.py:1169-1213`) reads two fields only: `bytes_sent` and `bytes_received` (regexes at `System.py:73-74`). It also captures local, peer, pid, fd.
- Matching to psutil rows is by `(pid, fd)` first, then by endpoint pair `(local, peer)` (`System.py:1351-1367`).
- Row fields (`System.py:1341-1359`): `proto` (`TCP`/`UDP`), `laddr` (`ip:port`), `lport`, `raddr`, `status`, `pid` (or `""`), `process` (name), `key` (`proto|laddr|raddr|pid|fd`), `bytes_in`, `bytes_out`, `rate_in`, `rate_out`. `fd` is used in the key but is not returned in the row.
- Byte counters are only attached for `ESTABLISHED` TCP (1361-1371). UDP and listeners keep `None` on purpose (see the docstring at 1307-1311).
- Rates: `_attach_conn_rates` (`System.py:1236-1304`) with `CONN_RATE_MIN_INTERVAL = 0.8` (`System.py:71`), `CONN_RATE_MAX_GAP = 15.0` (72) and a shared `_conn_last` cache (68-70). The first sample is `None` ("sampling..." in the UI). Two viewers inside one interval get the same cached rate.
- Ordering: listeners first, then `lport`, then `raddr` (`System.py:1376`). Limit 300.
- `established_only=True` keeps only `ESTABLISHED` `SOCK_STREAM` rows (1329-1330).
- Response is `{"connections": [...]}` plus `rate_error` when `ss` failed (1384-1390).

### D2. `renderNetDetail` and helpers

`management.js:1692-1790`. Related state at `1317-1329` (`_netOrder`, `_netRows`, `_netClosed`, `_netSeq`, `_netPaused`, `_netFilter`, `NET_CLOSED_HOLD_MS = 6000`).

- Polling: `startNetDetailPoll` (`1441-1447`) every 1000 ms, calls `renderNetDetail(true)`; `stopNetDetailPoll` (`1448-1451`) clears it and resets view state. Started by `_openServerDetail` (`management.js:1415`), stopped by `closeServerDetail` (1430).
- URL: `/api/merge/server/{id}/connections?established=1` or `/api/system/connections?established=1` (`management.js:1704-1707`).
- Default filter: `_netOnlyEstablished = true` (`management.js:1318`).
- Full rebuild only on the first render or when the view key changed (`management.js:1720-1728`). Otherwise rows are patched in place, which preserves selection and scroll.
- Row identity: `netConnKey` (1485) plus a per base sequence number from `netAssignKeys` (1492-1515), so a reused fd cannot inherit an old row. `netOrderedConnections` (1516-1524) keeps existing order and appends new sockets at the bottom.
- Tombstones: a row missing from the poll is marked closed (`dataset.closed='1'`, class `net-row-closed`) and held for `NET_CLOSED_HOLD_MS` (1740-1747), then faded (`net-row-fade`) and removed (1750-1758). Skipped while a text selection is active (`netSelectionActive`, 1679-1684).
- Row painting: `netRowState` (1526-1542) special cases `sshd-auth` and `sshd-session` in the process name, `paintNetRow` (1544-1559) rewrites only the two rate cells when the static signature is unchanged.
- Filters and controls: `netMatchesFilter` (1602), `applyNetFilter` (1608), `setNetFilter` (1624), `netSyncPauseButton` (1629), `toggleNetPause` (1647).
- Scroll anchor: `netAnchorCapture` (1655) and `netAnchorRestore` (1669) keep the row under the top edge steady while rows are added.
- Table markup and the paragraphs are built in `buildNetDetailView` (1561-1587). Columns: Proto, Local, Remote IP, In, Out, State, PID, Process (1580).

### D3. The long explanatory paragraphs to remove

Exact strings and lines:

- `management.js:1562-1564`, the `intro` string: "Showing established TCP connections only. In and Out are live per-socket rates, sampled every second. Rows keep their place; new connections are added at the bottom. Closed sockets stay in place for a few seconds, then fade out." and the "Showing all sockets..." variant. Rendered at `1576` in `div.net-intro`.
- `management.js:1577-1578`, `div.net-legend`: "Per-socket TCP counters. Loopback traffic can appear on both endpoints. On port 22: sshd-auth = connected but not authenticated, sshd-session = authenticated shell." Rendered at 1577-1578.
- `management.js:1717-1719`, the stale service warning: "The running Argus service is still the pre-update process, so it has no per-socket counters. Restart it from a separate shell, then reopen Network: sudo systemctl restart argus-management." Rendered into `#net-alerts`.
- Related inline badges: `netRowState` at `1535` and `1538` ("TCP only, NOT authenticated", "SSH authenticated session").

The status badge on `sshd-auth` is useful; move it into an info tooltip or a legend that appears on demand rather than a paragraph above the table.

`tests/test_dashboard_render.py:286-332` pins several of these exact strings (`sampled every second`, `new connections are added at the bottom`, `Closed sockets stay in place`, `pre-update process`, `sudo systemctl restart argus-management`) inside the block from `function netConnKey(` to the comment `/* A long name must not eat the extension.` It also pins `.net-intro`, `.net-legend`, `.net-warn code` and `net-alerts` in the CSS. That test must be rewritten in the same change that removes the paragraphs. It is safe to keep `#net-alerts` as a slot for real errors (ss missing, server unreachable) while removing the standing paragraphs.

### D4. What a Tap can show, and how

Already available from `ss -tinp` on this host (real sample):

- `bytes_sent`, `bytes_received` (already parsed), `bytes_retrans`, `bytes_acked`
- `rtt:<avg>/<dev>`, `rto`, `minrtt`, `rcv_rtt`
- `cwnd`, `ssthresh`, `snd_wnd`, `rcv_wnd`, `mss`, `pmtu`
- `segs_out`, `segs_in`, `data_segs_out`, `data_segs_in`, `retrans:<now>/<total>`, `dsack_dups`
- `send <bps>`, `pacing_rate`, `delivery_rate`, `busy:<ms>`, `lastsnd`, `lastrcv`, `lastack`

That is enough for a live Tap view of what a socket is doing (rate, latency, retransmits, window pressure, busy time) with no new privilege and no packets captured. Recommended implementation: a second parser `_parse_ss_detail(text)` that returns a dict keyed by `(pid, fd)` and by `(local, peer)`, merged into each `net_connections` row as `rtt_ms`, `retrans`, `cwnd`, `segs`, `delivery_bps`. Do not extend `_parse_ss_established`, because `tests/test_net_connections.py:27-47` asserts its output dict exactly, and `tests/test_net_connections.py:49-56` asserts that a socket with no byte counters is dropped.

Payload level Tap is possible but heavy:

- `tcpdump` is present at `/usr/bin/tcpdump` on this host (not installed by `management.py`, so treat it as optional). The panel runs as root, so capture works.
- A bounded capture is the only sane shape: `tcpdump -i any -nn -q -c 40 -s 256 -A 'host <ip> and port <port>'`, with a 3 s timeout, output capped and escaped, and a clear "TLS and encrypted protocols will look like binary" note.
- Risks: it exposes other users' payloads to whoever holds the grant, it costs CPU, it needs a new admin-level permission in practice, and it can be abused as a wiretap. If it ships, gate it on admin only, time box it, never stream raw pcap to the browser, and log every use with `write_log`.
- A middle option: per socket counters plus `ss` detail, no payload. This is what "live Tap" should mean by default.

### D5. Forwarding: what "stop forwarding / start forwarding" can map to

There is no per socket forwarding flag in the kernel and no per connection block in the panel. The panel does have three real forwarding mechanisms:

1. nginx reverse proxy and TCP/UDP forward (`nginx_proxy.py`).
   - Hosts are files in `/etc/nginx/sites-available` with symlinks in `/etc/nginx/sites-enabled`, or plain files in `/etc/nginx/conf.d` (`_dirs`, `nginx_proxy.py:63-71`). Stream forwards live in `/etc/nginx/stream.d` or `/etc/nginx/streams-enabled` (`_stream_dir`, 73-81).
   - `list_hosts()` already reports `enabled` by checking the symlink (`nginx_proxy.py:483-507`), and `delete_host` removes both the file and the link (619-641). `_write_and_reload` creates the link when missing (551-566).
   - So "stop forwarding" and "start forwarding" can be implemented as removing and re-creating the `sites-enabled` symlink plus `_reload()`. This is reversible, needs no schema change, and matches an existing concept in the file. It does not need a new nginx spec field.
   - API: `GET/POST/PUT/DELETE /api/config/proxy/hosts...` (`panel.py:5121-5217`), grant `net_proxy`.
   - Map a socket to a forward by matching the socket's `lport` to `forward_port` in the host spec (`nginx_proxy.normalize` at 263-299 has `forward_port`).
2. Cloudflare tunnel routes (`cloudflare_tunnel.py`).
   - `cf_route` rows map `hostname` to `local_host:local_port` (schema at `cloudflare_tunnel.py:44-54`).
   - `write_config` regenerates the ingress from the rows (`cloudflare_tunnel.py:614-636`), so pausing a route is either `remove_route` (destructive, loses the row) or a new `paused` boolean filtered in `routes()` or `render_config` (`592-611`). The latter is the reversible option and needs one `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` in `cloudflare_tunnel.SCHEMA`.
   - API: `POST /api/config/tunnel/route`, `DELETE /api/config/tunnel/route/{hostname}` (`panel.py:5728-5769`), grant `tunnel_manage`.
3. Firewall block or port close (`firewall.py`).
   - `block_ip` records in `fw_block` and pushes the rule (`firewall.py:144-164`), `unblock_ip` reverses it (166-174). Backend is ufw, iptables or nft (`firewall.py:65-83`). This host has `nft` and `iptables`, no `ufw`.
   - API: block at `POST /api/config/firewall/block` (`panel.py:5570-5595`), grant `firewall_manage`. Unblock at `POST /api/system/ssh-unblock` (`panel.py:5462-5484`), which is admin only and calls `firewall.unblock_ip`. So a network detail page can offer block to a `firewall_manage` holder, but unblocking is an admin action reached from the Security logs. Do not imply a normal staff member can undo a block from the detail view.
   - This stops new connections from a peer, not an established socket. It is not "forwarding".

Recommended mapping for the Network right-click:

- "Stop forwarding" and "Start forwarding" appear only when a proxy host or tunnel route targets this socket's local port. The action toggles that rule (symlink for nginx, `paused` flag for tunnels) and requires `net_proxy` or `tunnel_manage` respectively. If no forward matches, hide the item, do not disable it.
- "Kill" kills the owning process (needs `proc_kill`).
- "Block peer" records a firewall block for `raddr` (needs `firewall_manage`) and says plainly that established connections may continue.
- Do not offer a per socket stop. There is no kernel mechanism, and faking it with a firewall or a proxy rule would be a lie about what the button does.

### D6. Remote network detail

- `/api/merge/server/{id}/connections` (`panel.py:4265-4281`) proxies `/api/merge/connections`, which returns the same `System.net_connections` payload (`panel.py:3896-3905`), scoped to `network`. So per socket counters, and any new fields added to `net_connections`, reach the linked view for free.
- Remaining rate behaviour is computed on the remote panel with its own `_conn_last` cache, so the numbers the local panel shows are the remote panel's numbers. Good.
- `tap` at the metadata level therefore needs no new remote endpoint: extend `net_connections`.
- Forward stop/start remotely: no merge endpoints exist for proxy or tunnel. The linked detail view can only show what the local panel can do. If remote forward control is required, it needs new merge endpoints plus `net_proxy` style checks on the peer, which is a separate feature. Say so in the UI rather than showing a dead button.

---

## E. Tests and verification

### E1. How to run

- `python3 -m pytest` works here (pytest 9.1.1). `psycopg2`, `psutil` and `fastapi` are importable.
- PostgreSQL is running in this environment (`pg_isready` reports accepting connections on `/var/run/postgresql:5432`), so the whole suite can run: `python3 -m pytest -q` gives `753 passed, 2 skipped` in about 113 s at this commit.
- `tests/conftest.py:11-30` only provides `db` and `conn` fixtures. It does not create a schema. Tests that need the app use `TestClient(panel.app, client=("127.0.0.1", <port>))` themselves (for example `tests/test_dashboard_render.py:19-23`), which runs `lifespan` and creates the feature tables.
- Offline subset that needs no PostgreSQL, verified here with 289 passed in 2.6 s:

  ```
  python3 -m pytest tests/test_punctuation.py tests/test_css_tokens.py \
    tests/test_net_connections.py tests/test_file_manager.py tests/test_sensors.py \
    tests/test_grants.py tests/test_fan_control.py tests/test_nginx_proxy.py \
    tests/test_cloudflare_tunnel.py tests/test_live_stats.py tests/test_secret_files.py -q
  ```

- `tests/test_net_connections.py` is the one to extend for the Tap metadata; it monkeypatches `psutil.net_connections` and `System._ss_established` (lines 182-194, 226-237, 255-260).
- `tests/test_file_manager.py:1-10` is the model for new filesystem tests: plain functions, `tmp_path`, no TestClient.

### E2. Punctuation

`tests/test_punctuation.py`:

- Banned characters: em dash, en dash, horizontal bar (lines 20-22). Banned entities: the html named and numeric forms of em dash and en dash (line 23). Write the words, or use a colon or comma.
- `SPACED_HYPHEN` at line 26: one or more hyphens with whitespace on both sides, preceded by a letter or closing bracket, followed by a letter or opening bracket. Both the single and double hyphen forms fail, so write the sentence around the punctuation instead of illustrating it. Arithmetic in Python strings and comments is exempt only because the tokenizer separates code from string literals (`_python_spans`, lines 55-77). SQL strings are exempt (`_looks_like_sql`, 82-91).
- Files scanned (lines 37-45): `*.py`, `*.md`, `*.txt`, `*.json`, `static_mgmt/*`, `docs/**/*.md`, `tests/*.py`. New JS and CSS files in `static_mgmt` are scanned line by line as prose, minus lines containing `calc(`.
- This spec and all new JS, CSS, Python and test files must respect the rule. There is no exception list beyond `tests/test_punctuation.py` and `tests/test_dashboard_render.py`.
- `tests/test_dashboard_render.py:112-116` also asserts the rendered dashboard contains no em dash, en dash or their entities.

### E3. Tests that pin the code you are about to change

These need a deliberate update, not a workaround:

- `tests/test_grants.py:9-13`: `len(pu.PERMISSIONS) == 20`. Only if new grants are added.
- `tests/test_permission_matrix.py:17-41` and `112-117`: exact probe set per grant. Only if new grants are added. Add one safe probe per grant (an invalid pid or invalid level, so the handler reaches validation without touching a process).
- `tests/test_dashboard_render.py:286-332`: pins the Network detail paragraphs and many helper names in `management.js`. Rewrite when the net renderer moves, and keep the assertions that still matter (rate fields, poll cadence, ordering, tombstones).
- `tests/test_dashboard_render.py:457-472`: `/api/system/connections?established=1` must still reach `System.net_connections(established_only=True)`. Do not rename the endpoint or bypass the function.
- `tests/test_dashboard_render.py:334-357`: pins the file browser menu functions and `.fb-*` classes. Do not delete or rename `fbOpenMenu`, `fbShowProps`, `fbPaste`, `fbRename`, `fbDelete`, `fbCanCut`, `fbMkdir`, `_fbClip`, `browseDir`.
- `tests/test_disk_upload.py:219`: `id="fb-upload-input"` must stay in the page.
- `tests/test_disk_upload.py:235-238`: `async function browseDir(path)` must stay in `management.js`, and row order must remain `fb-size` before `fb-format`.
- `tests/test_net_connections.py:27-47`: the exact `_parse_ss_established` output. Add a separate parser rather than changing this one.
- `tests/test_css_tokens.py`: token definitions, dark counterpart, the sticky header rule (`75-83`), no hardcoded status colors in `management.js`, `[hidden]` must use `!important`.
- `tests/test_dashboard_render.py:152-160`: `management.js` and `dash.css` must keep `Cache-Control: no-cache`.

### E4. Checks with no test today

- No test checks that every `_STATIC_FILES` entry exists on disk, or that every static file is in the dict. Add one if new files are added.
- No JS syntax check, no linter, no build step. `node --check` is not part of the suite. A syntax error in a new JS file will only show in the browser console. Run `node --check static_mgmt/<file>.js` manually if node is available.
- `tests/test_css_tokens.py:199-215`: every class in `panel.py` and `management.js` with a checked prefix must have a CSS rule. New JS files are not scanned, so add the rules anyway.

---

## F. Parallel work split

### F0. Ground rules

- Phase 1 is additive only. Nobody deletes or rewrites code in `management.js`, `panel.py`, `System.py` or `dash.css` while the four agents run. Dead renderers are removed by the main agent in phase 2, together with the pinned tests.
- `panel.py` is edited by the main agent only. Agents send the main agent their route module and the exact registration snippet.
- `static_mgmt/sprite.html` is one line with every icon. Reserve it for the main agent or one owner. Reuse existing icons first (`ic-cpu`, `ic-memory-stick`, `ic-wifi`, `ic-hard-drive`, `ic-clock`, `ic-globe`, `ic-gauge`, `ic-activity`, `ic-sliders-horizontal`, `ic-arrow-left-right`, `ic-trash-2`, `ic-play`, `ic-square`, `ic-x`, `ic-info`, `ic-refresh-cw`).
- Every new file must pass the punctuation test on its own.

### F1. File ownership

Main agent, phase 0 (before agents start, so nobody is blocked):

| File | Work |
|---|---|
| `panel.py:50-65` | add `import proc_api`, `mem_api`, `net_api`, `proc_rules` |
| `panel.py:2189-2191` | add `+ proc_rules.SCHEMA` to `_ensure_feature_tables` |
| `panel.py:2243-2255` | start and cancel the `proc_rules` keeper task in `lifespan` |
| `panel.py:2272-2273` | `proc_api.install(app)`, `mem_api.install(app)`, `net_api.install(app)` |
| `panel.py:2280` | add new CSS and JS names to `_STATIC_FILES` |
| `panel.py:2026` | add `<link>` tags for `srvd_shell.css`, then the three feature sheets |
| `panel.py:2030` | add `<script>` tags in order: `srvd_shell.js`, `srvd_cpu.js`, `srvd_mem.js`, `srvd_net.js` |
| handoff note | publish the `SrvDetail` API contract from F3 to the agents. Do not add a `.md` under `static_mgmt`: it would be scanned by the punctuation test and served as a 404 |
| `proc_control.py` | shared pid validation and signal escalation, no routes |
| `proc_rules.py` | shared priority storage and keeper loop, no routes |
| `static_mgmt/srvd_shell.js` | a working skeleton of the `SrvDetail` API from F3 (graph canvas, registry, menu, drawer, toast wrappers) so the three feature agents can render and test against it. The UI agent refines it, the main agent owns the first version |
| `static_mgmt/srvd_shell.css` | minimal shell styles for the skeleton (graph box, menu, drawer). The UI agent extends it |

Agent 1, CPU:

| File | Work |
|---|---|
| `static_mgmt/srvd_cpu.js` | graph series source, process table, columns, sort, filter, right-click items, properties panel |
| `static_mgmt/srvd_cpu.css` | table, badges, priority pills, properties layout |
| `proc_api.py` | `/api/system/process/detail`, `/process/kill`, `/process/priority` (list, set, delete), remote receive and proxy routes |
| `System.py:1126-1158` only | extend `top_processes` attributes and return fields; keep existing keys |
| `tests/test_proc_control.py` | kill validation, priority level mapping, rule storage, permission checks |

Agent 2, Memory:

| File | Work |
|---|---|
| `static_mgmt/srvd_mem.js` | memory table, tree kill, maps and totals in the properties panel |
| `static_mgmt/srvd_mem.css` | memory specific table and maps styling |
| `mem_api.py` | `/api/system/process/maps`, `/api/system/process/kill-tree`, remote receive and proxy routes. The maps response returns process basics (user, exe, start, cmdline) as well, so Memory does not depend on the CPU agent's `top_processes` work |
| `tests/test_mem_maps.py` | maps parser with a fake `/proc` tree, kill tree order and safety guards |

Agent 3, Network:

| File | Work |
|---|---|
| `static_mgmt/srvd_net.js` | redesigned connection table, right-click menu wiring, per connection Tap panel, forward lookup |
| `static_mgmt/srvd_net.css` | table, badges, tap sparkline layout |
| `net_api.py` | `/api/system/connection/tap`, `/api/system/connection/forward`, `/api/system/forward/state`, `/api/system/connection/block` |
| `tap_capture.py` | optional bounded tcpdump wrapper, detect with `shutil.which` |
| `System.py:66-76`, `1169-1400` only | new `_parse_ss_detail`, extra fields in `net_connections`, `first_seen` tracking |
| `tests/test_net_connections.py` | extend for new fields, keep the existing exact assertions |
| `tests/test_dashboard_render.py:286-332` | update in phase 2 with the main agent |

Agent 4, UI and design shell:

| File | Work |
|---|---|
| `static_mgmt/srvd_shell.js` | `window.SrvDetail`: lifecycle, dispatch, graph, context menu, properties drawer, confirm and toast wrappers |
| `static_mgmt/srvd_shell.css` | header graph, table shell, menu and drawer styling, responsive rules |
| `management.js:1381-1464` only | mount, dispatch, unmount hooks (see F2) |
| `management.js:1813-1936` only | generalise the context menu so all four kinds share it, keeping the `fb*` names as wrappers |
| `management.js:2056-2125` only | generalise the properties drawer so a non file target can use it |
| `tests/test_srvdetail_shell.py` | dispatch contract, menu keyboard behaviour, no `window.confirm` |

Do not touch in any agent branch: `dash.css` (UI shell may add a small block only if a shared class is unavoidable; prefer `srvd_shell.css`), `panel_users.py`, `merge_servers.py`, `DB.py`, `management.py`, `static_mgmt/sprite.html`.

### F2. Exact hook edits in `management.js`

UI agent, three small edits, disjoint from the feature files:

1. `_openServerDetail` (`management.js:1381-1417`): after the permission check and before `loadServerDetail()` at 1412, add `if(window.SrvDetail) SrvDetail.mount(kind);`.
2. `loadServerDetail` (`1457-1464`): first line `if(window.SrvDetail&&SrvDetail.dispatch(_srvDetailKind)) return;`, keeping the existing branches as fallback.
3. `closeServerDetail` (`1429-1438`): add `if(window.SrvDetail) SrvDetail.unmount();` next to `stopNetDetailPoll()`.

Do not edit `_openServerDetail` line 1394 (title) or 1396-1398 (upload button), and do not edit `openRemoteDetail` (1376-1380).

### F3. Shared JS contract, to be implemented by the UI agent

```js
window.SrvDetail = {
  register(kind, impl),      // impl: {render(ctx), unmount()}
  dispatch(kind),            // true when a registered impl rendered the body
  mount(kind),               // create the graph canvas and start the 1s stat poll
  unmount(),                 // stop polling, close menu and drawer, clear body
  graph(series, max, colors),// thin wrapper over drawLineChart
  menu(ev, items),           // fixed menu, viewport clamped, Esc and outside click
  props(title, rows),        // app-modal drawer, rows: {label, value, mono}
  confirm(title, msg),       // uiConfirm wrapper
  toast(msg, type),          // appToast wrapper
  ctx()                      // {kind, server, remote}
};
```

Behaviour requirements for the shell:

- Shared classes the features render into: `#srv-detail-body table` and the sticky header rule already apply (`dash.css:679-699`). The shell adds `.srvd-graph`, `.srvd-graph-label`, `.srvd-toolbar`, `.srvd-table`, `.srvd-row`, `.srvd-badge`, `.srvd-muted`, `.srvd-actions`, and reuses `.fb-menu`, `.fb-menu-item`, `.fb-menu-sep`, `.app-modal-overlay`, `.app-modal`, `.fb-props-table`, `.fb-props-row`, `.fb-props-note` so the drawer and menu look identical to the disk views.
- Feature modules render only the body of their own panel. They never touch `#srv-detail-head`, `#srv-detail-title` or the upload button.

- Graph: a fixed 70 px canvas (`#srv-detail-graph`, class `srvd-graph`) at the top of `#srv-detail-body`, hidden for the `ip`, `line` and `access` kinds. Series data comes from `/api/system/stats` (`panel.py:3029-3035`) or `/api/merge/server/{id}/stats` (`panel.py:4233-4246`) on a 1 s timer while the modal is open. Keep 40 samples (`HIST_LEN`, `management.js:444`), seed from `cpuHist`, `ramHist`, `netInHist`, `netOutHist` for the local kinds when available (`management.js:445`), and repeat the first value to fill (same trick as `pushHist`, 1251-1254).
- Graph series per kind: cpu `cpu_percent`, mem `ram.percent`, net `net.rate_in` and `net.rate_out` with `max = max(in, out, 1)`, disk `disk.percent`. Colors: `--black` for percent, `--success` and `--warn` for network in and out, matching `management.js:1243-1248`.
- Menu: build it once, append to `document.body`, `position:fixed`, `z-index` at least 2800, clamp to the viewport, focus the first enabled item, close on outside click, Escape and scroll. Reuse the `.fb-menu` classes so the existing styling and tests keep working, or add `.srvd-menu` with the same rules.
- Properties: reuse `.app-modal-overlay` and `.fb-props-row` so the visual language is identical to the disk drawer.
- Remote: `ctx().server` is the linked server id or null. Every feature module builds its URL with the same ternary pattern used today (`management.js:1468-1472`, `1704-1707`), and every action shows a clear message when `ctx().server` is set but the peer has no such endpoint.

### F4. Merge points and conflict rules

Shared file with reserved regions, one owner each:

| File | Region | Owner |
|---|---|---|
| `panel.py` | everything | main agent |
| `System.py` | 1126-1158 | CPU |
| `System.py` | 66-76, 1169-1400 | Network |
| `management.js` | 1381-1464 | UI |
| `management.js` | 1813-1936, 2056-2125 | UI |
| `management.js` | 1484-1790 (old net renderer) | main agent, phase 2 removal |
| `management.js` | 1465-1483 (old proc renderer) | main agent, phase 2 removal |
| `dash.css` | no edits in phase 1 | UI only if unavoidable, single block |
| `tests/test_dashboard_render.py` | 286-332 | main agent plus Network, phase 2 |
| `tests/test_dashboard_render.py` | rest | UI owner |
| `tests/test_permission_matrix.py`, `tests/test_grants.py` | probes and count | main agent, only if grants are added |

Phase 2, after all four branches are in, main agent:

1. Remove `renderProcDetail` and `renderNetDetail` from `management.js` if the feature modules fully replace them, and update the pinned tests in the same commit.
2. Delete the duplicated menu and drawer code if the UI module replaced it, keeping the `fb*` wrappers that `tests/test_dashboard_render.py:334-357` names.
3. Update `tests/test_dashboard_render.py:286-332` for the new Network markup.
4. Add any new grants to `panel_users.PERMISSIONS`, `tests/test_grants.py` and `tests/test_permission_matrix.py` in one commit.
5. Run the offline subset, then the full suite.

### F5. Style rules for new files

- Vanilla JS, classic script, no modules, no build step, two space indent, semicolons, same naming as `management.js`.
- Escape every server string with `esc` or `escAttr` before it reaches `innerHTML`. Never build an attribute without `escAttr`.
- No `window.confirm`, `window.alert`, `window.prompt`.
- Use `api()` for fetches so a 401 redirects to login.
- CSS: use the existing tokens only, no literal status colors, add the dark theme counterpart for any new token, keep `[hidden]` working, respect `prefers-reduced-motion` (see `dash.css:649-651` and `740`).
- Python: module docstring explaining why, lazy heavy imports, no module scope `import panel`, plain functions, `SCHEMA` tuple for tables, `try/except OSError` around sysfs and `/proc` reads, degrade to `None` and a UI message instead of raising.

---

## Risks and unknowns

1. `psutil` is used everywhere but is not in `management.py:DEPENDENCIES` (`management.py:222-229`) and not in `requirements.txt`. Any new feature that depends on it inherits a latent install gap. Do not add a new third party package; use stdlib where possible and treat `psutil` as already present.
2. Per process watts cannot be measured on Linux. Only package and subzone RAPL values are real. Any per process number must be labelled as an estimate apportioned from package watts.
3. A socket has no creation timestamp in the kernel. "Connection started" can only mean "first seen by the panel". It resets when the panel restarts, and a linked panel may have a different first seen time. Say "seen since" in the UI.
4. Payload level Tap needs `tcpdump` (present on this host, not installed by the panel) and root (the panel is root). It exposes other users' traffic, costs CPU, and cannot decode TLS. Default to the metadata Tap and make packet capture admin only, time boxed, and logged.
5. Remote kill and priority need the peer to run the same release. An older peer returns 404, which `_merge_failure` maps to 502. The UI must distinguish "peer does not support this" from "peer is down".
6. The existing remote read proxies for processes and connections do not pass `grant=` (`panel.py:4248-4281`), so the local `cpumem_detail` and `net_detail` grants are only honoured by JS on those paths. New action proxies must pass `grant=`; consider fixing the two existing ones in the same change.
7. Adding grants breaks two tests by design (`tests/test_grants.py:9-13`, `tests/test_permission_matrix.py:112-117`). Budget for it, or reuse existing grants and accept that read access implies control.
8. `tests/test_dashboard_render.py:286-332` pins the Network paragraphs the user wants removed. The test and the removal must land together.
9. Killing system processes can take down the panel or the host. The deny list (pid 0, pid 1, the panel's own pid and its parent tree) is not optional, and the confirmation must name the process and the user.
10. `/proc/<pid>/maps` can be tens of thousands of lines for large processes. Cap the list and aggregate by path, or the modal will freeze.
11. nginx `conf.d` layouts have no enabled directory (`nginx_proxy.py:63-71`), so symlink based stop and start only works on the Debian layout. On `conf.d`, pausing needs a file move or an `enabled` field in the spec. Detect the layout, do not assume.
12. Cloudflare tunnel "pause" needs a schema column. There is no reversible pause today, only delete.
13. This host has no battery and no hwmon power sensor, so battery watts and `power1_input` cannot be tested here. Keep those paths optional and guarded.
14. `system_settings` is created by `management.py`, not by `_ensure_feature_tables`. A panel started without the installer may not have it. New features should create their own tables through `_ensure_feature_tables` rather than assume `system_settings` exists.
15. `top_processes` sleeps 0.25 s per call and enumerates every process. Two detail windows polling at 1 s each would be wasteful. Poll CPU and Memory detail at 2 s or slower, and only while the modal is open.
16. One static file per feature adds three more requests to the first page load. They are small and `no-cache`, and there is no bundler, so this is acceptable, but do not split further.
