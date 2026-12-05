# Server detail build contract

Read `docs/superpowers/specs/server-detail-system.md` first. It is the research
report with file and line evidence. This file is the build contract for the
four parallel feature agents. If the two disagree, this file wins for file
ownership and API names.

The tree is `/root/argus-management`. There is no build step: vanilla JS,
classic scripts, server rendered HTML, CSS tokens.

## What the main agent already built

Do not rebuild or rename these. Read them before coding.

### Shared Python

- `proc_control.py`: `validate_pid`, `process_info`, `kill_process(pid, tree=False)`,
  `set_priority(pid, level)`, `level_nice`, `nice_level`, `is_root`, `ProcError`.
  Kill sends SIGTERM, waits 3 seconds, then SIGKILL. It refuses pid 0, pid 1,
  the panel pid and the panel parent pid.
- `proc_rules.py`: `SCHEMA`, `list_rules`, `set_rule(match_exe, level, match_cmd="", created_by="")`,
  `delete_rule`, `rules_for_exe`, `reapply_once`, `start_keeper`, `stop_keeper`,
  `keeper_running`. Rules live in `proc_priority` and the keeper reapplies them
  every 4 seconds while the panel runs, including after boot.
- `panel.py` already imports and installs the three route modules:
  `proc_api.install(app)`, `mem_api.install(app)`, `net_api.install(app)`.
  Their current contents are empty stubs. Replace them.
- `panel.py` already adds `proc_rules.SCHEMA` to `_ensure_feature_tables`,
  starts the keeper in `lifespan` and stops it on shutdown.
- `panel.py` `_STATIC_FILES` and `_dashboard_html` already serve and load:
  `srvd_shell.css`, `srvd_cpu.css`, `srvd_mem.css`, `srvd_net.css`,
  `srvd_shell.js`, `srvd_cpu.js`, `srvd_mem.js`, `srvd_net.js`, in that order.
- `System.power_watts()` reads the RAPL package counter and returns
  `{"watts": float, "source": str}` or `None`. `System._sample_live_stats()`
  now includes a top level `"power"` key, and `/api/merge/stats` includes it
  when the `cpu` scope is held. Do not add another power sampler.

### Shared front end

`static_mgmt/srvd_shell.js` exposes `window.SrvDetail`. The contract is stable:

```js
SrvDetail.register(kind, {render(ctx), unmount(), stats(data)});
SrvDetail.dispatch(kind);       // true when a registered renderer ran
SrvDetail.mount(kind);
SrvDetail.unmount();
SrvDetail.content();            // the body element inside the graph header
SrvDetail.target();
SrvDetail.render(html);         // writes into content()
SrvDetail.empty(text);
SrvDetail.menu(event, items);   // items: {label, icon, action, disabled, danger, sep}
SrvDetail.closeMenu();
SrvDetail.props(title, rows, notes);   // rows: [label, value] or {label, value, html, mono}
SrvDetail.propsHtml(title, html, notes);
SrvDetail.closeProps();
SrvDetail.confirm(title, msg, opts);
SrvDetail.toast(msg, type);
SrvDetail.ctx();                // {kind, server, remote}
SrvDetail.server();             // linked server id or null
SrvDetail.chart();
```

Optional additions, existing defaults unchanged:

```js
SrvDetail.loading(text);               // centred loading block
SrvDetail.error(text, retry);          // error block with a retry button
SrvDetail.menuOpen();                  // true while the context menu is open
SrvDetail.propsOpen();                 // true while the drawer is open
SrvDetail.props(title, rows, notes, {sub: "subtitle"});
SrvDetail.propsHtml(title, html, notes, {sub: "subtitle"});
```

A drawer row may also be `{divider: "Section title"}` for a section break.
A value row that carries `mono` gets a copy button, and `copy: true` forces
one on a plain value.

The shell creates the graph header, polls `/api/system/stats` or
`/api/merge/server/{id}/stats` once a second, and keeps 40 samples. A feature
renderer only builds the table or list inside `SrvDetail.content()` with
`SrvDetail.render(...)`. The graph for cpu, mem, net and disk is already
handled; a feature can call `SrvDetail.chart()` after adding its own data, but
normally it does not need to.

`static_mgmt/management.js` already:
- mounts the shell after the detail permission check,
- dispatches to a registered kind before the old renderers,
- unmounts on close,
- stops the old network poll when a `net` renderer is registered,
- gives the disk browser `SrvDetail.content()` so Disk also gets the graph.

The old `renderProcDetail` and `renderNetDetail` remain as fallbacks only. Do
not delete them; the main agent removes them in phase 2.

`srvd_shell.css` classes available to all features:
`srvd-graph`, `srvd-graph-head`, `srvd-graph-title`, `srvd-graph-now`,
`srvd-graph-canvas`, `srvd-graph-note`, `srvd-content`, `srvd-toolbar`,
`srvd-toolbar-left`, `srvd-toolbar-right`, `srvd-search`, `srvd-btn` (plus
`primary`, `danger`, `[aria-pressed]`), `srvd-muted`, `srvd-mono`,
`srvd-nowrap`, `srvd-note` (plus `warn`, `err`), `srvd-badge` (plus `ok`,
`warn`, `bad`, `info`), `srvd-pill` (plus `high`, `mid`, `low`),
`srvd-section-title`, `srvd-row` (plus `menu`), `srvd-row-actions`,
`srvd-tap`, `srvd-tap-head`, `srvd-tap-title`, `srvd-tap-grid`,
`srvd-tap-cell`, `srvd-meter`, `srvd-table-wrap`, `srvd-props-modal`,
`srvd-props-sub`.

Added by the shell review and safe to use in any feature view:
`srvd-graph-key` (the series key in the graph header), `srvd-state` (a centred
loading, empty or error block, with `err` for failures), `srvd-table` (a table
that opts into row hover and selected row styling), `srvd-copy` (the small copy
button used by the drawer), `srvd-props-val` (the value column when a copy
button sits beside it), `srvd-menu` (the shared menu box, viewport capped and
scrollable). `.srvd-row` is focusable with `:focus-visible` and supports
`aria-selected="true"`.

Existing helpers from `management.js` are global and should be reused:
`esc`, `escAttr`, `$`, `api`, `getJSON`, `appToast`, `uiConfirm`, `uiAlert`,
`uiPrompt`, `fmtBytes`, `fmtRate`, `drawLineChart`, `remoteScope`,
`_srvDetailServer`, `_fbPath`, `browseDir`.

### Permissions

Two new grants are already in `panel_users.PERMISSIONS`:

- `proc_kill`: CPU, memory and network kill actions.
- `proc_priority`: set and keep process priority.

Existing grants used by this work: `cpumem_detail`, `net_detail`, `net_proxy`,
`tunnel_manage`, `firewall_manage`.

Server handlers always do, in this order:
1. `if not panel._authed(request): return panel._need_auth()`
2. `perms, denied = await panel._require(request, panel._grant("key"))`
3. validate the body and the target
4. run blocking work with `asyncio.to_thread` or `DB.run`
5. `panel.write_log(...)` with actor, ip, target and detail

A route module must not `import panel` at module scope. Do it inside the
handler, or inside a small `_p()` helper, so tests can monkeypatch and so there
is no import cycle. Example:

```python
from fastapi import APIRouter, Request

router = APIRouter()

def _p():
    import panel
    return panel

@router.get("/api/system/process/detail")
async def api_process_detail(request: Request, pid: int = 0):
    panel = _p()
    if not panel._authed(request):
        return panel._need_auth()
    _, denied = await panel._require(request, panel._grant("cpumem_detail"))
    if denied:
        return denied
    ...
```

## Linked servers

Read path proxies use `panel._merge_access`, `DB.run_net` and
`merge_servers.call_for_user`. Destructive action proxies must pass the local
grant explicitly:

```python
perms, server, scopes, err = await panel._merge_access(
    request, server_id, "cpu", grant="proc_kill")
```

Receive endpoints use `data, err = await panel._merge_incoming(request,
required_scope="cpu")`, then `payload = await panel._json_body(request)`.
The token proves the peer approved this user and scope; the calling panel
enforces `proc_kill` or `proc_priority`. Both roles are accepted for process
actions, because the peer cannot see the caller's local grant. Admin-only is a
decision for a later release, not a reason to block the feature.

Every new action proxy must turn a 404 from an older peer into a clear JSON
error such as `{"error": "That panel does not support this action yet."}`,
not into "server unreachable". `panel._merge_failure` maps other statuses.

Log every action on both panels. Use `panel.write_log("ACTION", ...)` on the
panel that performs it, and on the proxy that asked for it.

## Endpoint ownership (no two agents may add the same path)

CPU agent, in `proc_api.py`:
- `GET /api/system/process/detail?pid=`
- `POST /api/system/process/kill` body `{pid, confirm}`
- `GET /api/system/process/priority` (rules list plus current nice for a pid)
- `POST /api/system/process/priority` body `{pid, level, exe, cmd, persist}`
- `DELETE /api/system/process/priority/{rule_id}`
- `GET /api/merge/process/detail?pid=`
- `POST /api/merge/process/kill`
- `GET /api/merge/process/priority`
- `POST /api/merge/process/priority`
- `DELETE /api/merge/process/priority/{rule_id}`
- `GET /api/merge/server/{server_id}/process/detail`
- `POST /api/merge/server/{server_id}/process/kill`
- `GET /api/merge/server/{server_id}/process/priority`
- `POST /api/merge/server/{server_id}/process/priority`
- `DELETE /api/merge/server/{server_id}/process/priority/{rule_id}`

Memory agent, in `mem_api.py`:
- `GET /api/system/process/maps?pid=`
- `POST /api/system/process/kill-tree` body `{pid, confirm}`
- `GET /api/merge/process/maps`
- `POST /api/merge/process/kill-tree`
- `GET /api/merge/server/{server_id}/process/maps`
- `POST /api/merge/server/{server_id}/process/kill-tree`

Network agent, in `net_api.py`:
- `GET /api/system/connection/detail?key=`
- `GET /api/system/connection/tap?key=`
- `GET /api/system/forward/state` (which forwarding rules match which local ports)
- `POST /api/system/connection/forward` body `{kind, name, action}` where kind is `nginx` or `tunnel`, action is `stop` or `start`
- `POST /api/system/connection/kill` body `{key}`
- `POST /api/system/connection/block` body `{ip}` (optional, only if it fits)
- `GET /api/merge/connection/detail`
- `GET /api/merge/connection/tap`
- `POST /api/merge/connection/forward`
- `POST /api/merge/connection/kill`
- `GET /api/merge/server/{server_id}/connection/detail`
- `GET /api/merge/server/{server_id}/connection/tap`
- `POST /api/merge/server/{server_id}/connection/forward`
- `POST /api/merge/server/{server_id}/connection/kill`

The existing `GET /api/system/connections` and `/api/merge/connections` stay
where they are. Extend `System.net_connections` with new row fields; do not
rename existing fields or endpoints.

## File ownership

Only the owner edits a file. Do not edit `panel.py`, `panel_users.py`,
`management.py`, `DB.py`, `merge_servers.py`, `static_mgmt/dash.css`,
`static_mgmt/sprite.html`, `tests/test_grants.py`,
`tests/test_permission_matrix.py`, or another agent's files.

CPU agent:
- `proc_api.py`
- `static_mgmt/srvd_cpu.js`, `static_mgmt/srvd_cpu.css`
- `tests/test_proc_control.py`
- `System.py` only inside `top_processes` (around lines 1126 to 1158). Keep
  every existing key and add new ones. Do not touch the power sampler.

Memory agent:
- `mem_api.py`
- `static_mgmt/srvd_mem.js`, `static_mgmt/srvd_mem.css`
- `tests/test_mem_maps.py`

Network agent:
- `net_api.py`, `tap_capture.py` (optional)
- `static_mgmt/srvd_net.js`, `static_mgmt/srvd_net.css`
- `System.py` only in the network region: stats globals around lines 66 to 76,
  `_parse_ss_established`, `_attach_conn_rates`, `net_connections` (around
  lines 1169 to 1400). Add a separate `_parse_ss_detail`; do not change the
  exact output of `_parse_ss_established` that `tests/test_net_connections.py`
  pins.
- `tests/test_net_connections.py` (extend, keep existing assertions)

UI agent:
- `static_mgmt/srvd_shell.js`, `static_mgmt/srvd_shell.css`
- `management.js` only these regions: the detail mount, dispatch and unmount
  block around lines 1381 to 1464; the context menu and properties drawer
  regions around lines 1813 to 1936 and 2056 to 2125. Preserve the exact
  mount, dispatch and unmount calls, and preserve every function and class
  name that existing tests pin: `openServerDetail`, `loadServerDetail`,
  `closeServerDetail`, `refreshServerDetail`, `browseDir`, `fbOpenMenu`,
  `fbShowProps`, `fbCloseProps`, `fbPaste`, `fbRename`, `fbDelete`,
  `fbCanCut`, `fbMkdir`, `_fbClip`, `.fb-menu`, `.fb-menu-item`,
  `.fb-props-row`, `.fb-props-table`.
- `tests/test_srvdetail_shell.py`

## Feature requirements

### CPU agent

- Replace the plain process table with a clear table: process, user, CPU,
  memory, priority, PID. Sortable by CPU, memory, name, PID. A search box.
  Keep the table readable at narrow widths.
- Row context menu: Details, Kill, High priority, Normal priority, Low
  priority, Remove saved priority when one exists.
- Kill requires `proc_kill` and a confirmation that names the process, pid and
  user. Never offer it for the panel's own process or pid 1.
- Priority requires `proc_priority`. Setting a priority must both apply it now
  (`proc_control.set_priority`) and persist a rule keyed by the real
  executable path (`proc_rules.set_rule`). Show the current nice value and the
  saved rule state. A rule survives reboot because `proc_rules` keeper
  reapplies it.
- Properties drawer: name, pid, user, executable path, command line, parent
  pid, state, threads, start time, CPU share, memory share, RSS/PSS, network
  connections owned by the process, and power. Power is package watts from
  `System.power_watts()`, plus an estimate `package_watts * cpu_machine_percent / 100`
  labelled as an estimate. Never claim per-process watts are measured.
- Extend `System.top_processes` with `ppid`, `exe`, `start`, `started_h`,
  `state`, `threads`, `nice`, `rss` without removing or renaming old keys.
  Keep the existing 0.25 second sample.
- Poll the table at 2 seconds or slower while the modal is open, not 1 second.
  Stop the timer in `unmount`.

### Memory agent

- Replace the plain table with the same visual language as CPU: process,
  user, memory, CPU, PID, priority. Search and sort.
- Row context menu: Details, Kill the whole software (tree kill). Tree kill
  requires `proc_kill` and a confirmation that names the process, pid, user
  and the number of child processes. Use `proc_control.kill_process(pid,
  tree=True)`.
- Properties drawer: total memory used (PSS headline, with RSS and USS),
  swap, start time, pid, user, exe, command line, and a bounded map of memory
  regions. Read `/proc/<pid>/maps` and `/proc/<pid>/smaps_rollup` in
  `mem_api.py` (do not use private psutil APIs). Cap the response at about
  400 regions, aggregate by path, and set `truncated`. The parser must be a
  plain function that takes a fake root or file contents so it can be tested
  without a real process.
- The maps response must include process basics so the Memory view does not
  depend on the CPU agent's `top_processes` change.
- Poll at 2 seconds or slower. Stop the timer in `unmount`.

### Network agent

- Redesign the connection view for clarity. Remove these standing paragraphs
  and their CSS from the rendered view:
  "Showing established TCP connections only...", "Per-socket TCP counters...",
  "On port 22: sshd-auth...", and the stale service warning paragraph. Keep
  `#net-alerts` as a slot for real errors only.
- Use the shell toolbar and badges. Columns: protocol, local, remote, in, out,
  state, process, owner, age. Make the process name the readable anchor, not
  the rates. Keep row order stable, keep the closed row hold, keep the pause
  and established filters. Move the sshd-auth meaning into a badge or tooltip,
  not a paragraph.
- Right click a row: Details, Kill process, Stop forwarding, Start forwarding,
  Tap, and Block peer only if you implement it. Forward items appear only when
  a real nginx proxy host or Cloudflare tunnel route maps the local port.
  Stopping a forwarding rule is reversible: remove the nginx `sites-enabled`
  symlink or set the tunnel route paused. Do not claim a per-socket forward
  toggle that the kernel does not have.
- Tap: a live panel inside the network view that polls once a second for the
  selected socket and shows per-socket rates, total bytes, retransmits, RTT,
  congestion window, send and receive windows, and process. Extend
  `System.net_connections` or `_parse_ss_detail` to return these from
  `ss -tinp`. Payload capture with tcpdump is optional and must be bounded,
  admin only, time boxed, and logged. Default to the metadata Tap.
- Details drawer: protocol, local and remote endpoint, state, pid, process,
  owner, executable path, command line, start time of the process, first seen
  by the panel, bytes in and out, rates, retransmits, RTT, and which forward
  rule uses the port if any. A socket has no creation time in the kernel; say
  "seen since" for the first seen value.
- Keep `/api/system/connections` and the `established` parameter working. Add
  `first_seen` tracking in `System.net_connections` keyed by socket key, and
  new fields without removing old ones.
- Forward control needs `net_proxy` for nginx and `tunnel_manage` for
  Cloudflare. Read `nginx_proxy.py` and `cloudflare_tunnel.py`; do not
  duplicate their file operations. If a pause needs a schema column, add an
  `ALTER TABLE ... ADD COLUMN IF NOT EXISTS paused BOOLEAN NOT NULL DEFAULT FALSE`
  to the SCHEMA tuple in `cloudflare_tunnel.py`, but that file belongs to the
  main agent. Instead, request the change in your report and use
  `nginx_proxy` stop and start only for this release. Do not edit
  `cloudflare_tunnel.py`.
- The old `renderNetDetail` stays in `management.js` as a fallback. Your
  `srvd_net.js` registers `net` and replaces it.

### UI agent

- Assess the current modal and the four views, then improve the shared shell
  so the other three views inherit the improvement. Focus on: graph header
  legibility and theme, table density and column priority, toolbar layout,
  context menu keyboard behaviour, properties drawer layout, loading, empty
  and error states, mobile widths, and focus return.
- Keep the `SrvDetail` API exactly as documented. Extend it with optional
  helpers if needed, never change or remove an existing method or default.
- Add a small shared set of classes for the feature views if the shell is
  missing something, and keep the dark theme correct. Use tokens only.
- Make the properties drawer support a subtitle, a long scroll body, copyable
  values and a section divider. Do not break `fbShowProps`.
- Improve the management.js hooks only inside your regions: Escape should
  close the modal from any detail view, the graph should not flash when the
  refresh button is pressed, and the old disk view should keep working.
- Write `tests/test_srvdetail_shell.py` with static checks: the contract
  methods exist, no `window.confirm` or `window.alert` in the shell, the
  feature script tags are in order, and the graph canvas id is present.
- Do not edit feature files. Do not rename existing helpers. The feature
  agents are coding against the current contract while you work.

## Testing and verification

Do not start the panel server. Do not run the full pytest suite: the main
agent runs it after all four agents finish, to avoid parallel database test
users colliding.

Run these while you work:

```bash
python3 -m py_compile proc_api.py mem_api.py net_api.py tap_capture.py
node --check static_mgmt/srvd_cpu.js   # use the file you own
python3 -m pytest tests/test_punctuation.py tests/test_css_tokens.py -q
python3 -m pytest tests/<your test file> -q
```

Full suite for reference after integration:

```bash
python3 -m pytest -q
```

Rules that will fail the suite if ignored:
- No em dash, en dash, or spaced hyphen in prose, comments, JS or CSS. In JS
  math write `a-b` with no spaces around the minus. The punctuation test scans
  `static_mgmt/*` line by line.
- No hardcoded status colors in JS. Use `var(--danger)`, `var(--success)`,
  `var(--warn)`, `var(--info)`.
- No `window.confirm`, `window.alert`, `window.prompt`. Use
  `SrvDetail.confirm`, `uiAlert`, `uiPrompt`.
- Escape every server string with `esc` or `escAttr` before it reaches
  `innerHTML`.
- Every new token must exist in `dash.css`, with a dark theme counterpart.
  Prefer existing tokens; new CSS files are not checked by the token test, so
  an undefined token fails silently.

## Report back

Return a short report, not a wall of code:
1. Files changed and the endpoints or functions added.
2. The exact behavior of each action, including permission and confirmation.
3. What you tested and the result.
4. Anything the main agent must wire up or fix during integration, including
   tests that need updating and any remote path that an older peer cannot
   serve.
5. Any requirement you could not meet, and why. Do not pretend.

No em dashes anywhere.
