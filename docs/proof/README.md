# UI and linked-server proof

Screenshots captured with Playwright against a local panel after this change.
The automated test suite confirms `1.1.0` and `1.1.0+git` are treated as the
same release, while two genuinely different releases still show the warning.

| File | What it shows |
| --- | --- |
| `server-rail-hidden.png` | Only this server is known, so the Servers rail is not rendered. |
| `server-rail-linked.png` | One linked server is present, so the rail appears. |
| `location-route-card.png` | A custom proxy location reads as a route: path, connector, destination, then its own options. |
| `confirm-dialog.png` | The panel's own confirmation dialog, not the browser's `confirm()`. |
| `remove-locally-dialog.png` | An offline peer cannot confirm cleanup; the second dialog asks before removing the link only on this panel. |

## Live two-panel check

`two_panel_check.py` starts two real panels on two databases, links them, and
approves the request. It covers the version handshake, the stale-uid repair that
used to leave "Invalid server token", the data-call repair, the manager-only
revocation rule, the manager's own link removal, the peer cleanup, and adding
the same panel again afterwards.

```text
B identity 155c111ba0cd version 1.1.0+985cba842eb9
A add result pending remote_version 1.1.0+985cba842eb9
B sees pending request from home
A retry result connected remote_version 1.1.0+985cba842eb9 version_unknown False
after stale uid, retry -> connected error= None
after stale uid, data call -> 200
B revoke attempt -> 409 This server is already managed. Only the managing panel can remove the link.
manager removed its own link -> 200
managed panel cleaned up the old request
re-add after removal -> pending
TWO-PANEL TEST PASSED
```

Run it only on a machine with local PostgreSQL and the `.env` role allowed to
create databases. It drops `argus_proof_a` and `argus_proof_b` at start and end.

```bash
ARGUS_LIVE_CHECK=1 python3 docs/proof/two_panel_check.py
```

The automated suite is `python3 -m pytest -q` (692 passed, 2 skipped at the
time of this change).
