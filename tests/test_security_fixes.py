"""Regression checks for the fixes from the permission and portability audits."""
import collections
import os

import pytest
from fastapi.testclient import TestClient

import net_api
import panel
import panel_users
import System


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def test_staff_with_full_disk_and_every_grant_is_still_not_trusted():
    perms = {
        "role": "staff", "disk_scope": panel_users.DISK_FULL,
        "disk_download": True, "disk_upload": True,
        "disk_delete": True, "disk_manage": True,
    }
    assert panel._disk_trusted(perms) is False
    assert panel._disk_trusted({"role": "admin"}) is True
    assert panel._disk_trusted({"role": "staff",
                                "disk_scope": panel_users.DISK_OWN}) is True


def test_cross_origin_writes_are_refused_before_the_route():
    with TestClient(panel.app, client=("127.0.0.1", 51065)) as c:
        c.cookies.set("session", panel._create_session_token("admin"))
        bad = c.post("/api/system/process/kill", json={},
                     headers={"Origin": "https://evil.example"})
        assert bad.status_code == 403, bad.text
        good = c.post("/api/system/process/kill", json={},
                      headers={"Origin": "http://testserver"})
        assert good.status_code == 400, good.text
        absent = c.post("/api/system/process/kill", json={})
        assert absent.status_code == 400, absent.text


def test_private_and_cloudflare_peers_cannot_be_blocked():
    for raddr in ("192.168.1.5:443", "10.0.0.2:22", "127.0.0.1:80",
                  "[::1]:443", "104.16.1.1:443"):
        with pytest.raises(net_api.NetError):
            net_api._peer_ip({"raddr": raddr})
    assert net_api._peer_ip({"raddr": "8.8.8.8:443"}) == "8.8.8.8"


def test_psutil_and_requests_are_declared_dependencies():
    management = _read("management.py")
    requirements = _read("requirements.txt")
    assert '("psutil"' in management
    assert '("requests"' in management
    assert "psutil>=" in requirements
    assert "requests>=" in requirements
    assert "Python 3.9 or newer" in management


def test_merge_receive_paths_are_exempt_from_the_edge_gate():
    assert "/api/merge/fans/" in panel._MERGE_REMOTE_PREFIXES
    assert "/api/merge/process/" in panel._MERGE_REMOTE_PREFIXES
    assert "/api/merge/connection/" in panel._MERGE_REMOTE_PREFIXES
    assert "/api/merge/fans" in panel._MERGE_REMOTE_PATHS
    assert "/api/merge/process/kill-tree" in panel._MERGE_REMOTE_PATHS


def test_the_new_sections_can_trigger_a_row_menu_on_touch():
    for name in ("srvd_cpu.js", "srvd_mem.js", "srvd_net.js"):
        text = _read("static_mgmt", name)
        assert "(pointer: coarse)" in text, f"{name} has no touch path"


def test_ipv6_endpoints_are_bracketed_for_display():
    addr = collections.namedtuple("Addr", "ip port")
    assert System._fmt_endpoint(addr("127.0.0.1", 2000)) == "127.0.0.1:2000"
    assert System._fmt_endpoint(addr("::1", 443)) == "[::1]:443"
    assert System._fmt_endpoint(None) == ""
