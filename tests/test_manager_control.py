"""A manager account can drive every control this release adds.

The permission matrix proves that one grant opens only its own endpoint. This
test is the other half of the user request: an account that has been given the
whole operational set can reach CPU, memory, network, process actions and fan
control, not just read them. The requests that would do something use an empty
body or an invalid id, so the endpoint reaches its own validation instead of
touching a real process or fan.
"""
import pytest
from fastapi.testclient import TestClient

import panel
import panel_users as pu

STAFF = "pytest_manager_user"
PASSWORD = "M4nager!Pass"


@pytest.fixture(scope="module")
def client():
    with TestClient(panel.app, client=("127.0.0.1", 51062)) as c:
        yield c


def _manager_grants():
    grants = {k: True for k in pu.GRANT_KEYS if k not in pu.CHOICE_KEYS}
    grants["disk_scope"] = "full"
    grants["terminal"] = "limited"
    # The manager preset leaves these off on purpose.
    grants["db_write"] = False
    grants["telegram_manage"] = False
    return grants


def _sign_in(client):
    client.cookies.clear()
    client.cookies.set("session", panel._create_session_token(STAFF))


def _call(client, method, url, body=None):
    if method == "GET":
        return client.get(url)
    return client.request(method, url, json=body if body is not None else {})


def test_a_manager_can_reach_every_new_control(client, conn):
    pu.delete_user(conn, STAFF)
    pu.create_user(conn, STAFF, PASSWORD, _manager_grants(), "admin")
    panel._forget_user_epoch(STAFF)
    _sign_in(client)
    try:
        safe = [
            ("GET", "/api/system/processes", 200),
            ("GET", "/api/system/process/priority", 200),
            ("GET", "/api/system/process/maps?pid=1", 400),
            ("GET", "/api/system/connections", 200),
            ("GET", "/api/system/forward/state", 200),
            # Empty bodies and unknown ids reach validation, not a real target.
            ("POST", "/api/system/process/kill", 400),
            ("POST", "/api/system/process/priority", 400),
            ("POST", "/api/system/process/kill-tree", 400),
            ("POST", "/api/system/connection/kill", 400),
            ("POST", "/api/system/connection/forward", 400),
            ("POST", "/api/system/fans/not-a-fan/mode", 400),
            ("POST", "/api/system/fans/not-a-fan/restart", 400),
        ]
        for method, url, expected in safe:
            resp = _call(client, method, url)
            assert resp.status_code != 403, f"manager was refused {url}: {resp.text}"
            assert resp.status_code == expected, \
                f"{url} answered {resp.status_code}, expected {expected}: {resp.text}"

        fans = client.get("/api/system/fans")
        assert fans.status_code == 200, fans.text
        assert fans.json().get("can_control") is True

        # Preparing the kernel driver stays with the admin, even for a manager.
        prepare = client.post("/api/system/fans/prepare")
        assert prepare.status_code == 403, prepare.text
    finally:
        pu.delete_user(conn, STAFF)
        panel._forget_user_epoch(STAFF)
