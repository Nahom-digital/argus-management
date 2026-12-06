"""Installing missing packages from the panel.

The install path runs a package manager as root, so what matters here is that a
request can only ever name a component this module already knows, that the
package list comes from the module and never from the request, and that a
machine which cannot escalate says so instead of hanging on a password prompt.
"""
import pytest

import panel
import provision
from fastapi.testclient import TestClient

STAFF = "pytest_prov_user"
PASSWORD = "Pr0vision!Pass"


@pytest.fixture(scope="module")
def client():
    with TestClient(panel.app, client=("127.0.0.1", 51041)) as c:
        yield c


@pytest.fixture(scope="module", autouse=True)
def staff(db):
    import panel_users as pu
    conn = db.get_connection()
    try:
        pu.delete_user(conn, STAFF)
        pu.create_user(conn, STAFF, PASSWORD, {}, "admin")
        panel._forget_user_epoch(STAFF)
        yield
        pu.delete_user(conn, STAFF)
    finally:
        db.release_connection(conn)


def as_user(client, name):
    client.cookies.clear()
    client.cookies.set("session", panel._create_session_token(name))


# --- the registry ----------------------------------------------------------- #

def test_every_component_names_its_own_packages_and_check():
    """A component is a fixed recipe. Nothing about it is assembled at request
    time, which is what keeps a request off the command line."""
    for key, spec in provision.COMPONENTS.items():
        assert spec["packages"], f"{key} has nothing to install"
        for alternative in spec["packages"]:
            assert isinstance(alternative, tuple)
            for name in alternative:
                assert isinstance(name, str) and name
                # A package name is a package name. Anything a shell would find
                # interesting has no business in this table.
                assert all(ch.isalnum() or ch in ".-+" for ch in name), name
        assert callable(spec["check"])


def test_a_component_nobody_defined_is_not_installable():
    ok, detail = provision.ensure("rm -rf /")
    assert ok is False
    assert detail == "unknown component"


def test_missing_only_reports_components_that_are_really_absent():
    for key in provision.missing():
        assert not provision.COMPONENTS[key]["check"]()


# --- the endpoint ----------------------------------------------------------- #

def test_a_staff_account_cannot_install_anything(client):
    as_user(client, STAFF)
    assert client.post("/api/system/install", json={"component": "compose"}).status_code == 403
    assert client.get("/api/system/install").status_code == 403


def test_a_component_name_that_is_not_in_the_registry_is_refused(client):
    """The one place a string from a request meets this module. It is looked up,
    never passed through."""
    as_user(client, "admin")
    for payload in ({"component": "bash; rm -rf /"}, {"component": "postgresql"},
                    {"components": ["docker-compose-plugin"]}, {}, {"components": []}):
        r = client.post("/api/system/install", json=payload)
        assert r.status_code == 400, payload
        assert "install" in r.json()["error"]


def test_the_state_endpoint_says_what_is_missing(client):
    as_user(client, "admin")
    d = client.get("/api/system/install").json()
    assert set(d["missing"]) <= set(provision.COMPONENTS)
    assert isinstance(d["can_install"], bool)
    assert isinstance(d["busy"], bool)


def test_escalation_never_asks_for_a_password():
    """A background job has nobody to type at it, so sudo is only ever tried
    with -n. A machine that would prompt counts as one that cannot."""
    prefix = provision.escalation()
    assert prefix is None or prefix == [] or prefix == ["sudo", "-n"]


# --- what mail reports when something is missing ---------------------------- #

def test_mail_offers_to_install_rather_than_naming_a_package():
    """The old message told the operator to go and install a package. If the
    panel can do it, the status has to say so, because that is what the page
    turns into a button."""
    import mailcow
    status = mailcow.status()
    assert "needs" in status and "can_install" in status
    for problem in status["problems"]:
        assert "docker-compose-plugin" not in problem


# --- progress ---------------------------------------------------------------- #

def test_a_job_reports_steps_percentage_and_log_while_it_runs():
    """The page can only show progress if the worker leaves a trail.

    A fake component is used so this exercises the same code path as a real
    install without touching a package manager.
    """
    import time
    saved_components = dict(provision.COMPONENTS)
    saved_install = provision._install_packages

    def fake_install(packages, report=None):
        if report:
            report("Reading package lists")
            report("E: unable to locate package " + packages[0])
        return 1, "E: unable to locate package " + packages[0]

    provision.COMPONENTS["faketool"] = {
        "label": "Fake Tool",
        "why": "test",
        "packages": (("fake-package",),),
        "check": lambda: False,
        "services": (),
    }
    provision._install_packages = fake_install
    try:
        started, message = provision.install_async(["faketool"])
        assert started is True
        assert "Fake Tool" in message
        state = provision.job_state()
        for _ in range(300):
            state = provision.job_state()
            if not state["busy"]:
                break
            time.sleep(0.02)
        assert state["busy"] is False
        assert state["ok"] is False
        assert [s["label"] for s in state["steps"]][:2] == [
            "Check Fake Tool", "Install Fake Tool"]
        assert any(s["state"] == "failed" for s in state["steps"])
        assert 0 <= state["percent"] <= 100
        assert any("Reading package lists" in line for line in state["log"])
    finally:
        provision._install_packages = saved_install
        provision.COMPONENTS.clear()
        provision.COMPONENTS.update(saved_components)


def test_a_step_that_is_not_needed_is_skipped_not_left_pending():
    """A percentage that never reaches the end reads as a hung job."""
    progress = provision.Progress(["Check Docker", "Install Docker", "Start Docker"])
    progress.mark("Check Docker", "done")
    progress.mark("Install Docker", "skipped")
    progress.mark("Start Docker", "done")
    progress.finish()
    state = progress.state()
    assert state["percent"] == 100
    assert [s["state"] for s in state["steps"]] == ["done", "skipped", "done"]


def test_the_mailcow_job_has_the_same_progress_shape():
    import mailcow
    state = mailcow.job_state()
    for key in ("steps", "percent", "log", "step"):
        assert key in state


def test_mailcow_picks_a_port_that_is_free_and_never_the_same_one_twice():
    import socket
    import mailcow
    http, https = mailcow.ports()
    assert isinstance(http, int) and isinstance(https, int)
    assert http != https
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    taken = sock.getsockname()[1]
    try:
        assert mailcow._first_free(taken) != taken
    finally:
        sock.close()
