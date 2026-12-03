"""The receiving side of the linked-server file actions.

The local panel checks its own grants before calling a peer. These tests cover
the other half: the token role decides whether the root-owned write path uses
the staff blocklist, and a protected name cannot be renamed into a public one.
"""
import io
import zipfile

import pytest
from fastapi.testclient import TestClient

import panel
import System


@pytest.fixture(scope="module")
def client():
    with TestClient(panel.app, client=("127.0.0.1", 51059)) as c:
        yield c


def _incoming(data):
    async def fake(request, required_scope=None, purpose="api",
                   allow_pending=False):
        assert required_scope == "disk"
        return data, None
    return fake


def test_a_staff_token_renames_through_the_staff_policy(client, monkeypatch, tmp_path):
    seen = []
    real = System.rename_path

    def spy(path, name, root=None, staff=False, trusted=False, owner=None):
        seen.append((path, name, root, staff, trusted))
        return real(path, name, root, staff, trusted, owner)

    monkeypatch.setattr(System, "rename_path", spy)
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "staff", "scopes": ["disk"]}))
    source = tmp_path / "before.txt"
    source.write_text("x", encoding="utf-8")
    r = client.post("/api/merge/rename",
                    json={"path": str(source), "name": "after.txt"})
    assert r.status_code == 200, r.text
    assert seen == [(str(source), "after.txt", None, True, False)]
    assert (tmp_path / "after.txt").exists()


def test_a_staff_token_copies_through_the_staff_policy(client, monkeypatch, tmp_path):
    seen = []
    real = System.transfer_path

    def spy(path, dest, root=None, staff=False, mode="copy", trusted=False, owner=None):
        seen.append((path, dest, root, staff, mode, trusted))
        return real(path, dest, root, staff, mode, trusted, owner)

    monkeypatch.setattr(System, "transfer_path", spy)
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "staff", "scopes": ["disk"]}))
    source = tmp_path / "file.txt"
    source.write_text("x", encoding="utf-8")
    dest = tmp_path / "dest"
    dest.mkdir()
    r = client.post("/api/merge/transfer",
                    json={"path": str(source), "dest": str(dest), "mode": "copy"})
    assert r.status_code == 200, r.text
    assert seen == [(str(source), str(dest), None, True, "copy", False)]
    assert (dest / "file.txt").exists()


def test_a_protected_file_cannot_be_renamed_over_the_link(client, monkeypatch, tmp_path):
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "staff", "scopes": ["disk"]}))
    secret = tmp_path / ".env"
    secret.write_text("TOKEN=1", encoding="utf-8")
    r = client.post("/api/merge/rename",
                    json={"path": str(secret), "name": "public.txt"})
    assert r.status_code == 403, r.text
    assert secret.exists()


def test_a_folder_archive_streams_a_zip_over_the_link(client, monkeypatch, tmp_path):
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "admin", "scopes": ["disk"]}))
    folder = tmp_path / "tree"
    folder.mkdir()
    (folder / "a.txt").write_text("hello", encoding="utf-8")
    r = client.get("/api/merge/archive", params={"path": str(folder)})
    assert r.status_code == 200, r.text
    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        assert "tree/a.txt" in zf.namelist()
        assert zf.read("tree/a.txt") == b"hello"


def test_a_protected_folder_archive_is_refused_over_the_link(client, monkeypatch, tmp_path):
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "staff", "scopes": ["disk"]}))
    secret = tmp_path / ".env"
    secret.write_text("TOKEN=1", encoding="utf-8")
    r = client.get("/api/merge/archive", params={"path": str(secret)})
    assert r.status_code == 403, r.text


def test_a_folder_can_be_deleted_over_the_link(client, monkeypatch, tmp_path):
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "admin", "scopes": ["disk"]}))
    folder = tmp_path / "tree"
    folder.mkdir()
    (folder / "a.txt").write_text("x", encoding="utf-8")
    r = client.request("DELETE", "/api/merge/delete", json={"path": str(folder)})
    assert r.status_code == 200, r.text
    assert not folder.exists()


def test_a_staff_token_deletes_through_the_staff_policy(client, monkeypatch, tmp_path):
    seen = []
    real = System.delete_file

    def spy(path, root=None, staff=False, trusted=False):
        seen.append((path, root, staff, trusted))
        return real(path, root, staff, trusted)

    monkeypatch.setattr(System, "delete_file", spy)
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "staff", "scopes": ["disk"]}))
    folder = tmp_path / "tree"
    folder.mkdir()
    r = client.request("DELETE", "/api/merge/delete", json={"path": str(folder)})
    assert r.status_code == 200, r.text
    assert seen == [(str(folder), None, True, False)]
    assert not folder.exists()


def test_a_folder_can_be_created_over_the_link(client, monkeypatch, tmp_path):
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "admin", "scopes": ["disk"]}))
    r = client.post("/api/merge/mkdir",
                    json={"path": str(tmp_path), "name": "new folder"})
    assert r.status_code == 200, r.text
    assert (tmp_path / "new folder").is_dir()


def test_an_admin_token_reads_a_protected_file_over_the_link(client, monkeypatch, tmp_path):
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "admin", "scopes": ["disk"]}))
    secret = tmp_path / ".env"
    secret.write_text("TOKEN=1", encoding="utf-8")
    r = client.get("/api/merge/download", params={"path": str(secret)})
    assert r.status_code == 200, r.text
    assert r.content == b"TOKEN=1"


def test_a_staff_token_still_cannot_read_a_protected_file_over_the_link(client, monkeypatch, tmp_path):
    monkeypatch.setattr(panel, "_merge_incoming",
                        _incoming({"role": "staff", "scopes": ["disk"]}))
    secret = tmp_path / ".env"
    secret.write_text("TOKEN=1", encoding="utf-8")
    r = client.get("/api/merge/download", params={"path": str(secret)})
    assert r.status_code == 403, r.text
