"""The file browser's write actions.

Every operation is checked twice: once in the browser and once in System.py.
These tests pin the server half, with temporary folders so a regression can
never touch a real path.
"""
import os
import zipfile

import System


def _write(path, text="x"):
    path.write_text(text, encoding="utf-8")
    return path


def test_list_dir_shows_a_folder_item_count_instead_of_a_blank_size(tmp_path):
    folder = tmp_path / "folder"
    folder.mkdir()
    _write(folder / "one.txt")
    _write(folder / "two.txt")
    info = System.list_dir(str(tmp_path))
    entry = next(e for e in info["entries"] if e["name"] == "folder")
    assert entry["is_dir"] is True
    assert entry["count"] == 2
    assert entry["size_h"] == "2 items"
    assert entry["downloadable"] is True
    assert entry["deletable"] is True


def test_rename_keeps_the_item_in_place_and_refuses_clobbering(tmp_path):
    source = _write(tmp_path / "before.txt", "hello")
    ok, reason = System.rename_path(str(source), "after.txt")
    assert ok and reason is None
    assert not source.exists()
    assert (tmp_path / "after.txt").read_text() == "hello"

    _write(tmp_path / "taken.txt")
    ok, reason = System.rename_path(str(tmp_path / "after.txt"), "taken.txt")
    assert not ok and reason == "exists"


def test_rename_refuses_bad_names_and_protected_files(tmp_path):
    source = _write(tmp_path / "note.txt")
    ok, reason = System.rename_path(str(source), "../escape.txt")
    assert not ok and reason == "bad_name"

    secret = _write(tmp_path / ".env", "TOKEN=1")
    ok, reason = System.rename_path(str(secret), "public.txt")
    assert not ok and reason == "blocked"

    ok, reason = System.rename_path(str(source), ".env.local")
    assert not ok and reason == "blocked"


def test_copy_and_move_a_file(tmp_path):
    source = _write(tmp_path / "file.txt", "payload")
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()

    ok, reason = System.transfer_path(str(source), str(first), mode="copy")
    assert ok and reason is None
    assert (first / "file.txt").read_text() == "payload"
    assert source.exists()

    ok, reason = System.transfer_path(str(source), str(second), mode="move")
    assert ok and reason is None
    assert not source.exists()
    assert (second / "file.txt").read_text() == "payload"


def test_copy_a_folder_and_refuse_copying_it_into_itself(tmp_path):
    folder = tmp_path / "tree"
    folder.mkdir()
    _write(folder / "a.txt")
    (folder / "sub").mkdir()
    _write(folder / "sub" / "b.txt")
    dest = tmp_path / "dest"
    dest.mkdir()

    ok, reason = System.transfer_path(str(folder), str(dest), mode="copy")
    assert ok and reason is None
    assert (dest / "tree" / "a.txt").read_text() == "x"
    assert (dest / "tree" / "sub" / "b.txt").read_text() == "x"

    ok, reason = System.transfer_path(str(folder), str(folder), mode="copy")
    assert not ok and reason == "into_self"


def test_copy_refuses_a_tree_with_a_symlink(tmp_path):
    folder = tmp_path / "tree"
    folder.mkdir()
    target = _write(tmp_path / "outside.txt")
    os.symlink(target, folder / "link.txt")
    dest = tmp_path / "dest"
    dest.mkdir()

    ok, reason = System.transfer_path(str(folder), str(dest), mode="copy")
    assert not ok and reason == "blocked"
    assert not (dest / "tree").exists(), "a refused copy must leave nothing behind"


def test_delete_removes_a_folder_but_not_a_symlink_or_a_secret(tmp_path):
    folder = tmp_path / "tree"
    folder.mkdir()
    _write(folder / "a.txt")
    ok, reason = System.delete_file(str(folder))
    assert ok and reason is None
    assert not folder.exists()

    target = _write(tmp_path / "keep.txt")
    link = tmp_path / "link.txt"
    os.symlink(target, link)
    ok, reason = System.delete_file(str(link))
    assert not ok and reason == "blocked"
    assert target.exists()

    secret = _write(tmp_path / ".env")
    ok, reason = System.delete_file(str(secret))
    assert not ok and reason == "blocked"
    assert secret.exists()


def test_delete_refuses_a_folder_holding_a_protected_file(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    _write(folder / "a.txt")
    _write(folder / ".env")
    ok, reason = System.delete_file(str(folder))
    assert not ok and reason == "protected_contents"
    assert (folder / "a.txt").exists()


def test_delete_refuses_an_ancestor_of_a_protected_tree(tmp_path, monkeypatch):
    guarded = tmp_path / "guarded"
    guarded.mkdir()
    monkeypatch.setattr(System, "_DELETE_DENY_PREFIXES",
                        System._real_prefixes((str(guarded),)))
    ok, reason = System.delete_file(str(tmp_path))
    assert not ok and reason == "blocked"
    assert guarded.exists()


def test_a_trailing_slash_does_not_hide_a_symlink(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    _write(target / "a.txt")
    link = tmp_path / "link"
    os.symlink(target, link)

    ok, reason = System.delete_file(str(link) + "/")
    assert not ok and reason == "blocked"
    assert (target / "a.txt").exists()

    ok, reason = System.rename_path(str(link) + "/", "renamed")
    assert not ok and reason == "blocked"

    ok, reason = System.transfer_path(str(link) + "/", str(tmp_path), mode="copy")
    assert not ok and reason == "blocked"

    assert System.build_archive(str(link) + "/")[2] == "blocked"


def test_properties_count_a_folder_recursively(tmp_path):
    folder = tmp_path / "tree"
    folder.mkdir()
    _write(folder / "a.txt", "abc")
    (folder / "sub").mkdir()
    _write(folder / "sub" / "b.txt", "abcd")

    info = System.path_properties(str(folder))
    assert info["is_dir"] is True
    assert info["files"] == 2
    assert info["dirs"] == 1
    assert info["items"] == 3
    assert info["size"] == 7
    assert info["created_h"]
    assert info["modified_h"]


def test_archive_contains_the_folder_and_skips_protected_entries(tmp_path):
    folder = tmp_path / "tree"
    folder.mkdir()
    _write(folder / "a.txt", "hello")
    _write(folder / ".env", "TOKEN=1")
    os.symlink(tmp_path / "outside.txt", folder / "link.txt")

    tmp, name, reason = System.build_archive(str(folder))
    assert reason is None and name == "tree.zip"
    try:
        with zipfile.ZipFile(tmp) as zf:
            names = zf.namelist()
            assert "tree/a.txt" in names
            assert "tree/.env" not in names
            assert "tree/link.txt" not in names
            assert ".argus-archive-note.txt" in names
            assert zf.read("tree/a.txt") == b"hello"
    finally:
        tmp.close()


def test_every_write_action_stays_inside_the_sandbox(tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    outside = _write(tmp_path / "outside.txt")
    dest = sandbox / "dest"
    dest.mkdir()

    ok, reason = System.rename_path(str(outside), "renamed.txt", root=str(sandbox))
    assert not ok and reason == "blocked"

    ok, reason = System.transfer_path(str(outside), str(dest), root=str(sandbox))
    assert not ok and reason == "blocked"

    assert System.path_properties(str(outside), root=str(sandbox))["error"] == "blocked"
    assert System.build_archive(str(outside), root=str(sandbox))[2] == "blocked"


def test_archive_refuses_an_output_past_the_cap(tmp_path, monkeypatch):
    folder = tmp_path / "tree"
    folder.mkdir()
    _write(folder / "a.txt", "hello")
    monkeypatch.setattr(System, "ARCHIVE_MAX_OUTPUT_BYTES", 10)
    tmp, name, reason = System.build_archive(str(folder))
    assert tmp is None and name is None and reason == "too_large"


def test_a_missing_path_outside_the_sandbox_is_still_blocked(tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    ghost = tmp_path / "not-there"
    assert System.path_properties(str(ghost), root=str(sandbox))["error"] == "blocked"
    assert System.build_archive(str(ghost), root=str(sandbox))[2] == "blocked"
    assert System.rename_path(str(ghost), "x", root=str(sandbox))[1] == "blocked"
    assert System.transfer_path(str(ghost), str(sandbox), root=str(sandbox))[1] == "blocked"


def test_a_trusted_listing_marks_secret_files_actionable(tmp_path):
    secret = _write(tmp_path / ".env", "TOKEN=1")
    blocked = System.list_dir(str(tmp_path))
    assert next(e for e in blocked["entries"] if e["name"] == ".env")["downloadable"] is False

    open_list = System.list_dir(str(tmp_path), trusted=True)
    entry = next(e for e in open_list["entries"] if e["name"] == ".env")
    assert entry["downloadable"] is True
    assert entry["deletable"] is True
    assert System.resolve_download(str(secret), trusted=True)[0] == str(secret)
    assert System.resolve_download(str(secret))[1] == "blocked"


def test_a_trusted_delete_can_remove_a_secret_file(tmp_path):
    secret = _write(tmp_path / ".env", "TOKEN=1")
    ok, reason = System.delete_file(str(secret), trusted=True)
    assert ok and reason is None
    assert not secret.exists()


def test_a_trusted_delete_unlinks_a_symlink_without_touching_the_target(tmp_path):
    target = _write(tmp_path / "keep.txt", "keep")
    link = tmp_path / "link.txt"
    os.symlink(target, link)
    ok, reason = System.delete_file(str(link), trusted=True)
    assert ok and reason is None
    assert not link.exists()
    assert target.read_text() == "keep"


def test_a_trusted_archive_carries_secret_files(tmp_path):
    folder = tmp_path / "tree"
    folder.mkdir()
    _write(folder / "a.txt", "hello")
    _write(folder / ".env", "TOKEN=1")
    tmp, name, reason = System.build_archive(str(folder), trusted=True)
    assert reason is None
    try:
        with zipfile.ZipFile(tmp) as zf:
            assert "tree/a.txt" in zf.namelist()
            assert "tree/.env" in zf.namelist()
    finally:
        tmp.close()


def test_mkdir_creates_one_folder_and_refuses_a_second_copy(tmp_path):
    ok, reason = System.mkdir_path(str(tmp_path), "new folder")
    assert ok and reason is None
    assert (tmp_path / "new folder").is_dir()

    ok, reason = System.mkdir_path(str(tmp_path), "new folder")
    assert not ok and reason == "exists"

    ok, reason = System.mkdir_path(str(tmp_path), "../escape")
    assert not ok and reason == "bad_name"
