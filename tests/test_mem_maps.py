"""The Memory view's /proc parsers and its kill guard.

The parser takes file contents, and the reader takes a /proc root, so a fake
tree exercises the same code the live request runs. No server, no database,
and no need to inspect a real process for the parser cases.
"""
import os
import subprocess
import sys

import pytest

import mem_api
import proc_control

FAKE_MAPS = """\
00400000-00452000 r-xp 00000000 08:02 173521 /usr/bin/demo
00651000-00652000 r--p 00051000 08:02 173521 /usr/bin/demo
00652000-00654000 rw-p 00052000 08:02 173521 /usr/bin/demo
7ffd1b7f0000-7ffd1b811000 rw-p 00000000 00:00 0 [stack]
7f8b2c000000-7f8b2c021000 rw-s 00000000 00:00 0 /dev/shm/queue
7f8b2c021000-7f8b2c031000 r-xp 00000000 08:02 999999 /usr/lib/libdemo.so.1
7f8b2c031000-7f8b2c041000 r--p 00000000 00:00 0
this line is not a mapping
7f8b2c041000-7f8b2c0 nothex 00000000 00:00 0 /broken
"""

ROLLUP = """\
Rss:               12000 kB
Pss:                8000 kB
Pss_Anon:           1000 kB
Pss_File:           7000 kB
Pss_Shmem:             0 kB
Shared_Clean:        500 kB
Shared_Dirty:        100 kB
Private_Clean:      2000 kB
Private_Dirty:      6000 kB
Swap:                300 kB
"""


def test_parse_maps_reads_each_valid_line_and_skips_the_rest():
    parsed = mem_api.parse_maps(FAKE_MAPS)
    assert parsed["region_count"] == 7
    assert len(parsed["regions"]) == 7
    assert parsed["truncated"] is False
    first = parsed["regions"][0]
    assert first["path"] == "/usr/bin/demo"
    assert first["perms"] == "r-xp"
    # 0x452000 - 0x400000 is 0x52000 bytes, which is 328 kB.
    assert first["kb"] == 328


def test_regions_are_aggregated_by_path():
    parsed = mem_api.parse_maps(FAKE_MAPS)
    demo = next(row for row in parsed["by_path"] if row["path"] == "/usr/bin/demo")
    assert demo["regions"] == 3
    assert demo["kb"] == 328 + 4 + 8
    assert demo["private_kb"] == 328 + 4 + 8
    assert parsed["path_count"] == len(parsed["by_path"])
    assert parsed["paths_truncated"] is False


def test_shared_mappings_do_not_count_as_private():
    parsed = mem_api.parse_maps(FAKE_MAPS)
    shared = next(row for row in parsed["by_path"] if row["path"] == "/dev/shm/queue")
    assert shared["kb"] == 132
    assert shared["private_kb"] == 0


def test_a_mapping_without_a_path_gets_a_readable_label():
    parsed = mem_api.parse_maps(FAKE_MAPS)
    anonymous = next(row for row in parsed["by_path"]
                     if row["path"] == mem_api.ANONYMOUS)
    assert anonymous["regions"] == 1
    assert anonymous["kb"] == 64


def test_malformed_lines_are_ignored_rather_than_guessed():
    text = "\n".join([
        "",
        "not a line at all",
        "00400000-00452000",
        "00400000-00452000 r-xp 00000000 08:02",
        "zzzz-00452000 r-xp 00000000 08:02 1 /bad",
        "00500000-00400000 r-xp 00000000 08:02 1 /backwards",
        "00400000-00401000 r-xp 00000000 08:02 1 /good",
    ])
    parsed = mem_api.parse_maps(text)
    assert parsed["region_count"] == 1
    assert parsed["regions"][0]["path"] == "/good"
    assert parsed["regions"][0]["kb"] == 4


def test_a_long_map_is_capped_but_the_totals_still_cover_everything():
    lines = []
    for index in range(500):
        start = 0x10000000 + index * 0x1000
        end = start + 0x1000
        lines.append(f"{start:x}-{end:x} rw-p 00000000 00:00 0 "
                     f"/opt/app/part{index}.bin")
    parsed = mem_api.parse_maps("\n".join(lines), max_regions=400, max_paths=50)
    assert len(parsed["regions"]) == 400
    assert parsed["region_count"] == 500
    assert parsed["truncated"] is True
    assert parsed["map_kb"] == 500 * 4
    assert parsed["path_count"] == 500
    assert len(parsed["by_path"]) == 50
    assert parsed["paths_truncated"] is True


def test_a_map_within_the_cap_is_not_flagged_as_truncated():
    parsed = mem_api.parse_maps(FAKE_MAPS, max_regions=7)
    assert parsed["truncated"] is False
    parsed = mem_api.parse_maps(FAKE_MAPS, max_regions=6)
    assert parsed["truncated"] is True


def test_smaps_rollup_totals_are_converted_to_bytes():
    totals = mem_api.parse_smaps_rollup(ROLLUP)
    assert totals["readable"] is True
    assert totals["rss"] == 12000 * 1024
    assert totals["pss"] == 8000 * 1024
    # USS is the private clean and dirty pages together.
    assert totals["uss"] == 8000 * 1024
    assert totals["private"] == 8000 * 1024
    assert totals["shared"] == 600 * 1024
    assert totals["swap"] == 300 * 1024
    assert totals["pss_anon"] == 1000 * 1024
    assert totals["pss_file"] == 7000 * 1024
    assert totals["pss_shmem"] == 0


def test_a_malformed_rollup_line_does_not_hide_the_other_values():
    totals = mem_api.parse_smaps_rollup("Pss: notanumber\nRss: 10 kB\n")
    assert totals["readable"] is True
    assert totals["pss"] is None
    assert totals["rss"] == 10 * 1024


def test_an_empty_rollup_reports_none_not_zero():
    totals = mem_api.parse_smaps_rollup("")
    assert totals["readable"] is False
    assert totals["pss"] is None
    assert totals["rss"] is None
    assert totals["swap"] is None


def test_a_fake_proc_tree_is_read_through_the_same_reader(tmp_path):
    pid_dir = tmp_path / "4321"
    pid_dir.mkdir()
    (pid_dir / "maps").write_text(FAKE_MAPS, encoding="utf-8")
    (pid_dir / "smaps_rollup").write_text(ROLLUP, encoding="utf-8")
    report = mem_api.maps_report(
        4321, proc_root=tmp_path,
        basics={"name": "demo", "user": "root", "pss": 1, "rss": 2})
    assert report["name"] == "demo"
    assert report["user"] == "root"
    # The rollup is the authority, so it replaces the psutil placeholder.
    assert report["pss"] == 8000 * 1024
    assert report["rss"] == 12000 * 1024
    assert report["uss"] == 8000 * 1024
    assert report["swap"] == 300 * 1024
    assert report["totals_source"] == "smaps_rollup"
    assert report["maps_readable"] is True
    assert report["region_count"] == 7


def test_a_missing_proc_file_degrades_to_an_empty_map(tmp_path):
    report = mem_api.maps_report(4321, proc_root=tmp_path,
                                 basics={"name": "demo", "pss": 4096})
    assert report["regions"] == []
    assert report["region_count"] == 0
    assert report["truncated"] is False
    assert report["maps_readable"] is False
    assert report["totals_source"] == "psutil"
    # The psutil value is left alone when the rollup could not be read.
    assert report["pss"] == 4096


@pytest.mark.parametrize("pid", [0, 1, -2, None, "abc", os.getpid(), os.getppid()])
def test_validate_pid_refuses_the_system_and_the_panel(pid):
    with pytest.raises(proc_control.ProcError):
        proc_control.validate_pid(pid)


def test_validate_pid_refuses_a_process_that_is_gone():
    with pytest.raises(proc_control.ProcError):
        proc_control.validate_pid(99999999)


@pytest.mark.parametrize("pid", [0, 1, os.getpid(), 99999999])
def test_process_maps_validates_before_it_reads_anything(pid, tmp_path):
    # The fake tree exists, so only the guard can refuse these.
    (tmp_path / str(pid)).mkdir()
    (tmp_path / str(pid) / "maps").write_text(FAKE_MAPS, encoding="utf-8")
    with pytest.raises(proc_control.ProcError):
        mem_api.process_maps(pid, proc_root=tmp_path)


@pytest.mark.parametrize("confirm,expected", [
    # A bare true only proves a dialog was open, not which process was meant.
    (True, False),
    (42, True),
    ("42", True),
    (43, False),
    ("nope", False),
    (None, False),
    (False, False),
])
def test_the_kill_requires_the_pid_to_be_echoed(confirm, expected):
    assert mem_api.pid_confirmed(confirm, 42) is expected


def test_a_real_child_process_can_be_read():
    if not os.path.isdir("/proc/self"):
        pytest.skip("no /proc on this host")
    child = subprocess.Popen([sys.executable, "-c",
                              "import time; time.sleep(20)"])
    try:
        report = mem_api.process_maps(child.pid)
        assert report["pid"] == child.pid
        assert report["name"]
        assert report["region_count"] >= 1
        assert report["truncated"] is False
    finally:
        child.kill()
        child.wait(timeout=10)
