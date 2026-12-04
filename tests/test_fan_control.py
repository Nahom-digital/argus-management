"""Fan discovery and control against fake hwmon and ThinkPad trees.

These tests never touch the real /sys or /proc. Every path is injected the
same way System.fan_speeds() does it, so the write path is exercised end to
end: discovery, the write, the read-back, and the mode restore after a kick.
"""
import pytest

import fan_control as fc


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(str(text))


def _chip(hwmon, index, name, files):
    root = hwmon / f"hwmon{index}"
    _write(root / "name", name)
    for entry, value in files.items():
        _write(root / entry, value)
    return root


def _thinkpad_param(tmp_path, enabled=True):
    path = tmp_path / "fan_control"
    _write(path, "Y" if enabled else "N")
    return path


def _paths(tmp_path, hwmon):
    return {
        "hwmon": str(hwmon),
        "thinkpad": str(tmp_path / "ibm-fan"),
        "param": str(tmp_path / "fan_control"),
    }


def test_discovers_every_fan_and_keeps_controlless_ones_read_only(tmp_path):
    hwmon = tmp_path / "hwmon"
    _chip(hwmon, 0, "thinkpad", {
        "fan1_input": 0, "fan1_max": 6000, "pwm1": 128, "pwm1_enable": 2,
        "fan2_input": 4500,
        "fan3_input": 3000, "pwm3": 64, "pwm3_enable": 1,
    })
    _thinkpad_param(tmp_path, True)
    got = fc.fans(**_paths(tmp_path, hwmon))

    assert got["driver"]["name"] == "thinkpad_acpi"
    assert got["driver"]["control_enabled"] is True
    by_id = {f["id"]: f for f in got["fans"]}
    assert set(by_id) == {"hwmon0.fan1", "hwmon0.fan2", "hwmon0.fan3"}

    assert by_id["hwmon0.fan1"]["mode"] == "auto"
    assert by_id["hwmon0.fan1"]["duty"] == 50
    assert by_id["hwmon0.fan1"]["controllable"] is True
    assert by_id["hwmon0.fan1"]["stalled"] is True
    assert by_id["hwmon0.fan1"]["label"] == "thinkpad fan 1"

    assert by_id["hwmon0.fan2"]["controllable"] is False
    assert by_id["hwmon0.fan2"]["rpm"] == 4500
    assert by_id["hwmon0.fan2"]["label"] == "thinkpad fan 2"

    assert by_id["hwmon0.fan3"]["mode"] == "manual"
    assert by_id["hwmon0.fan3"]["duty"] == 25
    for fan in got["fans"]:
        assert not any(key.startswith("_") for key in fan)


def test_manual_and_auto_mode_write_and_verify(tmp_path):
    hwmon = tmp_path / "hwmon"
    root = _chip(hwmon, 0, "nct6775", {
        "fan1_input": 1100, "pwm1": 128, "pwm1_enable": 2,
    })
    paths = _paths(tmp_path, hwmon)

    fan = fc.set_mode("hwmon0.fan1", "manual", 60, **paths)
    assert fan["mode"] == "manual"
    assert fan["duty"] == 60
    assert (root / "pwm1_enable").read_text() == "1"
    assert (root / "pwm1").read_text() == "153"

    fan = fc.set_mode("hwmon0.fan1", "auto", **paths)
    assert fan["mode"] == "auto"
    assert (root / "pwm1_enable").read_text() == "2"


def test_manual_duty_has_a_safe_floor_and_a_ceiling(tmp_path):
    hwmon = tmp_path / "hwmon"
    root = _chip(hwmon, 0, "nct6775", {
        "fan1_input": 1100, "pwm1": 128, "pwm1_enable": 2,
    })
    paths = _paths(tmp_path, hwmon)

    with pytest.raises(fc.FanError, match="lowest safe"):
        fc.set_mode("hwmon0.fan1", "manual", 5, **paths)

    fan = fc.set_mode("hwmon0.fan1", "manual", 150, **paths)
    assert fan["duty"] == 100
    assert (root / "pwm1").read_text() == "255"


def test_unknown_fan_and_bad_mode_are_refused(tmp_path):
    hwmon = tmp_path / "hwmon"
    _chip(hwmon, 0, "nct6775", {
        "fan1_input": 1100, "pwm1": 128, "pwm1_enable": 2,
    })
    paths = _paths(tmp_path, hwmon)
    with pytest.raises(fc.FanError, match="no longer present"):
        fc.set_mode("hwmon9.fan1", "auto", **paths)
    with pytest.raises(fc.FanError, match="auto or manual"):
        fc.set_mode("hwmon0.fan1", "turbo", **paths)


def test_restart_kicks_full_speed_then_restores_manual(tmp_path):
    hwmon = tmp_path / "hwmon"
    root = _chip(hwmon, 0, "nct6775", {
        "fan1_input": 900, "pwm1": 128, "pwm1_enable": 2,
    })
    paths = _paths(tmp_path, hwmon)
    fc.set_mode("hwmon0.fan1", "manual", 40, **paths)
    assert (root / "pwm1").read_text() == "102"

    seen = []

    def fake_sleep(seconds):
        seen.append((root / "pwm1_enable").read_text())

    result = fc.restart("hwmon0.fan1", sleep=fake_sleep, **paths)
    assert seen[0] == "0"
    assert seen[-1] == "1"
    assert result["ok"] is True
    assert result["rpm_before"] == 900
    assert result["rpm_after"] == 900
    assert result["spinning"] is True
    assert (root / "pwm1_enable").read_text() == "1"
    assert (root / "pwm1").read_text() == "102"


def test_restart_restores_auto_when_the_fan_was_automatic(tmp_path):
    hwmon = tmp_path / "hwmon"
    root = _chip(hwmon, 0, "nct6775", {
        "fan1_input": 900, "pwm1": 128, "pwm1_enable": 2,
    })
    paths = _paths(tmp_path, hwmon)
    fc.restart("hwmon0.fan1", sleep=lambda seconds: None, **paths)
    assert (root / "pwm1_enable").read_text() == "2"


def test_a_faulty_tachometer_is_not_a_speed(tmp_path):
    hwmon = tmp_path / "hwmon"
    _chip(hwmon, 0, "thinkpad", {
        "fan1_input": fc.FAN_NOT_REPORTED, "pwm1": 128, "pwm1_enable": 2,
    })
    _thinkpad_param(tmp_path, True)
    fan = fc.fans(**_paths(tmp_path, hwmon))["fans"][0]
    assert fan["rpm"] is None
    assert fan["fault"] is True
    assert fan["stalled"] is False
    assert "sensor" in fan["error"].lower()


def test_thinkpad_tach_without_pwm_falls_back_to_proc_control(tmp_path, monkeypatch):
    hwmon = tmp_path / "hwmon"
    _chip(hwmon, 0, "thinkpad", {"fan1_input": 3600})
    ibm = tmp_path / "ibm-fan"
    _write(ibm, "status:\t\tenabled\nspeed:\t\t3600\nlevel:\t\tauto\n")
    _thinkpad_param(tmp_path, True)
    _fake_proc(monkeypatch, ibm)
    paths = _paths(tmp_path, hwmon)
    got = fc.fans(**paths)
    assert len(got["fans"]) == 1
    assert got["fans"][0]["id"] == "thinkpad.fan1"
    assert got["fans"][0]["controllable"] is True
    fan = fc.set_mode("thinkpad.fan1", "manual", 60, **paths)
    assert fan["mode"] == "manual"


def test_a_failed_pwm_write_returns_the_fan_to_auto(tmp_path, monkeypatch):
    hwmon = tmp_path / "hwmon"
    root = _chip(hwmon, 0, "nct6775", {
        "fan1_input": 1100, "pwm1": 128, "pwm1_enable": 2,
    })
    paths = _paths(tmp_path, hwmon)
    real_write = fc._write

    def reject_pwm(path, value):
        if path.endswith("pwm1"):
            raise fc.FanError("The fan driver rejected the setting.")
        return real_write(path, value)

    monkeypatch.setattr(fc, "_write", reject_pwm)
    with pytest.raises(fc.FanError, match="rejected"):
        fc.set_mode("hwmon0.fan1", "manual", 60, **paths)
    assert (root / "pwm1_enable").read_text() == "2"


def test_restart_restores_a_full_speed_fan_to_full_speed(tmp_path):
    hwmon = tmp_path / "hwmon"
    root = _chip(hwmon, 0, "nct6775", {
        "fan1_input": 5000, "pwm1": 255, "pwm1_enable": 0,
    })
    paths = _paths(tmp_path, hwmon)
    fc.restart("hwmon0.fan1", sleep=lambda seconds: None, **paths)
    assert (root / "pwm1_enable").read_text() == "0"


def test_restart_lifts_a_sub_minimum_duty_to_the_floor(tmp_path):
    hwmon = tmp_path / "hwmon"
    root = _chip(hwmon, 0, "nct6775", {
        "fan1_input": 900, "pwm1": 12, "pwm1_enable": 1,
    })
    paths = _paths(tmp_path, hwmon)
    result = fc.restart("hwmon0.fan1", sleep=lambda seconds: None, **paths)
    assert result["ok"] is True
    assert (root / "pwm1_enable").read_text() == "1"
    assert (root / "pwm1").read_text() == "51"


def test_a_pwm_only_fan_is_manual_and_still_controllable(tmp_path):
    hwmon = tmp_path / "hwmon"
    root = _chip(hwmon, 0, "nct6775", {"fan1_input": 1200, "pwm1": 128})
    paths = _paths(tmp_path, hwmon)
    fan = fc.fans(**paths)["fans"][0]
    assert fan["mode"] == "manual"
    assert fan["controllable"] is True
    got = fc.set_mode("hwmon0.fan1", "manual", 50, **paths)
    assert got["mode"] == "manual"
    assert (root / "pwm1").read_text() == "128"
    with pytest.raises(fc.FanError, match="no automatic mode"):
        fc.set_mode("hwmon0.fan1", "auto", **paths)


def test_other_chips_stay_controllable_when_thinkpad_control_is_off(tmp_path):
    hwmon = tmp_path / "hwmon"
    _chip(hwmon, 0, "thinkpad", {
        "fan1_input": 3600, "pwm1": 255, "pwm1_enable": 2,
    })
    _chip(hwmon, 1, "amdgpu", {
        "fan1_input": 900, "pwm1": 128, "pwm1_enable": 2,
    })
    _thinkpad_param(tmp_path, False)
    got = fc.fans(**_paths(tmp_path, hwmon))
    by_chip = {f["chip"]: f for f in got["fans"]}
    assert by_chip["thinkpad"]["controllable"] is False
    assert by_chip["amdgpu"]["controllable"] is True


def test_thinkpad_driver_without_fan_control_reports_why(tmp_path):
    hwmon = tmp_path / "hwmon"
    _chip(hwmon, 0, "thinkpad", {
        "fan1_input": 3600, "pwm1": 255, "pwm1_enable": 2,
    })
    _thinkpad_param(tmp_path, False)
    got = fc.fans(**_paths(tmp_path, hwmon))
    assert got["driver"]["control_enabled"] is False
    assert got["driver"]["fixable"] is True
    fan = got["fans"][0]
    assert fan["controllable"] is False
    assert "fan control" in fan["error"].lower()
    with pytest.raises(fc.FanError, match="fan control"):
        fc.set_mode("hwmon0.fan1", "manual", 60, **_paths(tmp_path, hwmon))


def _fake_proc(monkeypatch, ibm):
    """Emulate /proc/acpi/ibm/fan: a written command updates the status line."""
    def write(command, path):
        assert path == str(ibm)
        level = command.split(" ", 1)[1]
        lines = []
        for line in ibm.read_text().splitlines():
            if line.startswith("level:"):
                line = "level:\t\t" + level
            lines.append(line)
        ibm.write_text("\n".join(lines) + "\n")
    monkeypatch.setattr(fc, "_proc_write", write)


def test_proc_only_thinkpad_can_be_controlled_by_level(tmp_path, monkeypatch):
    hwmon = tmp_path / "hwmon"
    hwmon.mkdir()
    ibm = tmp_path / "ibm-fan"
    _write(ibm, "status:\t\tenabled\nspeed:\t\t3621\nlevel:\t\tauto\n")
    _thinkpad_param(tmp_path, True)
    _fake_proc(monkeypatch, ibm)
    paths = _paths(tmp_path, hwmon)
    got = fc.fans(**paths)
    assert len(got["fans"]) == 1
    assert got["fans"][0]["id"] == "thinkpad.fan1"
    assert got["fans"][0]["mode"] == "auto"

    fan = fc.set_mode("thinkpad.fan1", "manual", 60, **paths)
    assert fan["mode"] == "manual"
    assert "level:\t\t4" in ibm.read_text()

    fan = fc.set_mode("thinkpad.fan1", "auto", **paths)
    assert fan["mode"] == "auto"
    assert "level:\t\tauto" in ibm.read_text()


def test_proc_restart_uses_full_speed_and_restores_auto(tmp_path, monkeypatch):
    hwmon = tmp_path / "hwmon"
    hwmon.mkdir()
    ibm = tmp_path / "ibm-fan"
    _write(ibm, "status:\t\tenabled\nspeed:\t\t0\nlevel:\t\tauto\n")
    _thinkpad_param(tmp_path, True)
    _fake_proc(monkeypatch, ibm)
    paths = _paths(tmp_path, hwmon)
    seen = []

    def fake_sleep(seconds):
        seen.append(ibm.read_text())

    result = fc.restart("thinkpad.fan1", sleep=fake_sleep, **paths)
    assert "level:\t\tfull-speed" in seen[0]
    assert "level:\t\tauto" in seen[-1]
    assert result["ok"] is True


def test_prepare_writes_the_modprobe_option_and_reloads(tmp_path, monkeypatch):
    param = _thinkpad_param(tmp_path, False)
    conf = tmp_path / "argus-fancontrol.conf"
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        if args[-1] == "thinkpad_acpi":
            param.write_text("Y")
        return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(fc.shutil, "which", lambda name: "/sbin/modprobe")
    monkeypatch.setattr(fc.subprocess, "run", fake_run)
    result = fc.prepare_thinkpad(conf=str(conf), param=str(param))

    assert result["ok"] is True
    assert "fan_control=1" in conf.read_text()
    assert calls == [["/sbin/modprobe", "-r", "thinkpad_acpi"],
                     ["/sbin/modprobe", "thinkpad_acpi"]]


def test_prepare_keeps_the_boot_option_when_reload_fails(tmp_path, monkeypatch):
    param = _thinkpad_param(tmp_path, False)
    conf = tmp_path / "argus-fancontrol.conf"

    def fake_run(args, **kwargs):
        if "-r" in args:
            return type("P", (), {"returncode": 1, "stdout": "",
                                  "stderr": "Module thinkpad_acpi is in use"})()

    monkeypatch.setattr(fc.shutil, "which", lambda name: "/sbin/modprobe")
    monkeypatch.setattr(fc.subprocess, "run", fake_run)
    result = fc.prepare_thinkpad(conf=str(conf), param=str(param))

    assert result["ok"] is False
    assert "next boot" in result["message"]
    assert "fan_control=1" in conf.read_text()
