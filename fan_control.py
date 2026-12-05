"""Fan speed control through hwmon sysfs, with a ThinkPad ACPI fallback.

Reading is harmless and works without extra setup. Writing fan speed is a
privileged operation: the panel runs as root, and on ThinkPads the driver must
also be loaded with thinkpad_acpi.fan_control=1. The helpers here discover
every fan the machine publishes, report its mode, and change one fan at a time.

Safety rules kept deliberately narrow:
  * Manual duty never goes below 20%. A fan that is stopped on a laptop can
    overheat the CPU, and a worn fan may not spin up again from a standstill.
  * A restart is a short full-speed kick, then the previous mode is restored.
  * Mode changes are read back, so a driver that silently refuses a switch is
    reported as an error instead of pretending it worked.
"""

import os
import re
import shutil
import subprocess
import threading
import time

HWMON = "/sys/class/hwmon"
THINKPAD_FAN = "/proc/acpi/ibm/fan"
THINKPAD_PARAM = "/sys/module/thinkpad_acpi/parameters/fan_control"
THINKPAD_WATCHDOG = "/sys/bus/platform/drivers/thinkpad_hwmon/fan_watchdog"
THINKPAD_CONF = "/etc/modprobe.d/argus-fancontrol.conf"

MIN_DUTY = 20
MAX_DUTY = 100
KICK_SECONDS = 1.4
FAN_NOT_REPORTED = 0xFFFF

_mode_lock = threading.Lock()
_manual = {}                 # id -> {"path", "value", "enable"} for the watchdog
_keeper = {"thread": None}


class FanError(Exception):
    """A fan operation that cannot be completed, with a message for the UI."""


def _read(path, default=""):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return default


def _read_int(path):
    try:
        return int(_read(path))
    except (TypeError, ValueError):
        return None


def _write(path, value):
    try:
        with open(path, "w") as f:
            f.write(str(value))
    except PermissionError:
        raise FanError(
            "The kernel refused the write. The panel needs root, and ThinkPads "
            "also need the thinkpad_acpi fan_control option enabled."
        )
    except OSError as e:
        raise FanError(f"The fan driver rejected the setting: {e.strerror or e}")


def _thinkpad_present(hwmon=HWMON, thinkpad=THINKPAD_FAN):
    if os.path.exists(thinkpad):
        return True
    try:
        names = os.listdir(hwmon)
    except OSError:
        return False
    for chip in names:
        if _read(os.path.join(hwmon, chip, "name")).lower() == "thinkpad":
            return True
    return False


def thinkpad_control_enabled(param=THINKPAD_PARAM):
    """True/False for thinkpad_acpi fan control, or None when no ThinkPad."""
    if not os.path.exists(param):
        return None
    value = _read(param).lower()
    if value in ("y", "1", "true", "yes", "on"):
        return True
    if value in ("n", "0", "false", "no", "off"):
        return False
    return None


def driver_status(hwmon=HWMON, thinkpad=THINKPAD_FAN, param=THINKPAD_PARAM):
    """What controls fans on this machine, and whether it can be used now."""
    if not _thinkpad_present(hwmon, thinkpad):
        return {"name": "hwmon", "control_enabled": True,
                "reason": "", "fixable": False}
    enabled = thinkpad_control_enabled(param)
    if enabled:
        return {"name": "thinkpad_acpi", "control_enabled": True,
                "reason": "", "fixable": False}
    return {
        "name": "thinkpad_acpi",
        "control_enabled": False,
        "reason": ("The thinkpad_acpi driver was loaded without fan control. "
                   "Enable it, then the fans can be controlled here."),
        "fixable": enabled is False,
    }


def _duty_from_pwm(pwm, pwm_max=255):
    if pwm is None or pwm_max is None or pwm_max <= 0:
        return None
    return max(0, min(100, round(100.0 * pwm / pwm_max)))


def _mode_from_enable(enable):
    if enable == 2:
        return "auto"
    if enable == 1:
        return "manual"
    if enable == 0:
        return "full"
    return "unknown"


def _proc_state(thinkpad=THINKPAD_FAN):
    """status/speed/level from /proc/acpi/ibm/fan, or an empty dict."""
    state = {}
    for line in _read(thinkpad).splitlines():
        key, _, value = line.partition(":")
        if key.strip():
            state[key.strip().lower()] = value.strip()
    return state


def _thinkpad_proc_mode(state):
    level = str(state.get("level", "")).lower()
    if level == "auto":
        return "auto"
    if level.isdigit():
        return "manual"
    if level in ("full-speed", "disengaged"):
        return "full"
    return "unknown"


def _proc_duty(state):
    level = str(state.get("level", ""))
    if level.isdigit():
        return _duty_from_pwm(int(level), 7)
    return None


def _fan_entry(chip_id, chip_name, stem, root, control_enabled, reason):
    is_thinkpad = (chip_name or "").lower() == "thinkpad"
    chip_enabled = control_enabled if is_thinkpad else True
    chip_reason = reason if is_thinkpad and not control_enabled else ""
    rpm_path = os.path.join(root, stem + "_input")
    pwm_path = os.path.join(root, "pwm" + stem[len("fan"):])
    enable_path = pwm_path + "_enable"
    label = _read(os.path.join(root, stem + "_label")) or chip_name or "fan"
    rpm = _read_int(rpm_path)
    fault = rpm == FAN_NOT_REPORTED
    if fault:
        rpm = None
    max_rpm = _read_int(os.path.join(root, stem + "_max"))
    pwm = _read_int(pwm_path)
    enable = _read_int(enable_path)
    has_pwm = os.path.exists(pwm_path)
    has_enable = os.path.exists(enable_path)
    controllable = has_pwm and chip_enabled
    percent = None
    if rpm is not None and max_rpm and max_rpm > 0:
        percent = min(100, round(100.0 * rpm / max_rpm))
    error = chip_reason if has_pwm and not chip_enabled else ""
    if fault:
        error = "The fan sensor reports no speed. Restart the fan, then check it."
    return {
        "id": f"{chip_id}.{stem}",
        "label": label,
        "chip": chip_name,
        "rpm": rpm,
        "rpm_max": max_rpm,
        "percent": percent,
        # A pwm file without an enable file has no automatic mode: writing pwm
        # puts the fan under manual control, so report it that way.
        "mode": (_mode_from_enable(enable) if has_enable else
                 ("manual" if has_pwm else "unknown")),
        "duty": _duty_from_pwm(pwm) if has_pwm else None,
        "controllable": controllable,
        "stalled": rpm == 0,
        "fault": fault,
        "error": error,
        "_pwm": pwm_path if has_pwm else "",
        "_enable": enable_path if has_enable else "",
        "_proc": False,
    }


def _thinkpad_proc_entry(state, control_enabled, reason, thinkpad=THINKPAD_FAN):
    try:
        rpm = int(str(state.get("speed", "")))
    except ValueError:
        rpm = None
    if rpm == FAN_NOT_REPORTED:
        rpm = None
    mode = _thinkpad_proc_mode(state)
    return {
        "id": "thinkpad.fan1",
        "label": "thinkpad",
        "chip": "thinkpad",
        "rpm": rpm,
        "rpm_max": None,
        "percent": None,
        "mode": mode,
        "duty": _proc_duty(state),
        "controllable": control_enabled,
        "stalled": rpm == 0,
        "fault": rpm is None and str(state.get("speed", "")) == str(FAN_NOT_REPORTED),
        "error": "" if control_enabled else reason,
        "_pwm": "",
        "_enable": "",
        "_proc": thinkpad,
    }


def _discover(hwmon=HWMON, thinkpad=THINKPAD_FAN, param=THINKPAD_PARAM):
    """Every fan this machine publishes, with the fields the panel needs.

    hwmon wins because it carries the control interface. A controller without
    a tachometer is still listed so it can be set, and a tachometer without a
    controller is listed read-only. The ThinkPad /proc interface is the last
    resort for models whose driver exposes no hwmon fan attributes, or only a
    tachometer there.
    """
    status = driver_status(hwmon, thinkpad, param)
    enabled = status["control_enabled"]
    reason = status["reason"]
    out = []
    proc_present = os.path.exists(thinkpad)
    try:
        chips = sorted(os.listdir(hwmon))
    except OSError:
        chips = []
    for chip_id in chips:
        root = os.path.join(hwmon, chip_id)
        chip_name = _read(os.path.join(root, "name")) or chip_id
        try:
            entries = sorted(os.listdir(root))
        except OSError:
            continue
        stems = set()
        for entry in entries:
            m = re.fullmatch(r"(fan\d+)_input", entry)
            if m:
                stems.add(m.group(1))
            m = re.fullmatch(r"(pwm\d+)", entry)
            if m:
                stems.add("fan" + m.group(1)[len("pwm"):])
        # Some ThinkPads publish a tachometer in hwmon but leave the speed
        # control on /proc. Do not list that tach twice: the /proc entry below
        # is the one that can actually be set.
        has_pwm = any(re.fullmatch(r"pwm\d+", e) for e in entries)
        if proc_present and chip_name.lower() == "thinkpad" and not has_pwm:
            continue
        for stem in sorted(stems):
            entry = _fan_entry(chip_id, chip_name, stem, root, enabled, reason)
            if len(stems) > 1 and entry["label"] == chip_name:
                entry["label"] = f"{chip_name} fan {stem[len('fan'):]}"
            out.append(entry)
    thinkpad_pwm = any((f["chip"] or "").lower() == "thinkpad" and f["_pwm"]
                       for f in out)
    if proc_present and not thinkpad_pwm:
        out.append(_thinkpad_proc_entry(_proc_state(thinkpad), enabled, reason,
                                        thinkpad))
    return out, status


def _public(fan):
    return {k: v for k, v in fan.items() if not k.startswith("_")}


def fans(hwmon=HWMON, thinkpad=THINKPAD_FAN, param=THINKPAD_PARAM):
    """Public fan list and driver status. Private sysfs paths stay internal."""
    entries, status = _discover(hwmon, thinkpad, param)
    return {"fans": [_public(fan) for fan in entries], "driver": status}


def _find(fan_id, hwmon=HWMON, thinkpad=THINKPAD_FAN, param=THINKPAD_PARAM):
    entries, status = _discover(hwmon, thinkpad, param)
    for fan in entries:
        if fan["id"] == fan_id:
            return fan, status
    raise FanError("That fan is no longer present on this machine.")


def _clamp_duty(duty):
    try:
        duty = int(round(float(duty)))
    except (TypeError, ValueError):
        raise FanError("Fan speed must be a number between 20 and 100.")
    if duty < MIN_DUTY:
        raise FanError(f"The lowest safe fan speed is {MIN_DUTY}%.")
    return min(MAX_DUTY, duty)


def _proc_write(command, path):
    _write(path, command)


def _apply_manual(fan, duty):
    if fan["_proc"]:
        level = max(1, min(7, round(duty * 7 / 100.0)))
        _proc_write(f"level {level}", fan["_proc"])
        return
    if fan["_enable"]:
        _write(fan["_enable"], 1)
    try:
        _write(fan["_pwm"], round(duty * 255 / 100.0))
    except FanError:
        # Manual mode was already enabled. Put the fan back under the driver
        # before reporting the failure, so it is never left at a stale duty.
        if fan["_enable"]:
            try:
                _write(fan["_enable"], 2)
            except FanError:
                pass
        raise


def _apply_auto(fan):
    if fan["_proc"]:
        _proc_write("level auto", fan["_proc"])
        return
    if not fan["_enable"]:
        raise FanError("This fan has no automatic mode switch.")
    _write(fan["_enable"], 2)


def _apply_full(fan):
    if fan["_proc"]:
        _proc_write("level full-speed", fan["_proc"])
    elif fan["_enable"]:
        _write(fan["_enable"], 0)
    else:
        _write(fan["_pwm"], 255)


def _restore(fan, mode, duty):
    duty = max(MIN_DUTY, min(MAX_DUTY, int(duty or 50)))
    if mode == "manual":
        _apply_manual(fan, duty)
    elif mode == "full":
        _apply_full(fan)
    else:
        _apply_auto(fan)


def _verify(fan, mode, hwmon, thinkpad, param):
    fresh, _ = _find(fan["id"], hwmon, thinkpad, param)
    if fan["_enable"] and mode == "auto" and fresh["mode"] != "auto":
        raise FanError("The fan driver did not switch back to automatic mode.")
    if fan["_enable"] and mode == "manual" and fresh["mode"] != "manual":
        raise FanError("The fan driver did not accept manual mode.")
    return fresh


def set_mode(fan_id, mode, duty=None, hwmon=HWMON, thinkpad=THINKPAD_FAN,
             param=THINKPAD_PARAM):
    """Switch one fan to automatic or manual control and return its new state."""
    mode = str(mode or "").lower()
    if mode not in ("auto", "manual"):
        raise FanError("Mode must be auto or manual.")
    with _mode_lock:
        fan, _ = _find(fan_id, hwmon, thinkpad, param)
        if not fan["_proc"] and not os.path.exists(fan["_pwm"]):
            raise FanError("This fan has no speed control interface.")
        if not fan["controllable"]:
            raise FanError(fan["error"] or "This fan cannot be controlled on this machine.")
        if mode == "auto":
            _apply_auto(fan)
            _manual.pop(fan["id"], None)
            return _public(_verify(fan, "auto", hwmon, thinkpad, param))
        duty = _clamp_duty(duty if duty is not None else fan["duty"] or 50)
        _apply_manual(fan, duty)
        _manual[fan["id"]] = {
            "path": fan["_pwm"], "enable": fan["_enable"],
            "value": round(duty * 255 / 100.0), "proc": fan["_proc"],
            "duty": duty,
        }
        _start_keeper()
        return _public(_verify(fan, "manual", hwmon, thinkpad, param))


def restart(fan_id, hwmon=HWMON, thinkpad=THINKPAD_FAN, param=THINKPAD_PARAM,
            sleep=time.sleep):
    """Kick a fan at full speed for a moment, then restore its previous mode.

    This is the recovery path for a fan that failed to start. The full-speed
    pulse is deliberately short: long enough to spin a stuck rotor, short
    enough that the machine does not sound broken while it runs.
    """
    with _mode_lock:
        fan, _ = _find(fan_id, hwmon, thinkpad, param)
        if not fan["controllable"]:
            raise FanError(fan["error"] or "This fan cannot be controlled on this machine.")
        was_mode = fan["mode"]
        was_duty = max(MIN_DUTY, fan["duty"] or 50)
        rpm_before = fan["rpm"]
        kick_error = None
        try:
            _apply_full(fan)
            sleep(KICK_SECONDS)
        except Exception as exc:
            kick_error = exc
        try:
            _restore(fan, was_mode, was_duty)
        except FanError as exc:
            # Only say "may still be at full speed" when the full-speed kick
            # actually succeeded. If the kick failed, the restore failure is a
            # second problem and the original error is the honest answer.
            if kick_error is None:
                raise FanError("The fan may still be at full speed. " + str(exc))
            raise kick_error
        if kick_error is not None:
            raise kick_error
        sleep(0.25)
        fresh, _ = _find(fan_id, hwmon, thinkpad, param)
        rpm_after = fresh["rpm"]
        return {
            "ok": True,
            "rpm_before": rpm_before,
            "rpm_after": rpm_after,
            "spinning": bool(rpm_after),
            "message": ("The fan is spinning again." if rpm_after else
                        "The restart finished, but the fan still reports no speed."),
            "fan": _public(fresh),
        }


def prepare_thinkpad(conf=THINKPAD_CONF, param=THINKPAD_PARAM):
    """Load thinkpad_acpi with fan_control=1, now and after the next boot.

    Unloading and reloading the driver is the only way to change the option on
    a running kernel. The modprobe file is written first so a reload failure
    still leaves the machine fixed after a reboot.
    """
    enabled = thinkpad_control_enabled(param)
    if enabled:
        return {"ok": True, "message": "Fan control is already enabled."}
    if enabled is None:
        raise FanError("No ThinkPad fan interface was found on this machine.")
    if os.geteuid() != 0:
        raise FanError("The panel must run as root to enable fan control.")
    try:
        os.makedirs(os.path.dirname(conf), exist_ok=True)
        with open(conf, "w") as f:
            f.write("# Added by the Argus management panel.\n"
                    "options thinkpad_acpi fan_control=1\n")
    except OSError as e:
        raise FanError(f"Could not write {conf}: {e.strerror or e}")
    modprobe = shutil.which("modprobe") or "/sbin/modprobe"
    for args in (["-r", "thinkpad_acpi"], ["thinkpad_acpi"]):
        try:
            proc = subprocess.run([modprobe] + args, capture_output=True,
                                  text=True, timeout=30)
        except Exception as e:
            raise FanError(f"Could not reload thinkpad_acpi: {e}")
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()
            hint = detail[-1] if detail else f"exit {proc.returncode}"
            return {
                "ok": False,
                "message": ("Saved the fan control option for the next boot, but "
                            f"the driver could not reload now: {hint}"),
            }
    for _ in range(20):
        if thinkpad_control_enabled(param):
            return {"ok": True, "message": "Fan control is enabled."}
        time.sleep(0.1)
    return {
        "ok": False,
        "message": ("Saved the fan control option, but the driver did not pick "
                    "it up. Reboot the machine to apply it."),
    }


def _watchdog_seconds(path=THINKPAD_WATCHDOG):
    seconds = _read_int(path)
    return seconds if seconds and seconds > 0 else 0


def _start_keeper():
    """Keep manual settings alive when the ThinkPad fan watchdog is armed."""
    if not _watchdog_seconds():
        return
    thread = _keeper.get("thread")
    if thread and thread.is_alive():
        return
    thread = threading.Thread(target=_keeper_loop, name="argus-fan-watchdog",
                              daemon=True)
    _keeper["thread"] = thread
    thread.start()


def _keeper_loop():
    while True:
        time.sleep(1.0)
        with _mode_lock:
            if not _manual:
                _keeper["thread"] = None
                return
        if not _watchdog_seconds():
            continue
        # Hold the same lock set_mode uses, and re-check that this entry is
        # still current. Otherwise a poll that snapshots just before an Auto
        # switch could rewrite manual mode after Auto was verified.
        with _mode_lock:
            for fan_id, entry in list(_manual.items()):
                if _manual.get(fan_id) is not entry:
                    continue
                try:
                    if entry["proc"]:
                        level = max(1, min(7, round(entry["duty"] * 7 / 100.0)))
                        _proc_write(f"level {level}", entry["proc"])
                    else:
                        if entry.get("enable"):
                            _write(entry["enable"], 1)
                        _write(entry["path"], entry["value"])
                except FanError:
                    pass
