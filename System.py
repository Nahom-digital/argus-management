# System.py, Server management engine for the MainApp dashboard.
#
# Supplies the "Server" section of the Main.py control panel:
#   * static device / OS information (hostname, kernel, CPU model, RAM, boot time…)
#   * hardware sensors and network identity (CPU temperature, fans, battery, IPs)
#   * live telemetry (CPU %, per-core, RAM, swap, disk, network in/out bandwidth)
#   * a root terminal (shell command execution with a persistent working dir)
#   * the FastAPI launch configuration (host / port) persisted in system_settings
#
# Loader contract (see mainapp-architecture): Main.py auto-imports every top-level
# .py file as a module, so this file MUST NOT do DB or network work at import time.
# Heavy deps (psutil) and DB are imported lazily inside the functions.

import os
import re
import sys
import time
import shlex
import select
import errno
import platform
import shutil
import zipfile
import tempfile
import subprocess
import logging
import threading
from collections import deque
from datetime import datetime

# --- Server launch defaults ---------------------------------------------------
# nginx owns :80 and reverse-proxies to us, so the app binds loopback only:
# nothing but nginx can reach it, and the origin port is never exposed.
# The LIVE values live in system_settings (server_host / server_port) and are
# editable from the dashboard Configuration tab, so these literals are only the
# first-run fallback. Public host of the production box is kept here as a
# convenience option for the UI.
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 55
PUBLIC_HOST = "207.180.29.181"

# Fallback port used only if binding the configured port fails at startup (e.g.
# port 80 without root on a dev box), keeps the dashboard reachable regardless.
FALLBACK_PORT = 4041

_PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))

# --- Network bandwidth sampling ----------------------------------------------
# psutil only gives cumulative byte counters; we turn them into a live rate by
# remembering the previous sample and dividing the delta by the elapsed time.
_net_last = {"t": None, "sent": 0, "recv": 0}

# --- Shared live telemetry ----------------------------------------------------
# psutil's CPU and network rates are deltas from the previous call, not absolute
# measurements. If the local page, a linked panel and the Telegram bot each call
# live_stats(), they reset one another's baseline and report different numbers
# for the same machine. One background sampler owns the baselines; every caller
# reads its latest complete snapshot.
_STATS_INTERVAL = 1.0
_stats_lock = threading.Lock()
_stats_cache = {"t": 0.0, "value": None}
_stats_thread = None

# --- Power sampling (RAPL) ----------------------------------------------------
# Linux does not expose a per process wattage. The CPU package energy counter
# under /sys/class/powercap does expose total package energy, so a delta over
# time gives real package watts, and a process estimate can be apportioned from
# its CPU share. The counter wraps at max_energy_range_uj instead of resetting.
_rapl_lock = threading.Lock()
_rapl_last = {"t": None, "energy": None, "max": None, "zone": "", "watts": None}

# The drill-down uses ss tcp_info counters per established socket. Those are
# cumulative too, so the same delta trick works. The rate interval is held for
# at least CONN_RATE_MIN_INTERVAL so two people watching the same server (the
# local page and a linked panel) do not split one interval into two different
# speeds for the same socket.
_conn_last = {}
_conn_lock = threading.Lock()
CONN_RATE_MIN_INTERVAL = 0.8
CONN_RATE_MAX_GAP = 15.0
_SS_SENT_RE = re.compile(r"bytes_sent:(\d+)")
_SS_RECV_RE = re.compile(r"bytes_received:(\d+)")
_SS_PID_RE = re.compile(r"pid=(\d+)")
_SS_FD_RE = re.compile(r"fd=(\d+)")

# The same ss tcp_info line already carries everything a live per socket Tap
# needs: smoothed round trip time, retransmits, congestion window and both
# windows. These stay in a separate parser so _parse_ss_established keeps the
# exact output its callers and tests rely on.
_SS_DETAIL_COUNTS = (
    ("cwnd", re.compile(r"(?:^|\s)cwnd:(\d+)")),
    ("ssthresh", re.compile(r"(?:^|\s)ssthresh:(\d+)")),
    ("snd_wnd", re.compile(r"(?:^|\s)snd_wnd:(\d+)")),
    ("rcv_wnd", re.compile(r"(?:^|\s)rcv_wnd:(\d+)")),
    ("mss", re.compile(r"(?:^|\s)mss:(\d+)")),
    ("pmtu", re.compile(r"(?:^|\s)pmtu:(\d+)")),
    ("segs_out", re.compile(r"(?:^|\s)segs_out:(\d+)")),
    ("segs_in", re.compile(r"(?:^|\s)segs_in:(\d+)")),
    ("data_segs_out", re.compile(r"(?:^|\s)data_segs_out:(\d+)")),
    ("data_segs_in", re.compile(r"(?:^|\s)data_segs_in:(\d+)")),
    ("bytes_retrans", re.compile(r"(?:^|\s)bytes_retrans:(\d+)")),
    ("bytes_acked", re.compile(r"(?:^|\s)bytes_acked:(\d+)")),
    ("unacked", re.compile(r"(?:^|\s)unacked:(\d+)")),
    ("busy_ms", re.compile(r"(?:^|\s)busy:(\d+)ms")),
    ("lastsnd_ms", re.compile(r"(?:^|\s)lastsnd:(\d+)")),
    ("lastrcv_ms", re.compile(r"(?:^|\s)lastrcv:(\d+)")),
)
_SS_RETRANS_RE = re.compile(r"(?:^|\s)retrans:(\d+)/(\d+)")
_SS_RTT_RE = re.compile(r"(?:^|\s)rtt:([\d.]+)/([\d.]+)")
_SS_MINRTT_RE = re.compile(r"(?:^|\s)minrtt:([\d.]+)")
_SS_RTO_RE = re.compile(r"(?:^|\s)rto:([\d.]+)")
_SS_RCV_RTT_RE = re.compile(r"(?:^|\s)rcv_rtt:([\d.]+)")
_SS_DELIVERY_RE = re.compile(r"(?:^|\s)delivery_rate\s+([\d.]+)([KMG]?)bps")
_SS_SEND_RATE_RE = re.compile(r"(?:^|\s)send\s+([\d.]+)([KMG]?)bps")

# Every detail field a net_connections row carries. A value the kernel does not
# report stays None, because zero and "not measured" are different answers.
_SS_DETAIL_FIELDS = (
    "rtt_ms", "rtt_dev_ms", "min_rtt_ms", "rto_ms", "rcv_rtt_ms",
    "retrans", "retrans_total", "bytes_retrans", "bytes_acked",
    "cwnd", "ssthresh", "snd_wnd", "rcv_wnd", "mss", "pmtu",
    "segs_out", "segs_in", "data_segs_out", "data_segs_in",
    "delivery_bps", "send_bps", "busy_ms", "lastsnd_ms", "lastrcv_ms",
    "unacked",
)

# A socket has no creation time in the kernel, so the panel records when it
# first saw each socket key. The entry is kept for a short while after the
# socket disappears so that the established only view and the all sockets view
# cannot reset one another's first sighting.
_conn_seen = {}
_conn_seen_lock = threading.Lock()
CONN_SEEN_TTL = 120.0

# --- Terminal state -----------------------------------------------------------
# A web terminal needs a working directory that survives between commands so
# `cd` behaves like a real shell. Plain `cd` commands are resolved in-process;
# everything else runs in this directory.
_term_cwd = _PROJECT_DIR


def _human_bytes(n):
    """Format a byte count as a compact human string (e.g. 15.6 GB)."""
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(n) < 1024.0:
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024.0
    return f"{n:.1f} EB"


def static_info():
    """Slow-changing device + OS facts. Cheap enough to call on demand."""
    import psutil

    uname = platform.uname()
    boot = psutil.boot_time()
    try:
        freq = psutil.cpu_freq()
        max_mhz = round(freq.max) if freq and freq.max else None
    except Exception:
        max_mhz = None

    vm = psutil.virtual_memory()
    try:
        disk = psutil.disk_usage("/")
        disk_total = disk.total
    except Exception:
        disk_total = 0

    temp = cpu_temp()
    fans, fan_not_reported = fan_speeds()
    batt = battery()
    priv = private_ip() or {}

    # Best-effort human-readable CPU model name.
    cpu_model = uname.processor or platform.processor() or ""
    if not cpu_model and os.path.exists("/proc/cpuinfo"):
        try:
            with open("/proc/cpuinfo") as f:
                for line in f:
                    if line.lower().startswith("model name"):
                        cpu_model = line.split(":", 1)[1].strip()
                        break
        except Exception:
            pass

    return {
        "hostname": uname.node,
        "os": f"{uname.system} {uname.release}",
        "os_full": platform.platform(),
        "distro": _distro_name(),
        "kernel": uname.version,
        "arch": uname.machine,
        "cpu_model": cpu_model or "Unknown CPU",
        "cpu_cores_physical": psutil.cpu_count(logical=False) or 0,
        "cpu_cores_logical": psutil.cpu_count(logical=True) or 0,
        "cpu_max_mhz": max_mhz,
        "cpu_temp_c": round(temp["c"], 1) if temp else None,
        "cpu_temp_label": temp["label"] if temp else "",
        "ram_total": vm.total,
        "ram_total_h": _human_bytes(vm.total),
        "disk_total": disk_total,
        "disk_total_h": _human_bytes(disk_total),
        "fans": fans,
        "fan_not_reported": fan_not_reported,
        "battery": batt,
        "private_ip": priv.get("ip", ""),
        "private_ip_iface": priv.get("iface", ""),
        "public_ip": public_ip(),
        "python": platform.python_version(),
        "boot_time": datetime.fromtimestamp(boot).strftime("%Y-%m-%d %H:%M:%S"),
        "uptime_seconds": int(time.time() - boot),
        "process_user": _current_user(),
        "process_pid": os.getpid(),
        "is_root": _is_root(),
    }


def _distro_name():
    """Pretty Linux distro name from /etc/os-release, falling back to platform."""
    path = "/etc/os-release"
    if os.path.exists(path):
        try:
            with open(path) as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        return line.split("=", 1)[1].strip().strip('"')
        except Exception:
            pass
    return platform.system()


def _current_user():
    try:
        import getpass
        return getpass.getuser()
    except Exception:
        return os.environ.get("USER", "unknown")


def _is_root():
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


# --- Hardware sensors and network identity ------------------------------------
# Laptop-class facts the Server card can show when the machine has them, and
# stays quiet about when it does not: CPU temperature, fan tachometers,
# battery charge, and the two addresses the box answers to. Everything here is
# a read of sysfs, /proc or the routing table, so it never changes state and
# degrades to None on hardware that does not publish it.

FAN_NOT_REPORTED = 0xFFFF   # a ThinkPad EC reports this when the tach is unreadable

_CACHE_PUBLIC_IP_TTL = 600  # seconds an answer stays fresh; the address rarely moves
_public_ip = {"value": "", "t": 0.0, "busy": False}


def _read_int(path):
    """Integer contents of a sysfs file, or None when unreadable or not a number."""
    try:
        with open(path) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def cpu_temp(hwmon="/sys/class/hwmon", thermal="/sys/class/thermal"):
    """Best available CPU temperature as {"c": celsius, "label": source}.

    hwmon chips that sit on the CPU itself (coretemp, k10temp, zenpower,
    cpu_thermal) win over acpitz, the generic ACPI zone that reads a little
    off the die. thermal_zone entries are the last resort for boards that
    publish nothing in hwmon. None when no sensor is readable.
    """
    try:
        chips = sorted(os.listdir(hwmon))
    except OSError:
        chips = []
    ranked = []
    for chip in chips:
        root = os.path.join(hwmon, chip)
        name = ""
        try:
            with open(os.path.join(root, "name")) as f:
                name = f.read().strip()
        except OSError:
            pass
        low = name.lower()
        if low in ("coretemp", "k10temp", "zenpower", "cpu_thermal"):
            ranked.append((0, root, name))
        elif low == "acpitz":
            ranked.append((1, root, name))
    for _, root, name in sorted(ranked):
        try:
            entries = sorted(os.listdir(root))
        except OSError:
            entries = []
        for entry in entries:
            if not (entry.startswith("temp") and entry.endswith("_input")):
                continue
            val = _read_int(os.path.join(root, entry))
            if val is not None and 0 < val < 150000:
                return {"c": val / 1000.0, "label": name or entry}
    try:
        zones = sorted(os.listdir(thermal))
    except OSError:
        zones = []
    for zone in zones:
        if not zone.startswith("thermal_zone"):
            continue
        val = _read_int(os.path.join(thermal, zone, "temp"))
        if val is not None and 0 < val < 150000:
            label = ""
            try:
                with open(os.path.join(thermal, zone, "type")) as f:
                    label = f.read().strip()
            except OSError:
                pass
            return {"c": val / 1000.0, "label": label or zone}
    return None


def power_watts(base="/sys/class/powercap"):
    """CPU package power in watts from the RAPL energy counter, or None.

    The first call only primes the counter. After that the value is a real
    measurement over the elapsed interval (at least half a second), not a guess.
    A missing or unreadable counter is a normal machine state, never an error.
    """
    root = _rapl_zone(base)
    if not root:
        return None
    zone, name = root
    energy = _read_int(os.path.join(zone, "energy_uj"))
    if energy is None:
        return None
    limit = _read_int(os.path.join(zone, "max_energy_range_uj"))
    now = time.monotonic()
    with _rapl_lock:
        previous = dict(_rapl_last)
        if previous["t"] is None:
            _rapl_last.update(t=now, energy=energy, max=limit, zone=name)
            return None
        if now - previous["t"] < 0.5:
            watts = previous.get("watts")
            if watts is None:
                return None
            return {"watts": round(watts, 2), "source": name}
        delta = energy - previous["energy"]
        if delta < 0:
            wrap = limit or previous["max"]
            if not wrap:
                return None
            delta += wrap
        elapsed = now - previous["t"]
        watts = (delta / 1000000.0) / elapsed
        if watts < 0 or watts > 10000:
            return None
        _rapl_last.update(t=now, energy=energy, max=limit, zone=name, watts=watts)
        return {"watts": round(watts, 2), "source": name}


def _rapl_zone(base):
    """The first package energy zone, not a core or uncore subzone."""
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return None
    for name in names:
        if not name.startswith("intel-rapl:"):
            continue
        suffix = name.split(":", 1)[1]
        if ":" in suffix:
            continue
        zone = os.path.join(base, name)
        if os.path.isfile(os.path.join(zone, "energy_uj")):
            return zone, name
    return None


def _thinkpad_fan_rpm(path="/proc/acpi/ibm/fan"):
    """Fan speed in RPM from the ThinkPad ACPI interface, or None."""
    try:
        with open(path) as f:
            for line in f:
                key, _, val = line.partition(":")
                if key.strip() == "speed" and val.strip().isdigit():
                    return int(val.strip())
    except OSError:
        pass
    return None


def fan_speeds(hwmon="/sys/class/hwmon", thinkpad="/proc/acpi/ibm/fan"):
    """([{"rpm", "label", "percent"}, ...], not_reported) for every fan.

    Every fan*_input in hwmon is used; its fan*_label names it and its
    fan*_max turns the reading into a percent when the sensor publishes one.
    The ThinkPad ACPI tachometer is the fallback for models without a hwmon
    fan attribute. not_reported is True when a sensor is present but answers
    only with the 0xFFFF sentinel, which is a hardware fault, not a speed.
    """
    readings = []
    not_reported = False
    try:
        chips = sorted(os.listdir(hwmon))
    except OSError:
        chips = []
    for chip in chips:
        root = os.path.join(hwmon, chip)
        name = ""
        try:
            with open(os.path.join(root, "name")) as f:
                name = f.read().strip()
        except OSError:
            pass
        try:
            entries = [e for e in sorted(os.listdir(root))
                       if e.startswith("fan") and e.endswith("_input")]
        except OSError:
            entries = []
        for entry in entries:
            rpm = _read_int(os.path.join(root, entry))
            if rpm is None:
                continue
            if rpm == FAN_NOT_REPORTED:
                not_reported = True
                continue
            stem = entry[: -len("_input")]          # fan1_input -> fan1
            label = name or "fan"
            try:
                with open(os.path.join(root, stem + "_label")) as f:
                    label = f.read().strip() or label
            except OSError:
                pass
            percent = None
            max_rpm = _read_int(os.path.join(root, stem + "_max"))
            if max_rpm is not None and max_rpm > 0:
                percent = min(100, round(100.0 * rpm / max_rpm))
            readings.append({"rpm": rpm, "label": label, "percent": percent})
    if not readings:
        rpm = _thinkpad_fan_rpm(thinkpad)
        if rpm is not None:
            if rpm == FAN_NOT_REPORTED:
                not_reported = True
            else:
                readings.append({"rpm": rpm, "label": "thinkpad", "percent": None})
    return readings, not_reported


def battery(base="/sys/class/power_supply"):
    """{"percent": int, "state": str} of the first battery, or None."""
    try:
        entries = sorted(os.listdir(base))
    except OSError:
        return None
    for entry in entries:
        if not entry.upper().startswith("BAT"):
            continue
        root = os.path.join(base, entry)
        cap = _read_int(os.path.join(root, "capacity"))
        if cap is None:
            continue
        state = ""
        try:
            with open(os.path.join(root, "status")) as f:
                state = f.read().strip()
        except OSError:
            pass
        return {"percent": cap, "state": state}
    return None


def private_ip():
    """{"ip": str, "iface": str} the default route would carry, or None.

    No packet is sent: the UDP connect only asks the kernel which local
    address a route to the outside would use, which is the one a remote peer
    sees as the source. The interface name is looked up through psutil when
    it is available.
    """
    import socket
    ip = None
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("1.1.1.1", 80))
        ip = sock.getsockname()[0]
    except OSError:
        ip = None
    finally:
        if sock:
            sock.close()
    if not ip:
        return None
    iface = ""
    try:
        import psutil
        for name, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if getattr(addr, "family", None) == socket.AF_INET and addr.address == ip:
                    iface = name
                    break
            if iface:
                break
    except Exception:
        pass
    return {"ip": ip, "iface": iface}


def _fetch_public_ip(timeout=7):
    """Ask an outside service for this server's public address, or None.

    Behind NAT the local interfaces cannot answer this, so it has to come
    from beyond the router. Cloudflare's trace echo is tried first, then two
    plain IP echoes, and the first parseable answer wins.
    """
    import urllib.request
    attempts = (
        ("https://cloudflare.com/cdn-cgi/trace", True),
        ("https://api.ipify.org", False),
        ("https://ifconfig.me/ip", False),
    )
    for url, parse_trace in attempts:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "argus-management"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                text = resp.read(4096).decode("utf-8", "replace")
        except Exception:
            continue
        if parse_trace:
            for line in text.splitlines():
                if line.startswith("ip="):
                    return line[3:].strip() or None
            continue
        text = text.strip()
        if text:
            return text
    return None


def public_ip():
    """Last known public IP, refreshed in the background when it goes stale.

    The lookup leaves the machine and can take seconds, far too long to sit
    inside a request handler, so a request only ever reads the cache and the
    first caller after the TTL kicks off a daemon thread to refill it.
    """
    import threading
    cache = _public_ip
    fresh = cache["value"] and time.time() - cache["t"] < _CACHE_PUBLIC_IP_TTL
    if not fresh and not cache["busy"]:
        cache["busy"] = True

        def refresh():
            try:
                found = _fetch_public_ip()
                if found:
                    cache["value"] = found
                    cache["t"] = time.time()
            finally:
                cache["busy"] = False

        threading.Thread(target=refresh, daemon=True).start()
    return cache["value"]


def _sample_live_stats():
    """Take one complete telemetry sample.

    Only the shared sampler calls this after the first request primes it. That
    keeps psutil's process-global CPU and network baselines on a fixed cadence
    instead of letting every browser poll reset them.
    """
    import psutil

    vm = psutil.virtual_memory()
    sm = psutil.swap_memory()
    try:
        disk = psutil.disk_usage("/")
    except Exception:
        disk = None

    # Network rate: delta of cumulative counters since the previous sample.
    net = psutil.net_io_counters()
    now = time.time()
    rate_in = rate_out = 0.0
    if _net_last["t"] is not None:
        dt = now - _net_last["t"]
        if dt > 0:
            rate_out = max(0.0, (net.bytes_sent - _net_last["sent"]) / dt)
            rate_in = max(0.0, (net.bytes_recv - _net_last["recv"]) / dt)
    _net_last.update(t=now, sent=net.bytes_sent, recv=net.bytes_recv)

    try:
        load1, load5, load15 = os.getloadavg()
    except (OSError, AttributeError):
        load1 = load5 = load15 = 0.0

    boot = psutil.boot_time()
    try:
        power = power_watts()
    except Exception:
        power = None

    return {
        "cpu_percent": psutil.cpu_percent(interval=None),
        "cpu_per_core": psutil.cpu_percent(interval=None, percpu=True),
        "ram": {
            "total": vm.total, "used": vm.used, "available": vm.available,
            "percent": vm.percent, "used_h": _human_bytes(vm.used),
            "total_h": _human_bytes(vm.total),
        },
        "swap": {
            "total": sm.total, "used": sm.used, "percent": sm.percent,
            "used_h": _human_bytes(sm.used), "total_h": _human_bytes(sm.total),
        },
        "disk": {
            "total": disk.total if disk else 0,
            "used": disk.used if disk else 0,
            "percent": disk.percent if disk else 0,
            "used_h": _human_bytes(disk.used) if disk else "0 B",
            "total_h": _human_bytes(disk.total) if disk else "0 B",
        } if disk else {"total": 0, "used": 0, "percent": 0, "used_h": "0 B", "total_h": "0 B"},
        "net": {
            "rate_in": rate_in, "rate_out": rate_out,
            "rate_in_h": _human_bytes(rate_in) + "/s",
            "rate_out_h": _human_bytes(rate_out) + "/s",
            "total_in": net.bytes_recv, "total_out": net.bytes_sent,
            "total_in_h": _human_bytes(net.bytes_recv),
            "total_out_h": _human_bytes(net.bytes_sent),
        },
        "load": {"1": round(load1, 2), "5": round(load5, 2), "15": round(load15, 2)},
        "power": power,
        "processes": len(psutil.pids()),
        "uptime_seconds": int(time.time() - boot),
        "ts": now,
    }


def _live_stats_loop():
    """Refresh the shared snapshot once a second for as long as the app runs."""
    while True:
        time.sleep(_STATS_INTERVAL)
        try:
            sample = _sample_live_stats()
        except Exception as exc:  # keep the last good snapshot
            logging.debug("live telemetry sample failed: %s", exc)
            continue
        with _stats_lock:
            _stats_cache["t"] = time.monotonic()
            _stats_cache["value"] = sample


def _start_stats_sampler():
    global _stats_thread
    with _stats_lock:
        if _stats_thread is not None and _stats_thread.is_alive():
            return
        thread = threading.Thread(target=_live_stats_loop,
                                  name="argus-live-stats", daemon=True)
        _stats_thread = thread
        thread.start()


def live_stats():
    """The latest complete telemetry snapshot, shared by every caller.

    The first request primes the snapshot synchronously so the dashboard is not
    blank. After that a one-second background sampler advances it, and a local
    browser, the linked panel and Telegram all read exactly the same numbers.
    """
    with _stats_lock:
        if _stats_cache["value"] is None:
            _stats_cache["value"] = _sample_live_stats()
            _stats_cache["t"] = time.monotonic()
        value = _stats_cache["value"]
    _start_stats_sampler()
    return value


def run_command(cmd, timeout=30):
    """Execute a shell command for the dashboard root terminal and return its
    output. A `cd` to a directory is resolved in-process so the working directory
    persists across calls, like a real interactive shell.

    Runs with the privileges of the Main.py process, launch the server as root
    (the production box) for true root-terminal access. Admin-gated in Main.py.
    """
    global _term_cwd
    cmd = (cmd or "").strip()
    if not cmd:
        return {"stdout": "", "stderr": "", "returncode": 0, "cwd": _term_cwd}

    # Handle a bare `cd` (or `cd <dir>`) by updating the persistent cwd directly,
    # so subsequent commands run from the new location.
    if cmd == "cd" or cmd.startswith("cd ") and "&&" not in cmd and "|" not in cmd and ";" not in cmd:
        target = cmd[2:].strip() or os.path.expanduser("~")
        target = os.path.expanduser(target)
        new_dir = target if os.path.isabs(target) else os.path.normpath(os.path.join(_term_cwd, target))
        if os.path.isdir(new_dir):
            _term_cwd = new_dir
            return {"stdout": "", "stderr": "", "returncode": 0, "cwd": _term_cwd}
        return {"stdout": "", "stderr": f"cd: no such directory: {target}\n",
                "returncode": 1, "cwd": _term_cwd}

    try:
        proc = subprocess.run(
            ["bash", "-lc", cmd],
            cwd=_term_cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "returncode": proc.returncode,
            "cwd": _term_cwd,
        }
    except subprocess.TimeoutExpired:
        return {"stdout": "", "stderr": f"Command timed out after {timeout}s\n",
                "returncode": 124, "cwd": _term_cwd}
    except Exception as e:
        return {"stdout": "", "stderr": f"{type(e).__name__}: {e}\n",
                "returncode": 1, "cwd": _term_cwd}


def terminal_cwd():
    return _term_cwd


# --- Interactive PTY terminal -------------------------------------------------
# run_command() above is the legacy one-shot model (one command -> one response),
# which cannot host interactive programs (a REPL, top, vim, the Claude CLI) because
# there is no controlling tty and no persistent process. PtySession spawns a real
# login shell attached to a pseudo-terminal so the browser (xterm.js over a
# WebSocket in Main.py) behaves like an actual terminal: streaming output, live
# keystrokes, window resize, job control. Runs with the Main.py process privileges.
# --- the limited terminal's boundary ---------------------------------------- #
#
# Dropping to the staff member's own OS account stops them writing anywhere they
# should not, but it does not stop them looking: `cd ..` walks out of their home
# into /home, /etc and the rest of the machine, which is not what "limited"
# means to the person who granted it.
#
# Two layers answer that. The outer one is bubblewrap: the shell runs in a mount
# namespace where the filesystem is read-only, /home holds nothing but their own
# directory, /root and the panel's own files are not there at all, and /tmp is
# private to the session. It also gets its own network namespace, so loopback is
# not a way back to the panel or to every other service running as root on the
# host. The inner one is a `cd` that refuses to leave their
# home, so the boundary is a sentence they can read rather than a directory that
# turns out to be empty.
#
# The inner layer alone would be decoration: `builtin cd ..` walks straight
# through it. It is there for the message. The namespace is the boundary.
JAIL_RC_DIR = "/run/argus"
JAIL_RC_PATH = os.path.join(JAIL_RC_DIR, "jail.bashrc")
JAIL_RC_IN_SANDBOX = "/tmp/.argus-jail.bashrc"

_JAIL_RC = """# Written by the Argus management panel for a limited terminal.
ARGUS_HOME="$HOME"

cd() {
  local dest
  if [ "$#" -eq 0 ]; then builtin cd -- "$ARGUS_HOME"; return; fi
  dest=$(builtin cd -- "$1" >/dev/null 2>&1 && pwd -P) || {
    printf 'cd: %s: no such directory\\n' "$1" >&2; return 1; }
  case "$dest" in
    "$ARGUS_HOME"|"$ARGUS_HOME"/*) builtin cd -- "$dest" ;;
    *) printf 'This terminal is limited to %s, so there is nowhere above it to go.\\n' \\
         "$ARGUS_HOME" >&2; return 1 ;;
  esac
}
readonly -f cd 2>/dev/null

# `builtin cd` goes around the function above, so every prompt checks where the
# shell actually is and walks it back. The sandbox already means there is nothing
# out there to find; this is what makes that obvious instead of puzzling.
argus_anchor() {
  case "$PWD" in
    "$ARGUS_HOME"|"$ARGUS_HOME"/*) ;;
    *) builtin cd -- "$ARGUS_HOME" ;;
  esac
}
PROMPT_COMMAND=argus_anchor
readonly PROMPT_COMMAND 2>/dev/null

PS1='\\[\\e[38;5;173m\\]\\u\\[\\e[0m\\]:\\[\\e[38;5;110m\\]\\w\\[\\e[0m\\]$ '
builtin cd -- "$ARGUS_HOME" 2>/dev/null
printf 'Limited terminal: %s is the top of your area.\\n' "$ARGUS_HOME"
"""


def jail_binary():
    return shutil.which("bwrap") or ""


def jail_available():
    return bool(jail_binary())


def write_jail_rc():
    """Put the shell profile somewhere only root can write.

    Not /tmp: the file is sourced by the jailed user's shell, so anybody who
    could write it would be running code in their session.
    """
    try:
        os.makedirs(JAIL_RC_DIR, mode=0o755, exist_ok=True)
        with open(JAIL_RC_PATH, "w", encoding="utf-8") as fh:
            fh.write(_JAIL_RC)
        os.chmod(JAIL_RC_PATH, 0o644)
        return JAIL_RC_PATH
    except OSError as e:
        logging.warning(f"could not write the limited shell profile: {e}")
        return ""


# The sandbox is built up rather than pared down: it starts empty, and the only
# things in it are the programs a shell needs, the configuration those programs
# read, and this person's own home directory. Nothing is bound that was not
# named here, which is why /root, every other home, /var and /opt are simply not
# in the filesystem the session sees.
_JAIL_SYSTEM = ("/usr", "/etc")
_JAIL_COMPAT = ("/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32")


def _jail_command(home, rc_path):
    """The argv that runs a shell inside the sandbox."""
    args = [
        jail_binary(),
        "--die-with-parent",
        "--unshare-uts", "--unshare-ipc", "--unshare-pid", "--unshare-cgroup-try",
        # No network namespace of their own means loopback is the host's: the
        # panel on 127.0.0.1, PostgreSQL, and every other service running as
        # root. A limited shell has no business reaching any of them.
        "--unshare-net",
        "--hostname", "argus",
    ]
    for path in _JAIL_SYSTEM:
        args += ["--ro-bind", path, path]
    # A usr-merged system has /bin as a symlink into /usr; an older one has a
    # real directory. Reproduce whichever this machine is, or nothing on PATH
    # resolves inside the sandbox.
    for path in _JAIL_COMPAT:
        if os.path.islink(path):
            args += ["--symlink", os.readlink(path), path]
        elif os.path.isdir(path):
            args += ["--ro-bind", path, path]
    args += [
        "--proc", "/proc", "--dev", "/dev",
        "--tmpfs", "/run",
        "--tmpfs", "/tmp",                  # private, so nothing is shared out
        "--tmpfs", "/var",
        "--tmpfs", "/home",                 # every other home disappears
        "--bind", home, home,               # theirs, and the only writable place
    ]
    if rc_path:
        args += ["--ro-bind", rc_path, JAIL_RC_IN_SANDBOX]
    args += ["--chdir", home, "--"]
    if rc_path:
        args += ["bash", "--rcfile", JAIL_RC_IN_SANDBOX, "-i"]
    else:
        args += ["bash", "-i"]
    return args


# A limited terminal must not inherit the panel's own environment: DB.py loads
# .env into os.environ, so `env` in a staff shell would print DB_PASSWORD. Only
# these names are copied across, plus the values set in limited_child_env().
_LIMITED_ENV_PASSTHROUGH = ("TERM", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ")
_SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_JAIL_PATH = "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin"


def _admin_child_env(base=None):
    """The full environment an admin terminal has always started with."""
    env = dict(os.environ if base is None else base)
    env.update({
        "TERM": "xterm-256color",
        "COLORTERM": "truecolor",
        "LANG": env.get("LANG") or "C.UTF-8",
        # Make the project's bundled `claude` and vendored bins reachable.
        "PATH": _PROJECT_DIR + os.pathsep
                + os.path.join(_PROJECT_DIR, "vendor", "bin") + os.pathsep
                + env.get("PATH", _SYSTEM_PATH),
    })
    return env


def limited_child_env(run_as, home, base=None, overrides=None, jailed=False):
    """Build the allowlisted environment for a limited (run_as) shell.

    Nothing is inherited unless it is named here, so DB_*, MGMT_*, SSH_*
    agents, tokens and cookies in the panel's environment stay out of the
    child. Pure: base defaults to os.environ but a dict can be passed in tests.
    """
    src = os.environ if base is None else base
    env = {}
    for key in _LIMITED_ENV_PASSTHROUGH:
        value = src.get(key)
        if value:
            env[key] = value
    # Same terminal description the limited shell always had: an inherited
    # TERM of "dumb" (systemd, cron) would break xterm.js controls.
    env["TERM"] = "xterm-256color"
    env["COLORTERM"] = "truecolor"
    env["LANG"] = src.get("LANG") or "C.UTF-8"
    env["HOME"] = home or "/"
    env["USER"] = run_as
    env["LOGNAME"] = run_as
    env["SHELL"] = src.get("SHELL") or "/bin/bash"
    env["PATH"] = _JAIL_PATH if jailed else _SYSTEM_PATH
    if overrides:
        env.update(overrides)
    if jailed:
        # The panel's own directory is not in the sandbox, so leaving it on
        # PATH would only produce commands that are not there.
        env["PATH"] = _JAIL_PATH
    return env


class PtySession:
    """A login shell running on its own pseudo-terminal.

    spawn() forks a child whose stdin/stdout/stderr are the pty slave; the parent
    keeps the master fd (self.fd) for bidirectional streaming. The async WebSocket
    handler in Main.py reads/writes self.fd and forwards resize events.
    """

    SHELL = ["bash", "-il"]  # interactive login shell -> reads profile, shows prompt
    WRITE_QUEUE_MAX = 4 * 1024 * 1024  # bound a shell that has stopped reading

    def __init__(self, cwd=None, env=None, run_as=None, jail=False):
        self.cwd = cwd or _PROJECT_DIR
        self.env = env
        self.run_as = run_as  # OS username to drop into, or None to stay as this process's user
        # Confine the session to run_as's home directory. Only meaningful with
        # run_as set: there is nothing to confine an admin's own shell to.
        self.jail = bool(jail and run_as)
        self.jailed = False   # whether the namespace actually took
        self.pid = None
        self.fd = None
        # Browser input is queued and written by a daemon thread. os.write() on
        # a pty whose reader has stopped fills the kernel buffer and blocks;
        # doing that on the event loop would freeze every terminal and request.
        self._wcond = threading.Condition()
        self._wqueue = deque()
        self._wbytes = 0
        self._wclosed = False
        self._writer = None
        self._closed = False

    def _drop_privileges(self):
        """Runs in the forked child, still as root: switch to self.run_as before
        exec so a restricted panel user's terminal cannot touch anything the
        target OS account can't. Any failure here must never fall through to
        an exec as root, so every error path is a hard exit, not a return."""
        import pwd
        try:
            pw = pwd.getpwnam(self.run_as)
        except KeyError:
            os._exit(126)
        try:
            os.setgid(pw.pw_gid)
            os.initgroups(self.run_as, pw.pw_gid)
            os.setuid(pw.pw_uid)
        except OSError:
            os._exit(126)
        if os.getuid() == 0:
            os._exit(126)  # setuid silently no-op'd somehow, so refuse to run as root
        return pw.pw_dir

    def _jail_argv(self, home, rc_path):
        """The shell for a limited session, sandboxed if this machine can.

        Without bubblewrap the session still starts inside their own home with a
        `cd` that will not leave it, and their OS account's permissions still
        apply; what is missing is the part that hides the rest of the machine.
        """
        if jail_available():
            return _jail_command(home, rc_path)
        if rc_path:
            return ["bash", "--rcfile", rc_path, "-i"]
        return list(self.SHELL)

    def spawn(self, rows=24, cols=80):
        import pty
        # The profile has to be written before the fork, because after it the
        # child is the unprivileged user and /run/argus is root's to write.
        rc_path = write_jail_rc() if self.jail else ""
        self.jailed = bool(self.jail and jail_available())
        pid, fd = pty.fork()
        if pid == 0:
            # Child: this process becomes the shell. pty.fork() already made the
            # slave our controlling tty and wired std{in,out,err} to it.
            home = None
            if self.run_as:
                home = self._drop_privileges()
            chdir_target = home or self.cwd
            try:
                os.chdir(chdir_target)
            except Exception:
                try:
                    os.chdir(_PROJECT_DIR if not self.run_as else "/")
                except Exception:
                    pass
            env = self.child_env(home=home)
            if self.jail:
                argv = self._jail_argv(home or "/", rc_path)
                try:
                    os.execvpe(argv[0], argv, env)
                except Exception:
                    os._exit(127)   # never fall back to an unconfined shell
            try:
                os.execvpe(self.SHELL[0], self.SHELL, env)
            except Exception:
                # execvpe failed (no bash?), fall back to plain sh, then bail.
                try:
                    os.execvpe("sh", ["sh", "-i"], env)
                except Exception:
                    os._exit(127)
        else:
            self.pid = pid
            self.fd = fd
            # The parent side never blocks: the event loop reads when notified
            # and the writer thread handles a full pty send buffer.
            try:
                os.set_blocking(fd, False)
            except OSError as e:
                logging.warning(f"could not make the pty non-blocking: {e}")
            self.set_winsize(rows, cols)
            self._start_writer(fd)
            return self

    def set_winsize(self, rows, cols):
        """Tell the pty its window size so full-screen TUIs lay out correctly.

        Returns True only when the ioctl succeeded, so callers can tell a
        rejected size from an applied one instead of assuming it worked.
        """
        if self.fd is None:
            return False
        try:
            import fcntl
            import termios
            import struct
            winsize = struct.pack("HHHH", int(rows), int(cols), 0, 0)
            fcntl.ioctl(self.fd, termios.TIOCSWINSZ, winsize)
            return True
        except Exception as e:
            logging.debug(f"set_winsize failed: {e}")
            return False

    def child_env(self, home=None, base=None):
        """The environment the forked shell starts with. Admin sessions keep
        the panel's full environment; limited sessions get the allowlist."""
        if not self.run_as:
            env = _admin_child_env(base)
            if self.env:
                env.update(self.env)
            return env
        return limited_child_env(self.run_as, home, base=base,
                                 overrides=self.env, jailed=self.jail)

    def _start_writer(self, fd):
        self._writer = threading.Thread(target=self._writer_loop, args=(fd,),
                                        name=f"pty-writer-{self.pid}", daemon=True)
        self._writer.start()

    def _writer_loop(self, fd):
        """Drain the queue in order, tolerating partial writes and EAGAIN."""
        while True:
            with self._wcond:
                while not self._wqueue and not self._wclosed:
                    self._wcond.wait()
                if self._wclosed:
                    return
                data = self._wqueue[0]
            done = 0
            while done < len(data):
                with self._wcond:
                    if self._wclosed:
                        return
                try:
                    n = os.write(fd, data[done:])
                except (BlockingIOError, InterruptedError):
                    n = 0
                except OSError:
                    # The shell is gone: nothing will ever read this input.
                    with self._wcond:
                        self._wqueue.clear()
                        self._wbytes = 0
                        self._wclosed = True
                    return
                if n > 0:
                    done += n
                    continue
                try:
                    select.select([], [fd], [], 0.1)
                except OSError:
                    return
            with self._wcond:
                if self._wqueue and self._wqueue[0] is data:
                    self._wqueue.popleft()
                    self._wbytes -= len(data)

    def _stop_writer(self):
        """Stop accepting writes and wait for the writer before the fd closes."""
        with self._wcond:
            self._wclosed = True
            self._wqueue.clear()
            self._wbytes = 0
            self._wcond.notify_all()
        writer = self._writer
        if writer is not None and writer is not threading.current_thread():
            writer.join(2.0)
            if writer.is_alive():
                logging.warning("a pty writer thread did not stop in time")
        self._writer = None

    def write(self, data):
        """Queue keystrokes (bytes) from the browser for the shell.

        Returns immediately: the public signature is unchanged, but the actual
        os.write() now happens on the writer thread so a stalled pty cannot
        block the event loop.
        """
        if self.fd is None:
            return
        if isinstance(data, str):
            data = data.encode("utf-8", "replace")
        if not data:
            return
        with self._wcond:
            if self._wclosed:
                return
            if self._wbytes + len(data) > self.WRITE_QUEUE_MAX:
                # The shell has stopped reading. Dropping input is better than
                # letting one session grow the panel's memory without limit.
                return
            self._wqueue.append(data)
            self._wbytes += len(data)
            self._wcond.notify()

    def read(self, max_bytes=65536):
        """Read available shell output (bytes).

        b"" means the shell is gone or, on the non-blocking master, that there
        is nothing to read right now; callers on the event loop should treat
        BlockingIOError as a no-op rather than EOF. This helper is only kept
        for compatibility, the panel reads the fd directly.
        """
        if self.fd is None:
            return b""
        try:
            return os.read(self.fd, max_bytes)
        except (BlockingIOError, InterruptedError):
            return b""
        except OSError:
            return b""

    def alive(self):
        if self.pid is None:
            return False
        try:
            wpid, _ = os.waitpid(self.pid, os.WNOHANG)
            return wpid == 0
        except ChildProcessError:
            return False
        except Exception:
            return True

    def _reap_shell(self, pid):
        """Signal and reap one child, on a daemon thread of its own.

        close() used to send three signals with a single non-blocking waitpid
        between them and then forget the pid, so a shell that outlived that
        window became a zombie. This polls between signals and ends with a
        blocking waitpid once SIGKILL has been sent; that wait is on this
        thread, never the event loop.
        """
        import signal
        for sig, grace in ((signal.SIGHUP, 0.3), (signal.SIGTERM, 0.3),
                           (signal.SIGKILL, 1.0)):
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass
            except OSError:
                pass
            deadline = time.monotonic() + grace
            while time.monotonic() < deadline:
                try:
                    wpid, _ = os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    return   # already reaped elsewhere (alive() or an old close)
                except OSError:
                    return
                if wpid == pid:
                    return
                time.sleep(0.02)
        try:
            os.waitpid(pid, 0)
        except (ChildProcessError, OSError):
            pass

    def close(self):
        """Terminate the shell and release the pty.

        The writer stops before the fd is closed, and the shell is signalled
        and reaped on a daemon thread so the caller (the event loop) returns
        immediately and no zombie is left behind.
        """
        if self._closed:
            return
        self._closed = True
        self._stop_writer()
        pid = self.pid
        if pid:
            threading.Thread(target=self._reap_shell, args=(pid,),
                             name=f"pty-reaper-{pid}", daemon=True).start()
        if self.fd is not None:
            try:
                os.close(self.fd)
            except Exception:
                pass
        self.fd = None
        self.pid = None


# =====================================================================
# --- Drill-down detail for the Server overview cards ---
# (top processes by CPU/mem, live network connections, and a read-only
#  file browser with guarded downloads). All admin-gated in Main.py.
# =====================================================================
def top_processes(by="cpu", limit=25):
    """Top processes by CPU or memory. CPU needs two samples, so we prime the
    per-process counters, briefly sleep, then read, hence offloaded to a worker
    thread by Main.py so the event loop never stalls."""
    import psutil
    # The extra attributes are cheap (same /proc reads) and let the detail view
    # work from the list row instead of a second sweep. Older keys are kept
    # exactly as they were: /api/merge/processes strips cpu and mem by name.
    procs = list(psutil.process_iter([
        "pid", "name", "username", "memory_percent", "cmdline",
        "exe", "ppid", "create_time", "status", "num_threads", "nice",
        "memory_info",
    ]))
    for p in procs:
        try:
            p.cpu_percent(None)   # prime
        except Exception:
            pass
    time.sleep(0.25)
    ncpu = psutil.cpu_count() or 1
    out = []
    for p in procs:
        try:
            info = p.info
            cpu = p.cpu_percent(None) / ncpu     # normalise to whole-machine %
            started = info.get("create_time")
            try:
                started_h = time.strftime("%Y-%m-%d %H:%M:%S",
                                          time.localtime(started)) if started else ""
            except (OSError, ValueError, OverflowError):
                started_h = ""
            meminfo = info.get("memory_info")
            out.append({
                "pid": info.get("pid"),
                "name": info.get("name") or "",
                "user": info.get("username") or "",
                "cpu": round(cpu, 1),
                "mem": round(info.get("memory_percent") or 0.0, 1),
                "cmd": (" ".join(info.get("cmdline") or []) or info.get("name") or "")[:160],
                "ppid": info.get("ppid"),
                "exe": info.get("exe") or "",
                "start": started,
                "started_h": started_h,
                "state": info.get("status") or "",
                "threads": info.get("num_threads"),
                "nice": info.get("nice"),
                "rss": getattr(meminfo, "rss", None),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        except Exception:
            continue
    key = "mem" if by == "mem" else "cpu"
    out.sort(key=lambda r: r[key], reverse=True)
    return {"by": key, "processes": out[:limit]}


def _norm_endpoint(value):
    """Normalize an ss IPv6 endpoint to the ip:port form psutil produces."""
    value = str(value or "")
    if value.startswith("[") and "]:" in value:
        return value[1:].replace("]:", ":", 1)
    return value


def _fmt_endpoint(addr):
    """ip:port, with brackets around an IPv6 address so it stays readable."""
    if not addr:
        return ""
    ip = str(addr.ip)
    if ":" in ip:
        ip = "[" + ip + "]"
    return f"{ip}:{addr.port}"


def _parse_ss_established(text):
    """Parse `ss -tinp` output into established sockets with byte counters.

    ss prints one socket line, then a tab-indented tcp_info line carrying the
    cumulative bytes_sent and bytes_received fields. Keeping the parse separate
    makes the wire format testable without a live kernel socket.
    """
    entries = []
    current = None
    for raw in str(text or "").splitlines():
        if not raw.strip():
            continue
        if raw[:1].isspace():
            if current is None:
                continue
            sent = _SS_SENT_RE.search(raw)
            recv = _SS_RECV_RE.search(raw)
            if sent is None and recv is None:
                current = None
                continue
            current["sent"] = int(sent.group(1)) if sent else 0
            current["recv"] = int(recv.group(1)) if recv else 0
            entries.append(current)
            current = None
            continue
        if raw.startswith("State "):
            current = None
            continue
        parts = raw.split(None, 4)
        if len(parts) < 4:
            current = None
            continue
        rest = parts[4] if len(parts) > 4 else ""
        pid = _SS_PID_RE.search(rest)
        fd = _SS_FD_RE.search(rest)
        current = {
            "local": parts[2],
            "peer": parts[3],
            "pid": int(pid.group(1)) if pid else None,
            "fd": int(fd.group(1)) if fd else None,
            "sent": None,
            "recv": None,
        }
    return entries


def _ss_rate_bps(number, unit):
    """ss prints rates as a number with a decimal unit, for example 4.5Mbps."""
    try:
        value = float(number)
    except (TypeError, ValueError):
        return None
    factor = {"": 1.0, "K": 1000.0, "M": 1000000.0, "G": 1000000000.0}
    return round(value * factor.get((unit or "").upper(), 1.0), 1)


def _parse_ss_detail(text):
    """tcp_info detail per socket, keyed by (pid, fd) and by (local, peer).

    ss prints one socket line followed by tab indented tcp_info lines. The
    socket line is kept open until the next socket line, so a kernel that
    splits tcp_info over two indented lines still merges into one entry. A
    socket can appear here with no counters in _parse_ss_established and the
    other way round, so the caller matches on both keys instead of position.
    """
    sockets = []
    current = None
    for raw in str(text or "").splitlines():
        if not raw.strip():
            continue
        if raw[:1].isspace():
            if current is None:
                continue
            detail = current["detail"]
            for name, pattern in _SS_DETAIL_COUNTS:
                found = pattern.search(raw)
                if found:
                    detail[name] = int(found.group(1))
            found = _SS_RETRANS_RE.search(raw)
            if found:
                detail["retrans"] = int(found.group(1))
                detail["retrans_total"] = int(found.group(2))
            found = _SS_RTT_RE.search(raw)
            if found:
                detail["rtt_ms"] = float(found.group(1))
                detail["rtt_dev_ms"] = float(found.group(2))
            found = _SS_MINRTT_RE.search(raw)
            if found:
                detail["min_rtt_ms"] = float(found.group(1))
            found = _SS_RTO_RE.search(raw)
            if found:
                detail["rto_ms"] = float(found.group(1))
            found = _SS_RCV_RTT_RE.search(raw)
            if found:
                detail["rcv_rtt_ms"] = float(found.group(1))
            found = _SS_DELIVERY_RE.search(raw)
            if found:
                detail["delivery_bps"] = _ss_rate_bps(found.group(1), found.group(2))
            found = _SS_SEND_RATE_RE.search(raw)
            if found:
                detail["send_bps"] = _ss_rate_bps(found.group(1), found.group(2))
            continue
        if raw.startswith("State "):
            current = None
            continue
        parts = raw.split(None, 4)
        if len(parts) < 4:
            current = None
            continue
        rest = parts[4] if len(parts) > 4 else ""
        pid = _SS_PID_RE.search(rest)
        fd = _SS_FD_RE.search(rest)
        current = {
            "local": parts[2],
            "peer": parts[3],
            "pid": int(pid.group(1)) if pid else None,
            "fd": int(fd.group(1)) if fd else None,
            "detail": {},
        }
        sockets.append(current)
    entries = []
    for socket in sockets:
        if not socket["detail"]:
            continue
        entry = {"local": socket["local"], "peer": socket["peer"],
                 "pid": socket["pid"], "fd": socket["fd"]}
        entry.update(socket["detail"])
        entries.append(entry)
    by_fd = {(e["pid"], e["fd"]): e for e in entries
             if e["pid"] is not None and e["fd"] is not None}
    by_ep = {(e["local"], e["peer"]): e for e in entries}
    return {"entries": entries, "by_fd": by_fd, "by_ep": by_ep}


def _ss_established():
    """(established socket counters, error) from ss.

    The Network card already has interface totals; this is the per-socket
    counter source for the drill-down. ss is part of iproute2 on Linux and is
    only invoked when someone opens that detail, never by the overview poll.
    """
    try:
        proc = subprocess.run(
            ["ss", "-tinp", "-H", "state", "established"],
            capture_output=True, text=True, timeout=3,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return [], f"Per-socket counters are unavailable: {type(exc).__name__}"
    if proc.returncode != 0:
        msg = (proc.stderr or "").strip().splitlines()
        reason = msg[0][:120] if msg else "ss failed"
        return [], f"Per-socket counters are unavailable: {reason}"
    text = proc.stdout or ""
    entries = _parse_ss_established(text)
    detail = _parse_ss_detail(text)
    for entry in entries:
        found = None
        if entry.get("pid") is not None and entry.get("fd") is not None:
            found = detail["by_fd"].get((entry["pid"], entry["fd"]))
        if found is None:
            found = detail["by_ep"].get((entry["local"], entry["peer"]))
        if not found:
            continue
        for name in _SS_DETAIL_FIELDS:
            if name in found:
                entry[name] = found[name]
    return entries, ""


def _attach_conn_rates(rows, now=None):
    """Turn cumulative per-socket counters into rates between detail polls.

    Two viewers (this panel and a linked manager) may poll the same socket.
    Updating the baseline on every request would give each of them half of the
    real interval and a different speed. Instead, refresh a socket's rate only
    once per CONN_RATE_MIN_INTERVAL; requests inside that window reuse the last
    rate and leave the baseline alone for the next full-interval sample.

    Closed sockets disappear because the cache is replaced each pass, and a
    reused process/fd pair gets a fresh endpoint key.
    """
    global _conn_last
    now = time.monotonic() if now is None else now
    with _conn_lock:
        previous = _conn_last
        fresh = {}
        for row in rows:
            key = row.get("_rate_key")
            if not key or row.get("bytes_in") is None or row.get("bytes_out") is None:
                continue
            old = previous.get(key)
            if old:
                dt = now - old["t"]
                if dt <= 0:
                    row["rate_in"] = 0.0
                    row["rate_out"] = 0.0
                    fresh[key] = old
                elif dt < CONN_RATE_MIN_INTERVAL:
                    # Too soon to split the interval: reuse the last rate and
                    # keep the old baseline for the next full-interval sample.
                    row["rate_in"] = old.get("rate_in")
                    row["rate_out"] = old.get("rate_out")
                    fresh[key] = old
                elif dt > CONN_RATE_MAX_GAP:
                    # Nobody watched this socket for a long time. Averaging
                    # since the stale baseline would be misleading, so start a
                    # fresh sample and show "sampling…" until the next poll.
                    row["rate_in"] = None
                    row["rate_out"] = None
                    fresh[key] = {
                        "t": now,
                        "recv": row["bytes_in"],
                        "sent": row["bytes_out"],
                        "rate_in": None,
                        "rate_out": None,
                    }
                else:
                    row["rate_in"] = max(0.0, round((row["bytes_in"] - old["recv"]) / dt, 1))
                    row["rate_out"] = max(0.0, round((row["bytes_out"] - old["sent"]) / dt, 1))
                    fresh[key] = {
                        "t": now,
                        "recv": row["bytes_in"],
                        "sent": row["bytes_out"],
                        "rate_in": row["rate_in"],
                        "rate_out": row["rate_out"],
                    }
            else:
                row["rate_in"] = None
                row["rate_out"] = None
                fresh[key] = {
                    "t": now,
                    "recv": row["bytes_in"],
                    "sent": row["bytes_out"],
                    "rate_in": None,
                    "rate_out": None,
                }
        _conn_last = fresh


def _attach_conn_seen(rows, now=None):
    """When this panel first noticed each socket.

    There is no creation time for a socket in the kernel, so the honest answer
    is the first poll that saw the socket key. Keys are kept briefly after a
    socket disappears, because two viewers poll different subsets (established
    only and all sockets) and one of them must not reset the other's first
    sighting.
    """
    now = time.monotonic() if now is None else now
    wall = time.time()
    fresh = {}
    with _conn_seen_lock:
        previous = dict(_conn_seen)
        for row in rows:
            key = row.get("key")
            if not key:
                continue
            old = previous.get(key)
            if old and now - old["last"] <= CONN_SEEN_TTL:
                fresh[key] = {"first": old["first"],
                              "first_wall": old["first_wall"],
                              "last": now}
            else:
                fresh[key] = {"first": now, "first_wall": wall, "last": now}
        # An entry nobody reported this pass is still valid for a short while,
        # so a filtered view does not restart the clock for a filtered out row.
        for key, value in previous.items():
            if key not in fresh and now - value["last"] <= CONN_SEEN_TTL:
                fresh[key] = value
        _conn_seen.clear()
        _conn_seen.update(fresh)
    for row in rows:
        item = fresh.get(row.get("key")) if row.get("key") else None
        if not item:
            row["first_seen"] = None
            row["age_s"] = None
            continue
        row["first_seen"] = item["first_wall"]
        row["age_s"] = max(0.0, round(now - item["first"], 1))


def net_connections(limit=300, established_only=False):
    """Live network sockets with owner details and per-socket TCP rates.

    Only ESTABLISHED TCP sockets have tcp_info byte counters, so listeners and
    UDP rows deliberately carry null traffic fields instead of a misleading 0.
    """
    import psutil
    import socket
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}", "connections": []}
    traffic, rate_error = _ss_established()
    by_fd = {}
    by_ep = {}
    for item in traffic:
        if item.get("pid") is not None and item.get("fd") is not None:
            by_fd[(item["pid"], item["fd"])] = item
        by_ep[(_norm_endpoint(item.get("local")), _norm_endpoint(item.get("peer")))] = item
    name_cache = {}
    out = []
    for c in conns:
        status = c.status or ""
        if established_only and (status != "ESTABLISHED" or c.type != socket.SOCK_STREAM):
            continue
        pid = c.pid
        fd = getattr(c, "fd", None)
        pname = ""
        owner = ""
        if pid:
            if pid not in name_cache:
                # One Process() call per pid serves both the name and the owner
                # column; a denied or vanished process degrades to blanks.
                try:
                    proc = psutil.Process(pid)
                    name_cache[pid] = (proc.name(), proc.username())
                except Exception:
                    name_cache[pid] = ("", "")
            pname, owner = name_cache[pid]
        laddr = _fmt_endpoint(c.laddr)
        raddr = _fmt_endpoint(c.raddr)
        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        row = {
            "proto": proto,
            "laddr": laddr,
            "lport": c.laddr.port if c.laddr else 0,
            "raddr": raddr,
            "status": status,
            "pid": pid or "",
            "process": pname,
            "user": owner,
            # Stable per-socket identity for the live table. The fd keeps two
            # sockets from the same process on the same endpoint distinct.
            "key": f"{proto}|{laddr}|{raddr}|{pid or ''}|"
                   f"{fd if fd is not None else ''}",
            "bytes_in": None,
            "bytes_out": None,
            "rate_in": None,
            "rate_out": None,
            "first_seen": None,
            "age_s": None,
        }
        for name in _SS_DETAIL_FIELDS:
            row[name] = None
        if status == "ESTABLISHED" and c.type == socket.SOCK_STREAM:
            traffic_row = None
            if pid is not None and fd is not None:
                traffic_row = by_fd.get((pid, fd))
            if traffic_row is None:
                traffic_row = by_ep.get((_norm_endpoint(laddr), _norm_endpoint(raddr)))
            if traffic_row is not None:
                row["bytes_in"] = traffic_row["recv"]
                row["bytes_out"] = traffic_row["sent"]
                for name in _SS_DETAIL_FIELDS:
                    row[name] = traffic_row.get(name)
                if pid is not None and fd is not None:
                    row["_rate_key"] = f"{pid}:{fd}:{laddr}->{raddr}"
                else:
                    row["_rate_key"] = f"{row['proto']}:{laddr}->{raddr}"
        out.append(row)
    # listening sockets first, then by local port
    out.sort(key=lambda r: (r["status"] != "LISTEN", r["lport"], r["raddr"]))
    shown = out[:limit]
    _attach_conn_rates(shown)
    _attach_conn_seen(shown)
    for row in shown:
        row.pop("_rate_key", None)
    result = {"connections": shown}
    if rate_error:
        result["rate_error"] = rate_error
    return result


# Files that must never be offered for download. Source code is blocked because
# the owner asked; the credential/key files are blocked because they are the
# actually catastrophic ones (e.g. the wallet-encryption key).
_DL_BLOCK_EXT = {".py", ".pyc", ".pyo", ".pyw", ".pem", ".key"}
_DL_BLOCK_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
                   ".wallet_secret", ".session_secret", ".vault_key",
                   ".pgpass", ".netrc", "authorized_keys", "shadow", "gshadow"}
# Backups and renamed copies (id_rsa.bak, .vault_key.old, authorized_keys2)
# must not slip past an exact-name check.
_DL_BLOCK_STEMS = ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
                   ".wallet_secret", ".session_secret", ".vault_key",
                   ".pgpass", ".netrc", "authorized_keys", "ssh_host_")

# Whole trees that must never be downloadable: the panel's own install
# directory (it holds .vault_key, .env and the source) and the small set of
# places PostgreSQL keeps its data and credentials.
def _path_key(path):
    """A comparable absolute path. Case-folding only matters where a
    filesystem is case-insensitive (macOS/Windows); on Linux it just makes a
    blocklist slightly stricter, never looser."""
    return os.path.normcase(os.path.realpath(path)).casefold()


def _inside(path_key, prefix_key):
    """True when an already-keyed path is the prefix or below it.
    commonpath handles "/" and sibling names (/var/lib/postgresql2)."""
    try:
        return os.path.commonpath([path_key, prefix_key]) == prefix_key
    except ValueError:
        return False


def _real_prefixes(prefixes):
    return tuple(_path_key(p) for p in prefixes)


_DL_BLOCK_DIRS = _real_prefixes((
    os.path.dirname(os.path.abspath(__file__)),
    "/var/lib/postgresql",
    "/var/lib/postgres",
    "/var/lib/pgsql",
    "/var/db/postgres",
    "/usr/local/pgsql/data",
    "/usr/local/var/postgres",
    "/opt/homebrew/var/postgres",
))

def _download_blocked(path):
    full = os.path.realpath(path)
    b = os.path.basename(full).lower()
    _, ext = os.path.splitext(b)
    if ext in _DL_BLOCK_EXT:
        return True
    if b in _DL_BLOCK_NAMES:
        return True
    if b.startswith(_DL_BLOCK_STEMS):
        return True
    if "secret" in b or b.startswith(".env"):
        return True
    if b.startswith(("shadow.", "gshadow.")):
        return True
    if b.startswith("ssh_host_") and b.endswith("_key"):
        return True
    key = os.path.normcase(full).casefold()
    return any(_inside(key, prefix) for prefix in _DL_BLOCK_DIRS)


def _sandbox_root(root):
    """Normalize a sandbox prefix, or None for unrestricted access."""
    return os.path.realpath(root) if root else None


def _within(root, full):
    """True when an already-resolved path lies inside the sandbox.

    Both sides are passed through realpath before this runs, which is what
    stops a symlink planted inside the sandbox from pointing back out of it.
    """
    if not root:
        return True
    try:
        return os.path.commonpath([full, root]) == root
    except ValueError:
        return False


def _child_count(path, limit=1000):
    """Count direct children for the browser's item count. Stops at the limit
    so one huge folder cannot hold up the listing."""
    count = 0
    try:
        with os.scandir(path) as it:
            for _ in it:
                count += 1
                if count >= limit:
                    return count, True
    except OSError:
        return None, False
    return count, False


def list_dir(path=None, root=None, trusted=False):
    """Read-only directory listing for the file browser. Folders first, then
    files; each file is flagged downloadable unless it is source or a secret.

    When root is set the listing is confined to that subtree: a path outside it
    is refused, and the parent link stops at the sandbox instead of walking up
    into the rest of the filesystem. trusted skips the secret/source blocklist
    for an admin, or for a staff member confined to their own home.
    """
    root = _sandbox_root(root)
    base = os.path.realpath(os.path.expanduser(path or root or "/"))
    if not _within(root, base):
        return {"error": "Outside your permitted area", "path": root,
                "parent": None, "entries": []}
    if not os.path.isdir(base):
        return {"error": "Not a directory", "path": base, "parent": None, "entries": []}
    try:
        names = os.listdir(base)
    except PermissionError:
        parent = os.path.dirname(base)
        return {"error": "Permission denied", "path": base,
                "parent": parent if _within(root, parent) and base != (root or "/") else None,
                "entries": []}
    entries = []
    for name in names:
        full = os.path.join(base, name)
        try:
            is_dir = os.path.isdir(full)
            is_link = os.path.islink(full)
            if is_dir:
                count, count_truncated = _child_count(full)
                size_h = ("" if count is None else
                          f"{count}{'+' if count_truncated else ''} "
                          f"item{'s' if count != 1 or count_truncated else ''}")
                size = 0
            else:
                count, count_truncated = None, False
                size = os.path.getsize(full)
                size_h = _human_bytes(size)
            link_target_ok = (not is_link) or _within(root, os.path.realpath(full))
            entries.append({
                "name": name,
                "path": full,
                "is_dir": is_dir,
                "is_link": is_link,
                "count": count,
                "count_truncated": count_truncated,
                "size": size,
                "size_h": size_h,
                "downloadable": ((trusted and link_target_ok) or
                                 ((not is_link) and (not _download_blocked(full)))),
                "deletable": trusted or ((not is_link) and (not _delete_blocked(full))),
            })
        except Exception:
            continue
    entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
    top = root or "/"
    return {"path": base, "parent": (os.path.dirname(base) if base != top else None),
            "entries": entries}


def resolve_download(path, root=None, trusted=False):
    """Validate a download request. Returns (abspath, None) when allowed, or
    (None, reason) when the file is missing, blocked, or outside the sandbox."""
    root = _sandbox_root(root)
    full = os.path.realpath(os.path.expanduser(path or ""))
    if not _within(root, full):
        return None, "blocked"
    if not os.path.isfile(full):
        return None, "not_found"
    if not trusted and _download_blocked(full):
        return None, "blocked"
    return full, None


# Whole subtrees a delete must never touch, even for an admin, because a misclick
# here is not recoverable the way an accidental download is.
_DELETE_DENY_PREFIXES = _real_prefixes(
    ("/etc", "/boot", "/sys", "/proc", "/dev", "/bin", "/sbin",
     "/lib", "/lib64", "/usr", "/var/lib/postgresql", "/root",
     "/var/spool/cron", "/var/spool/at"))
_DELETE_DENY_EXACT = {_path_key(p) for p in ("/", "/root", "/home")}

def _input_path(path):
    """A normalized absolute path for a user-supplied path.

    normpath removes a trailing slash before the islink test. Without it
    "/home/user/link/" reports as a directory and the caller would operate on
    the link target instead of refusing the link.
    """
    raw = os.path.expanduser(path or "")
    return os.path.normpath(os.path.abspath(raw)) if raw else ""


def _delete_blocked(path):
    if _path_key(path) in _DELETE_DENY_EXACT:
        return True
    key = os.path.normcase(os.path.realpath(path)).casefold()
    if any(_inside(key, prefix) for prefix in _DELETE_DENY_PREFIXES):
        return True
    # Folders are deletable now. A folder that contains a protected tree must
    # not be removed as a whole, or deleting /var would take the database and
    # the install directory with it.
    if any(_inside(prefix, key)
           for prefix in (_DELETE_DENY_PREFIXES + _DL_BLOCK_DIRS)):
        return True
    return _download_blocked(path)  # never delete secrets, keys, or source either


def _tree_delete_blocked(path):
    """True when a tree holds an entry the delete blocklist protects."""
    for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
        for name in dirnames + filenames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            if _delete_blocked(full):
                return True
    return False


def resolve_delete(path, root=None, staff=False, trusted=False):
    """Validate a delete request. A folder is deleted with its contents, so
    the protected prefixes and the secret-file blocklist still apply unless the
    caller is trusted. Returns (abspath, None) or (None, reason)."""
    root = _sandbox_root(root)
    requested = _input_path(path)
    if not requested:
        return None, "not_found"
    full = os.path.realpath(requested)
    if not _within(root, full):
        return None, "blocked"
    if os.path.islink(requested):
        if not trusted:
            # Removing a link is not the same as removing what it points at.
            return None, "blocked"
        # A trusted caller may unlink the link itself. delete_file checks the
        # link again and removes the link, never the target.
        if not _within(root, requested):
            return None, "blocked"
        return requested, None
    if not os.path.exists(full):
        return None, "not_found"
    if not trusted and (_delete_blocked(full) or
                        (staff and _upload_staff_blocked(full))):
        return None, "blocked"
    return full, None


def delete_file(path, root=None, staff=False, trusted=False):
    full, reason = resolve_delete(path, root=root, staff=staff, trusted=trusted)
    if reason:
        return False, reason
    try:
        if os.path.islink(full):
            os.unlink(full)
        elif os.path.isdir(full):
            if not trusted and _tree_delete_blocked(full):
                return False, "protected_contents"
            shutil.rmtree(full)
        else:
            os.remove(full)
        return True, None
    except OSError as e:
        return False, str(e)


# --- file uploads ------------------------------------------------------------
# A file arrives as the raw request body, is streamed into a hidden temporary
# file in the destination directory, and is then hard-linked under its real
# name. Streaming keeps a large upload out of memory, and the hard link means
# the name appears only after the whole file is safely on disk.
MAX_UPLOAD_BYTES = 1024 * 1024 * 1024  # 1 GB

# The panel writes as root, so a staff account must not be able to aim an upload
# at a place where root or a service would later execute it. The admin already
# has a root terminal, so these extra destinations are refused for staff only.
_UPLOAD_STAFF_DENY_PREFIXES = (_DELETE_DENY_PREFIXES + _DL_BLOCK_DIRS +
                              _real_prefixes(("/root", "/var/spool/cron",
                                              "/var/spool/at")))


def _upload_staff_blocked(path):
    key = os.path.normcase(os.path.realpath(path)).casefold()
    return any(_inside(key, prefix) for prefix in _UPLOAD_STAFF_DENY_PREFIXES)


def resolve_upload(path, name, root=None, staff=False, trusted=False):
    """Validate an upload destination.

    Returns (directory, destination, None) when the name may be written into
    the requested directory, or (None, None, reason). The destination has to be
    a new file directly inside that directory and inside the sandbox. Existing
    names are refused rather than overwritten: choosing a file to upload is not
    the same decision as replacing one that is already there.
    """
    root = _sandbox_root(root)
    directory = os.path.realpath(os.path.expanduser(path or root or "/"))
    if not _within(root, directory):
        return None, None, "blocked"
    if staff and not trusted and _upload_staff_blocked(directory):
        return None, None, "blocked"
    if not os.path.isdir(directory):
        return None, None, "not_a_directory"
    if (not name or name in (".", "..") or "\x00" in name
            or "/" in name or "\\" in name):
        return None, None, "bad_name"
    if len(os.fsencode(name)) > 255:
        return None, None, "name_too_long"
    dest = os.path.join(directory, name)
    if os.path.lexists(dest):
        return None, None, "exists"
    real_dest = os.path.realpath(dest)
    if not _within(root, real_dest) or os.path.dirname(real_dest) != directory:
        return None, None, "blocked"
    return directory, dest, None


def finish_upload(fd, dest, owner=None):
    """Turn the open staging file into dest without following any symlink.

    The staging name lives in the folder being uploaded into, which for a
    staff account is a directory they own: they can unlink it and drop a
    symlink to /etc/shadow in its place while the body is still streaming.
    The old code then chmodded, chowned and hard-linked that name as root,
    which handed them the target. The data is read from the fd opened at
    mkstemp instead, and the destination is created with O_EXCL|O_NOFOLLOW,
    so a planted name is never followed. Returns (True, None) or
    (False, reason).
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    created = False
    try:
        out = os.open(dest, flags, 0o644)
        created = True
    except FileExistsError:
        return False, "exists"
    except OSError as e:
        if getattr(e, "errno", None) == errno.EEXIST:
            return False, "exists"
        return False, str(e)
    try:
        if owner:
            import pwd
            pw = pwd.getpwnam(owner)
            os.fchown(out, pw.pw_uid, pw.pw_gid)
        os.lseek(fd, 0, os.SEEK_SET)
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            sent = 0
            while sent < len(chunk):
                sent += os.write(out, chunk[sent:])
        return True, None
    except KeyError:
        if created:
            try:
                os.unlink(dest)
            except OSError:
                pass
        return False, "no_owner"
    except OSError as e:
        if created:
            try:
                os.unlink(dest)
            except OSError:
                pass
        return False, str(e)
    finally:
        try:
            os.close(out)
        except OSError:
            pass


# --- rename, move, copy, properties and folder archives ----------------------
# Every operation below resolves the source and destination through realpath and
# re-checks the same sandbox and blocklists a download or an upload uses. A
# rename must not turn a protected name into a downloadable one, and a copy must
# not carry a secret or a symlink into a public folder.
ARCHIVE_MAX_BYTES = 4 * 1024 ** 3
ARCHIVE_MAX_OUTPUT_BYTES = 2 * 1024 ** 3
ARCHIVE_MAX_FILES = 50000
COPY_MAX_BYTES = 8 * 1024 ** 3
COPY_MAX_FILES = 100000
PROPS_MAX_ENTRIES = 200000


class ArchiveTooLarge(Exception):
    """Raised while building an archive that is past its size or file cap."""


def _valid_entry_name(name):
    if not isinstance(name, str):
        return False
    if not name or name in (".", "..") or "\x00" in name:
        return False
    if "/" in name or "\\" in name:
        return False
    return len(os.fsencode(name)) <= 255


def _write_blocked(path, staff=False):
    """A path that must not be created, renamed or used as a destination."""
    if _download_blocked(path):
        return True
    if staff and _upload_staff_blocked(path):
        return True
    return False


def _chown_tree(path, owner):
    """Give a staff member's own files back to their system account."""
    if not owner:
        return
    try:
        import pwd
        pw = pwd.getpwnam(owner)
    except (KeyError, ImportError):
        return
    if os.path.islink(path):
        try:
            os.chown(path, pw.pw_uid, pw.pw_gid, follow_symlinks=False)
        except OSError:
            pass
        return
    # Open the object once and walk from that fd. A staff member owns the
    # folder these copies land in, so the name can be swapped for a symlink
    # between the islink test above and the walk; following the path then
    # would chown whatever it pointed at, as root. O_NOFOLLOW refuses that
    # and os.fwalk keeps every lookup relative to the directory we opened.
    try:
        top = os.open(path, os.O_RDONLY | os.O_NOFOLLOW
                      | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        try:
            top = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            return
        try:
            os.fchown(top, pw.pw_uid, pw.pw_gid)
        except OSError:
            pass
        finally:
            os.close(top)
        return
    try:
        os.fchown(top, pw.pw_uid, pw.pw_gid)
        for _, dirnames, filenames, dirfd in os.fwalk(
                ".", dir_fd=top, follow_symlinks=False):
            for name in dirnames + filenames:
                try:
                    os.chown(name, pw.pw_uid, pw.pw_gid,
                             dir_fd=dirfd, follow_symlinks=False)
                except OSError:
                    pass
    except OSError:
        pass
    finally:
        try:
            os.close(top)
        except OSError:
            pass


def resolve_rename(path, name, root=None, staff=False, trusted=False):
    """Validate a rename in place. Returns (source, destination, reason)."""
    root = _sandbox_root(root)
    requested = _input_path(path)
    if not requested:
        return None, None, "not_found"
    is_link = os.path.islink(requested)
    real = os.path.realpath(requested)
    if not _within(root, real):
        return None, None, "blocked"
    if is_link:
        if not trusted or not _within(root, requested):
            return None, None, "blocked"
        src = requested
    else:
        src = real
        if not os.path.exists(src):
            return None, None, "not_found"
    if not trusted and (_delete_blocked(real) or
                        (staff and _upload_staff_blocked(real))):
        return None, None, "blocked"
    if not _valid_entry_name(name):
        return None, None, "bad_name"
    dest = os.path.join(os.path.dirname(src), name)
    if dest == src:
        return src, src, None
    if os.path.lexists(dest):
        return None, None, "exists"
    if is_link:
        if not _within(root, dest):
            return None, None, "blocked"
        if not trusted and _write_blocked(dest, staff):
            return None, None, "blocked"
        return src, dest, None
    real_dest = os.path.realpath(dest)
    if os.path.dirname(real_dest) != os.path.dirname(src) or \
            not _within(root, real_dest):
        return None, None, "blocked"
    if not trusted and _write_blocked(real_dest, staff):
        return None, None, "blocked"
    return src, real_dest, None


def rename_path(path, name, root=None, staff=False, trusted=False, owner=None):
    src, dest, reason = resolve_rename(path, name, root=root, staff=staff,
                                       trusted=trusted)
    if reason:
        return False, reason
    if src == dest:
        return True, None
    try:
        os.rename(src, dest)
        _chown_tree(dest, owner)
        return True, None
    except OSError as e:
        return False, str(e)


def resolve_transfer(path, dest_dir, root=None, staff=False, move=False,
                     trusted=False):
    """Validate a copy or move into a folder. Returns (source, destination, reason)."""
    root = _sandbox_root(root)
    requested = _input_path(path)
    if not requested:
        return None, None, "not_found"
    is_link = os.path.islink(requested)
    real = os.path.realpath(requested)
    if not _within(root, real):
        return None, None, "blocked"
    if is_link and not trusted:
        return None, None, "blocked"
    src = requested if is_link else real
    if not is_link and not os.path.exists(src):
        return None, None, "not_found"
    if not trusted and (_write_blocked(real, staff) or
                        (move and _delete_blocked(real))):
        return None, None, "blocked"
    dest_dir = os.path.realpath(_input_path(dest_dir))
    if not _within(root, dest_dir):
        return None, None, "blocked"
    if staff and not trusted and _upload_staff_blocked(dest_dir):
        return None, None, "blocked"
    if not os.path.isdir(dest_dir):
        return None, None, "not_a_directory"
    if os.path.isdir(real) and _within(real, dest_dir):
        return None, None, "into_self"
    dest = os.path.join(dest_dir, os.path.basename(src))
    if os.path.lexists(dest):
        return None, None, "exists"
    real_dest = os.path.realpath(dest)
    if os.path.dirname(real_dest) != dest_dir or not _within(root, real_dest):
        return None, None, "blocked"
    if not trusted and _write_blocked(real_dest, staff):
        return None, None, "blocked"
    return src, real_dest, None


def _tree_unsafe_reason(path, trusted=False):
    """Why a tree cannot be copied safely, or None when it can."""
    if os.path.islink(path) and not trusted:
        return "blocked"
    if not os.path.isdir(path):
        return None
    files = 0
    total = 0
    for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
        for name in list(dirnames):
            full = os.path.join(dirpath, name)
            if not trusted and (os.path.islink(full) or _download_blocked(full)):
                return "blocked"
        for name in filenames:
            full = os.path.join(dirpath, name)
            if not trusted and (os.path.islink(full) or _download_blocked(full)):
                return "blocked"
            if os.path.islink(full):
                continue
            if not os.path.isfile(full):
                return "blocked"
            try:
                total += os.path.getsize(full)
            except OSError:
                continue
            files += 1
            if files > COPY_MAX_FILES or total > COPY_MAX_BYTES:
                return "too_large"
    return None


def _copy_tree(src, dest, trusted=False, owner=None):
    """Copy a file or tree. Returns (ok, reason)."""
    created = False
    try:
        if os.path.isdir(src):
            os.makedirs(dest)
            created = True
            for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
                rel = os.path.relpath(dirpath, src)
                target = dest if rel == "." else os.path.join(dest, rel)
                os.makedirs(target, exist_ok=True)
                for name in list(dirnames):
                    full = os.path.join(dirpath, name)
                    if os.path.islink(full):
                        if not trusted:
                            raise OSError("a symbolic link cannot be copied")
                        os.symlink(os.readlink(full), os.path.join(target, name))
                        dirnames.remove(name)
                        continue
                    os.makedirs(os.path.join(target, name), exist_ok=True)
                for name in filenames:
                    full = os.path.join(dirpath, name)
                    if os.path.islink(full):
                        if not trusted:
                            raise OSError("a symbolic link cannot be copied")
                        os.symlink(os.readlink(full), os.path.join(target, name))
                        continue
                    if not os.path.isfile(full):
                        raise OSError("an unsupported file cannot be copied")
                    shutil.copy2(full, os.path.join(target, name))
        else:
            try:
                out = open(dest, "xb")
            except FileExistsError:
                return False, "exists"
            created = True
            with out, open(src, "rb") as source:
                shutil.copyfileobj(source, out)
            shutil.copystat(src, dest)
        _chown_tree(dest, owner)
        return True, None
    except OSError as e:
        if created:
            try:
                if os.path.isdir(dest):
                    shutil.rmtree(dest)
                elif os.path.lexists(dest):
                    os.remove(dest)
            except OSError:
                pass
        return False, str(e)


def transfer_path(path, dest_dir, root=None, staff=False, mode="copy",
                  trusted=False, owner=None):
    """Copy or move a file or folder into another folder."""
    src, dest, reason = resolve_transfer(path, dest_dir, root=root, staff=staff,
                                         move=(mode == "move"), trusted=trusted)
    if reason:
        return False, reason
    if mode == "move":
        try:
            os.rename(src, dest)
            _chown_tree(dest, owner)
            return True, None
        except OSError as e:
            if e.errno != errno.EXDEV:
                return False, str(e)
            unsafe = _tree_unsafe_reason(src, trusted)
            if unsafe:
                return False, unsafe
            ok, detail = _copy_tree(src, dest, trusted, owner)
            if not ok:
                return False, detail
            try:
                if os.path.islink(src):
                    os.unlink(src)
                elif os.path.isdir(src):
                    shutil.rmtree(src)
                else:
                    os.remove(src)
            except OSError as e2:
                return False, f"copied, but the source could not be removed: {e2}"
            return True, None
    unsafe = _tree_unsafe_reason(src, trusted)
    if unsafe:
        return False, unsafe
    return _copy_tree(src, dest, trusted, owner)


def resolve_mkdir(path, name, root=None, staff=False, trusted=False):
    """Validate a new folder directly inside the requested directory."""
    root = _sandbox_root(root)
    parent = os.path.realpath(_input_path(path))
    if not _within(root, parent):
        return None, None, "blocked"
    if not os.path.isdir(parent):
        return None, None, "not_a_directory"
    if staff and not trusted and _upload_staff_blocked(parent):
        return None, None, "blocked"
    if not _valid_entry_name(name):
        return None, None, "bad_name"
    dest = os.path.join(parent, name)
    if os.path.lexists(dest):
        return None, None, "exists"
    real_dest = os.path.realpath(dest)
    if os.path.dirname(real_dest) != parent or not _within(root, real_dest):
        return None, None, "blocked"
    if not trusted and _write_blocked(real_dest, staff):
        return None, None, "blocked"
    return parent, dest, None


def mkdir_path(path, name, root=None, staff=False, trusted=False, owner=None):
    """Create one folder inside a directory."""
    parent, dest, reason = resolve_mkdir(path, name, root=root, staff=staff,
                                         trusted=trusted)
    if reason:
        return False, reason
    try:
        os.mkdir(dest)
        _chown_tree(dest, owner)
        return True, None
    except OSError as e:
        return False, str(e)


def _format_timestamp(ts):
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OSError):
        return ""


def path_properties(path, root=None, trusted=False):
    """Metadata for the properties panel, including a recursive folder size.

    Symlinks are described, not followed, and an unreadable child only makes
    the result partial instead of failing the whole request.
    """
    root = _sandbox_root(root)
    requested = _input_path(path)
    if not requested:
        return {"error": "not_found"}
    full = os.path.realpath(requested)
    if not _within(root, full):
        return {"error": "blocked"}
    if not os.path.lexists(requested):
        return {"error": "not_found"}
    is_link = os.path.islink(requested)
    try:
        st = os.lstat(requested)
    except OSError as e:
        return {"error": str(e)}
    is_dir = (not is_link) and os.path.isdir(full)
    has_birth = hasattr(st, "st_birthtime")
    created_ts = getattr(st, "st_birthtime", None)
    if created_ts is None:
        created_ts = st.st_ctime
    info = {
        "name": os.path.basename(full.rstrip(os.sep)) or full,
        "path": full,
        "is_dir": is_dir,
        "is_link": is_link,
        "type": "Folder" if is_dir else "Link" if is_link else "File",
        "size": st.st_size,
        "size_h": _human_bytes(st.st_size),
        "created_h": _format_timestamp(created_ts),
        "created_source": "birth" if has_birth else "changed",
        "modified_h": _format_timestamp(st.st_mtime),
        "protected": (not trusted) and bool(_download_blocked(full)),
        "files": 0,
        "dirs": 0,
        "items": 0,
        "truncated": False,
        "partial": False,
    }
    if is_link:
        try:
            info["link_target"] = os.readlink(requested)
        except OSError:
            pass
    if not is_dir:
        return info
    files = 0
    dirs = 0
    total = 0
    truncated = False
    partial = False
    stack = [full]
    while stack and not truncated:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    if entry.is_symlink():
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            dirs += 1
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            files += 1
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        partial = True
                    if files + dirs >= PROPS_MAX_ENTRIES:
                        truncated = True
                        break
        except OSError:
            partial = True
    info.update({
        "files": files,
        "dirs": dirs,
        "items": files + dirs,
        "size": total,
        "size_h": _human_bytes(total),
        "truncated": truncated,
        "partial": partial,
    })
    return info


def _archive_filename(full):
    base = os.path.basename(full.rstrip(os.sep)) or "archive"
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._-") or "archive"
    return safe + ".zip"


def build_archive(path, root=None, trusted=False):
    """Build a zip for a file or folder and return (tempfile, name, reason).

    The archive is written to an unnamed temporary file, so the caller can
    stream it and close it without leaving a path behind. Protected entries and
    symlinks are skipped unless the caller is trusted.
    """
    root = _sandbox_root(root)
    requested = _input_path(path)
    if not requested:
        return None, None, "not_found"
    full = os.path.realpath(requested)
    if not _within(root, full):
        return None, None, "blocked"
    if os.path.islink(requested) and not trusted:
        return None, None, "blocked"
    if not os.path.lexists(requested):
        return None, None, "not_found"
    if not trusted and _download_blocked(full):
        return None, None, "blocked"
    tmp = None
    try:
        tmp = tempfile.TemporaryFile(prefix="argus-archive-")
        with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED,
                             allowZip64=True) as zf:
            total = 0
            count = 0
            skipped = 0
            if os.path.isdir(full):
                parent = os.path.dirname(full.rstrip(os.sep)) or os.sep
                for dirpath, dirnames, filenames in os.walk(full, followlinks=False):
                    keep = []
                    for name in dirnames:
                        child = os.path.join(dirpath, name)
                        if os.path.islink(child) or \
                                (not trusted and _download_blocked(child)):
                            skipped += 1
                        else:
                            keep.append(name)
                    dirnames[:] = keep
                    for name in filenames:
                        child = os.path.join(dirpath, name)
                        if os.path.islink(child) or \
                                (not trusted and _download_blocked(child)) or \
                                not os.path.isfile(child):
                            skipped += 1
                            continue
                        try:
                            total += os.path.getsize(child)
                        except OSError:
                            skipped += 1
                            continue
                        count += 1
                        if count > ARCHIVE_MAX_FILES or total > ARCHIVE_MAX_BYTES:
                            raise ArchiveTooLarge()
                        zf.write(child, os.path.relpath(child, parent))
                        if tmp.tell() > ARCHIVE_MAX_OUTPUT_BYTES:
                            raise ArchiveTooLarge()
                if skipped:
                    zf.writestr(
                        ".argus-archive-note.txt",
                        f"{skipped} protected or symbolic-link item(s) were "
                        "left out of this archive.\n")
            else:
                total = os.path.getsize(full)
                if total > ARCHIVE_MAX_BYTES:
                    raise ArchiveTooLarge()
                zf.write(full, os.path.basename(full))
        if tmp.tell() > ARCHIVE_MAX_OUTPUT_BYTES:
            raise ArchiveTooLarge()
        tmp.seek(0)
        return tmp, _archive_filename(full), None
    except ArchiveTooLarge:
        if tmp is not None:
            tmp.close()
        return None, None, "too_large"
    except (OSError, zipfile.BadZipFile) as e:
        if tmp is not None:
            tmp.close()
        return None, None, str(e)


# --- Server launch configuration ---------------------------------------------
def get_server_config():
    """Return the (host, port) Main.py should bind, read from system_settings
    with the bootstrap defaults as a fallback. Never raises, a DB hiccup just
    yields the defaults so the server can still start."""
    host, port = DEFAULT_HOST, DEFAULT_PORT
    try:
        import DB
        host = DB.get_setting("server_host", DEFAULT_HOST) or DEFAULT_HOST
        raw_port = DB.get_setting("server_port", DEFAULT_PORT)
        port = int(raw_port) if raw_port else DEFAULT_PORT
    except Exception as e:
        logging.warning(f"System.get_server_config falling back to defaults: {e}")
    return host, port


def set_server_config(host, port):
    """Persist the chosen host/port. Validates inputs and writes to
    system_settings. Returns the normalized (host, port). Raises ValueError on
    bad input. Takes effect on the next Main.py restart (uvicorn binds at boot)."""
    host = (host or "").strip()
    if not host:
        raise ValueError("Host is required")
    # Allow 0.0.0.0, localhost, or a dotted IPv4 / hostname.
    if not _valid_host(host):
        raise ValueError(f"Invalid host: {host}")
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise ValueError("Port must be a number")
    if not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535")

    import DB
    DB.set_setting("server_host", host)
    DB.set_setting("server_port", port)
    return host, port


def _valid_host(host):
    import re
    if host in ("0.0.0.0", "localhost", "127.0.0.1", "::", "::1"):
        return True
    # IPv4
    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host):
        return all(0 <= int(o) <= 255 for o in host.split("."))
    # Hostname
    return bool(re.fullmatch(r"[A-Za-z0-9._-]+", host))


def server_config_view():
    """Convenience bundle for the Configuration tab UI."""
    host, port = get_server_config()
    return {
        "host": host,
        "port": port,
        "default_host": DEFAULT_HOST,
        "default_port": DEFAULT_PORT,
        "public_host": PUBLIC_HOST,
        "fallback_port": FALLBACK_PORT,
        "scheme": "http",
    }
