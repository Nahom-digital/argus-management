"""Process control shared by the CPU, Memory and Network detail views.

Every destructive process action in the panel goes through this module so the
safety rules live in one place: which pids can never be touched, how a tree is
stopped, and what "high", "mid" and "low" mean. The functions are plain and
blocking; callers run them off the event loop with asyncio.to_thread.

The panel runs as root on production. That makes kill, negative nice and other
users' /proc files work, but it also means a bad pid argument could end the
panel or the host. validate_pid() is deliberately the first line of every
public function.
"""

import os
import signal
import time

LEVELS = {"high": -10, "mid": 0, "low": 10}
LEVEL_LABELS = {"high": "High", "mid": "Normal", "low": "Low"}
DEFAULT_LEVEL = "mid"
GRACE_SECONDS = 3.0


class ProcError(Exception):
    """A refusal or a failure with a sentence that is safe to show the user."""


def _psutil():
    import psutil
    return psutil


def is_root():
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def level_nice(level):
    """Map the three UI levels to a nice value. Unknown levels are refused, so a
    typo can never silently land on a scheduler class nobody asked for."""
    key = str(level or "").strip().lower()
    if key not in LEVELS:
        raise ProcError("Priority must be high, mid or low.")
    return LEVELS[key]


def nice_level(nice):
    """Nearest UI level for an existing nice value."""
    try:
        nice = int(nice)
    except (TypeError, ValueError):
        return DEFAULT_LEVEL
    if nice <= -5:
        return "high"
    if nice >= 5:
        return "low"
    return "mid"


def _protected_pids():
    """Pids no action may touch. pid 1 is the init system, 0 is the kernel
    scheduler and os.getpid() is this panel. Denying the panel's parent keeps a
    developer run from killing the shell that started it."""
    protected = {0, 1, os.getpid()}
    try:
        protected.add(os.getppid())
    except Exception:
        pass
    return protected


_CRITICAL_EXE_NAMES = frozenset({
    "systemd", "init", "sshd", "postgres", "nginx", "dockerd",
    "containerd", "dbus-daemon", "systemd-journald", "systemd-logind",
    "systemd-udevd", "cron", "crond", "login", "su", "sudo",
    "polkitd", "networkmanager", "snapd", "auditd", "rsyslogd",
    "haveged", "unattended-upgr",
})


def _panel_cmdline():
    try:
        with open("/proc/self/cmdline", "rb") as f:
            raw = f.read(8192)
        return raw.replace(b"\0", b" ").decode("utf-8", "replace").strip()
    except OSError:
        return ""


_PANEL_CMDLINE = _panel_cmdline()


def priority_allowed(exe, cmd):
    """Whether a process may be reprioritised or saved as a priority rule.

    The scheduler is shared. Letting a manager pin or deprioritise the SSH
    daemon, the database, the web server or the panel itself is a much larger
    action than changing one application, so those names are refused. The
    panel's own script and every worker running it are refused too.
    """
    exe = str(exe or "").strip()
    cmd = str(cmd or "").strip()
    base = ""
    if exe:
        try:
            base = os.path.basename(os.path.realpath(exe)).lower()
        except OSError:
            base = os.path.basename(exe).lower()
    if base in _CRITICAL_EXE_NAMES:
        return False
    if cmd and "management.py" in cmd and "--serve" in cmd:
        return False
    if _PANEL_CMDLINE and cmd and cmd == _PANEL_CMDLINE:
        return False
    return True


def validate_pid(pid):
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        raise ProcError("That process id is not a number.")
    if pid <= 1:
        raise ProcError("The system and kernel processes cannot be controlled from here.")
    if pid in _protected_pids():
        raise ProcError("That process is part of the panel and cannot be controlled.")
    psutil = _psutil()
    if not psutil.pid_exists(pid):
        raise ProcError("That process is no longer running.")
    return pid


def process_info(pid):
    """A small, safe summary. Individual reads are guarded because a process can
    exit or lose permissions between the check and the read."""
    pid = validate_pid(pid)
    psutil = _psutil()
    try:
        p = psutil.Process(pid)
        with p.oneshot():
            info = {
                "pid": pid,
                "name": p.name(),
                "user": "",
                "exe": "",
                "cmd": "",
                "ppid": None,
                "state": "",
                "threads": None,
                "nice": None,
                "started": None,
                "started_h": "-",
                "cpu": None,
                "mem": None,
                "rss": None,
                "vms": None,
                "pss": None,
                "uss": None,
            }
            try:
                info["user"] = p.username()
            except (psutil.AccessDenied, OSError):
                pass
            try:
                info["exe"] = p.exe()
            except (psutil.AccessDenied, OSError):
                pass
            try:
                info["cmd"] = " ".join(p.cmdline())
            except (psutil.AccessDenied, OSError):
                pass
            try:
                info["ppid"] = p.ppid()
            except (psutil.AccessDenied, OSError):
                pass
            try:
                info["state"] = p.status()
            except (psutil.AccessDenied, OSError):
                pass
            try:
                info["threads"] = p.num_threads()
            except (psutil.AccessDenied, OSError):
                pass
            try:
                info["nice"] = p.nice()
            except (psutil.AccessDenied, OSError):
                pass
            try:
                started = p.create_time()
                info["started"] = started
                info["started_h"] = time.strftime("%Y-%m-%d %H:%M:%S",
                                                  time.localtime(started))
            except (psutil.AccessDenied, OSError):
                pass
            try:
                info["cpu"] = round(p.cpu_percent(None), 1)
            except (psutil.AccessDenied, OSError):
                pass
            try:
                info["mem"] = round(p.memory_percent(), 1)
            except (psutil.AccessDenied, OSError):
                pass
            try:
                mem = p.memory_full_info()
                info["rss"] = getattr(mem, "rss", None)
                info["vms"] = getattr(mem, "vms", None)
                info["pss"] = getattr(mem, "pss", None)
                info["uss"] = getattr(mem, "uss", None)
            except (psutil.AccessDenied, OSError, AttributeError):
                pass
            return info
    except psutil.NoSuchProcess:
        raise ProcError("That process is no longer running.")
    except psutil.AccessDenied:
        raise ProcError("The panel does not have permission to inspect that process.")
    except ProcError:
        raise
    except Exception:
        raise ProcError("That process could not be read.")


def _tree_pids(pid):
    """Every descendant first, then the process itself. Killing children before
    the parent stops a supervisor from restarting them while we work."""
    psutil = _psutil()
    try:
        parent = psutil.Process(pid)
        children = parent.children(recursive=True)
    except psutil.NoSuchProcess:
        return []
    except psutil.AccessDenied:
        raise ProcError("The panel does not have permission to read that process tree.")
    protected = _protected_pids()
    ordered = [p.pid for p in reversed(children) if p.pid not in protected]
    if pid not in protected:
        ordered.append(pid)
    return ordered


def _signal(pids, sig):
    psutil = _psutil()
    sent = []
    for target in pids:
        try:
            os.kill(target, sig)
            sent.append(target)
        except ProcessLookupError:
            continue
        except PermissionError:
            raise ProcError("The panel does not have permission to stop that process.")
        except OSError as e:
            raise ProcError("The process could not be signalled: " + str(e))
    return sent


def kill_process(pid, tree=False, grace=GRACE_SECONDS, expected_start=None):
    """Stop a process politely, then firmly if it ignores SIGTERM.

    Returns a report the UI can show. The wait is bounded so a stuck process
    cannot hold a request open longer than the grace period. expected_start is
    the create_time the browser showed; a pid that was reused by another
    process between the list and the click is refused instead of killed.
    """
    pid = validate_pid(pid)
    psutil = _psutil()
    if expected_start is not None:
        try:
            actual = psutil.Process(pid).create_time()
        except psutil.NoSuchProcess:
            raise ProcError("That process is no longer running.")
        except psutil.AccessDenied:
            raise ProcError("The panel cannot verify that process identity.")
        try:
            matches = abs(float(actual) - float(expected_start)) < 1.0
        except (TypeError, ValueError):
            matches = False
        if not matches:
            raise ProcError("That process changed since the list was read. "
                            "Refresh and try again.")
    targets = _tree_pids(pid) if tree else [pid]
    if not targets:
        raise ProcError("That process is no longer running.")
    _signal(targets, signal.SIGTERM)
    procs = []
    for target in targets:
        try:
            procs.append(psutil.Process(target))
        except psutil.NoSuchProcess:
            continue
        except psutil.AccessDenied:
            continue
    alive = []
    if procs:
        _, alive = psutil.wait_procs(procs, timeout=max(0.2, float(grace)))
    forced = []
    if alive:
        forced = _signal([p.pid for p in alive], signal.SIGKILL)
        psutil.wait_procs(alive, timeout=1.0)
    return {"ok": True, "pid": pid, "tree": bool(tree), "pids": targets,
            "forced": forced, "signal": "KILL" if forced else "TERM"}


def set_priority(pid, level):
    pid = validate_pid(pid)
    nice = level_nice(level)
    try:
        current = os.getpriority(os.PRIO_PROCESS, pid)
    except (OSError, AttributeError):
        current = None
    try:
        os.setpriority(os.PRIO_PROCESS, pid, nice)
    except PermissionError:
        raise ProcError("Changing priority needs the panel to run as root.")
    except OSError as e:
        raise ProcError("Priority could not be changed: " + str(e))
    return {"ok": True, "pid": pid, "level": level, "nice": nice,
            "previous": current}
