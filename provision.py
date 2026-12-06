# Installing what is missing, from the panel, while it is running.
#
# A feature that needs a package the machine does not have used to end in a
# sentence telling the operator to go and install it. This module is the answer
# to that: the panel installs it, reports what it did, and the feature carries
# on. Nothing here is interactive, so a job either completes or says why it
# could not, and no request ever waits on apt.
#
# The one rule that matters for safety: no string from a request ever reaches a
# command line. A caller names a component from COMPONENTS, and the component
# names its own packages. Everything runs as a fixed argv list, never a shell.
#
# Progress is part of the contract. A package install takes minutes and prints
# hundreds of lines, so the command output is streamed into a rolling buffer
# while it runs and the page reads steps, a percentage and the last lines on
# every poll. Without that the interface can only say "installing..." and a
# stalled install looks exactly like a working one.
import os
import re
import shutil
import signal
import subprocess
import threading
import time

APT_TIMEOUT = 1800
LOG_LINES = 80
LOG_WIDTH = 240


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def escalation():
    """The prefix that runs a package manager, or None when nothing can.

    `sudo -n` only: a password prompt in a background job would hang forever
    with nobody to type into it, so a machine that would ask is treated the
    same as one that refuses.
    """
    if is_root():
        return []
    if shutil.which("sudo") and _run(["sudo", "-n", "true"], timeout=15)[0] == 0:
        return ["sudo", "-n"]
    return None


# ------------------------------------------------------------------ running
def run_stream(args, timeout=120, env=None, cwd=None, on_line=None):
    """Run a command and hand each output line to on_line as it arrives.

    subprocess.run keeps everything in memory and returns it at the end, which
    is why a long install reported nothing until it finished. Reading the pipe
    line by line is what makes progress visible, and keeping only a bounded
    copy is what stops a noisy pull from eating memory.

    A timeout kills the process rather than waiting for it: an install that
    never finishes must not hold the job forever.
    """
    try:
        # Its own session so a timeout can take the whole process group with it.
        # apt and docker both spawn children, and killing only the parent can
        # leave a child holding the pipe open forever.
        proc = subprocess.Popen(args, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True,
                                errors="replace", bufsize=1, env=env, cwd=cwd,
                                start_new_session=hasattr(os, "setsid"))
    except OSError as e:
        return 126, str(e)

    lines = []
    timed_out = {"yes": False}

    def stop():
        timed_out["yes"] = True
        try:
            if hasattr(os, "killpg"):
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            else:
                proc.kill()
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass

    timer = threading.Timer(max(1, timeout), stop)
    timer.daemon = True
    timer.start()
    try:
        for line in proc.stdout:
            line = line.rstrip("\r\n")
            if not line:
                continue
            lines.append(line)
            if len(lines) > 400:
                del lines[:200]
            if on_line is not None:
                try:
                    on_line(line)
                except Exception:            # pragma: no cover, defensive
                    pass
        rc = proc.wait()
    finally:
        timer.cancel()
        try:
            proc.stdout.close()
        except OSError:
            pass
    if timed_out["yes"]:
        return 124, f"{args[0]} did not finish within {timeout}s."
    return rc, "\n".join(lines)


def _run(args, timeout=120, env=None):
    return run_stream(args, timeout=timeout, env=env)


def _apt_env():
    return dict(os.environ, DEBIAN_FRONTEND="noninteractive",
                APT_LISTCHANGES_FRONTEND="none", LC_ALL="C")


# --------------------------------------------------------------- the checks
def _compose_present():
    if shutil.which("docker") and _run(["docker", "compose", "version"], timeout=30)[0] == 0:
        return True
    return bool(shutil.which("docker-compose"))


def _docker_present():
    return bool(shutil.which("docker"))


def _docker_running():
    return _docker_present() and _run(
        ["docker", "info", "--format", "{{.ServerVersion}}"], timeout=30)[0] == 0


def _jail_present():
    return bool(shutil.which("bwrap"))


def _git_present():
    return bool(shutil.which("git"))


# ---------------------------------------------------------- the components
#
# `packages` is a list of alternatives, tried in order until one installs and
# the check passes. Distributions disagree about what Docker and Compose are
# called, and guessing wrong should cost a failed package run, not the feature.
COMPONENTS = {
    "docker": {
        "label": "Docker",
        "why": "mailcow runs as a set of containers, so it needs a container engine.",
        "packages": (("docker.io",), ("docker-ce", "docker-ce-cli", "containerd.io"),
                     ("docker",), ("moby-engine",)),
        # Installed is the binary being there; usable is its daemon answering.
        # Splitting the two is what lets a stopped daemon be started instead of
        # being reported as a missing package.
        "check": _docker_present,
        "ready": _docker_running,
        "services": ("docker",),
    },
    "compose": {
        "label": "Docker Compose",
        "why": "mailcow is defined as a compose project, so it is started with compose.",
        "packages": (("docker-compose-plugin",), ("docker-compose-v2",),
                     ("docker-compose",)),
        "check": _compose_present,
        "services": (),
    },
    "git": {
        "label": "Git",
        "why": "mailcow is fetched from its own repository, which needs git.",
        "packages": (("git",),),
        "check": _git_present,
        "services": (),
    },
    "jail": {
        "label": "Bubblewrap",
        "why": ("a limited terminal is confined with it, so a staff account "
                "cannot walk out of its own home directory."),
        "packages": (("bubblewrap",),),
        "check": _jail_present,
        "services": (),
    },
}


def present(component):
    spec = COMPONENTS.get(component)
    return bool(spec) and bool(spec["check"]())


def missing():
    """The components this machine does not have, in install order."""
    return [key for key in COMPONENTS if not present(key)]


def _package_manager():
    for mgr in ("apt-get", "dnf", "yum", "pacman", "zypper", "apk"):
        if shutil.which(mgr):
            return mgr
    return ""


# ------------------------------------------------------------- the progress
class Progress:
    """The steps and the rolling log a background job exposes.

    Kept in one small object so provision and mailcow report the same shape
    and the page has one renderer. Every method takes the lock, because the
    worker thread writes while the request thread reads.
    """

    def __init__(self, keep=LOG_LINES):
        self._lock = threading.Lock()
        self._keep = keep
        self.steps = []
        self.lines = []
        self.label = ""

    def reset(self, steps=()):
        with self._lock:
            self.steps = [{"label": str(s), "state": "pending"} for s in steps]
            self.lines = []
            self.label = ""

    def mark(self, label, state="done"):
        label = str(label)
        with self._lock:
            for step in self.steps:
                if step["label"] != label:
                    continue
                if step["state"] == state:
                    return
                if step["state"] in ("pending", "running"):
                    step["state"] = state
                    break
            else:
                self.steps.append({"label": label, "state": state})
            if state == "running":
                self.label = label
            elif self.label == label:
                self.label = ""

    def log(self, line):
        text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", str(line or ""))
        text = re.sub(r"\s+", " ", text).strip()[:LOG_WIDTH]
        if not text:
            return
        with self._lock:
            self.lines.append(text)
            del self.lines[:-self._keep]

    def finish(self):
        """Anything still pending was not needed. Saying so beats a spinner
        that never reaches the end and leaves the operator guessing."""
        with self._lock:
            for step in self.steps:
                if step["state"] == "pending":
                    step["state"] = "skipped"
            self.label = ""

    def state(self):
        with self._lock:
            steps = [dict(s) for s in self.steps]
            done = sum(1 for s in steps if s["state"] in ("done", "skipped"))
            total = len(steps)
            return {"steps": steps, "step": self.label,
                    "percent": int(done * 100 / total) if total else 0,
                    "log": list(self.lines)}


# ------------------------------------------------------------ installing
_index = {"done": False}


def _install_packages(packages, report=None):
    """(rc, output) for one alternative. apt is the only manager given its own
    treatment because it is the only one that needs an index refresh first."""
    mgr = _package_manager()
    sudo = escalation()
    if sudo is None:
        return 1, ("this panel cannot install packages: it is not running as "
                   "root and sudo would ask for a password.")
    if not mgr:
        return 1, "no package manager this panel knows how to drive was found."

    def line(text):
        if report is not None:
            report(text)

    if mgr == "apt-get":
        if not _index["done"]:
            rc, out = run_stream(sudo + ["apt-get", "update", "-qq"], timeout=900,
                                 env=_apt_env(), on_line=line)
            _index["done"] = rc == 0
            if rc != 0:
                return rc, out
        return run_stream(sudo + ["apt-get", "install", "-y", "--no-install-recommends",
                                  "-o", "Dpkg::Progress-Fancy=0",
                                  "-o", "APT::Color=0"] + list(packages),
                          timeout=APT_TIMEOUT, env=_apt_env(), on_line=line)
    if mgr == "pacman":
        return run_stream(sudo + ["pacman", "-Sy", "--noconfirm"] + list(packages),
                          timeout=APT_TIMEOUT, on_line=line)
    if mgr == "zypper":
        return run_stream(sudo + ["zypper", "--non-interactive", "install"]
                          + list(packages), timeout=APT_TIMEOUT, on_line=line)
    if mgr == "apk":
        return run_stream(sudo + ["apk", "add"] + list(packages),
                          timeout=APT_TIMEOUT, on_line=line)
    return run_stream(sudo + [mgr, "install", "-y"] + list(packages),
                      timeout=APT_TIMEOUT, on_line=line)


def _start_services(names):
    sudo = escalation()
    if sudo is None:
        return
    for name in names:
        if shutil.which("systemctl"):
            _run(sudo + ["systemctl", "enable", "--now", name], timeout=120)
        elif shutil.which("service"):
            # A container or a non-systemd image still has init scripts.
            _run(sudo + ["service", name, "start"], timeout=120)


def _make_usable(spec, progress=None):
    """Installed is not the same as working: a daemon can be there and stopped.
    Start what the component needs, give it a moment, and report honestly."""
    ready = spec.get("ready")
    start = f"Start {spec['label']}"
    if ready is None:
        return True, f"{spec['label']} is installed."
    if ready():
        if progress and spec.get("services"):
            progress.mark(start, "skipped")
        return True, f"{spec['label']} is installed and running."
    if progress:
        progress.mark(start, "running")
    _start_services(spec.get("services", ()))
    # Thirty seconds rather than ten: a freshly installed daemon on a slow disk
    # can take a while to answer, and giving up early is what makes an operator
    # believe the install failed when it did not.
    for _ in range(30):
        if ready():
            if progress:
                progress.mark(start, "done")
            return True, f"{spec['label']} is installed and its service is running."
        time.sleep(1)
    if progress:
        progress.mark(start, "failed")
    return False, (f"{spec['label']} is installed but not answering. Its service "
                   "may need starting by hand.")


def ensure(component, progress=None):
    """Install one component if it is not already here. (ok, detail).

    Blocking, and slow: an image-less docker install is a few hundred megabytes.
    Call it from a background job, never from a request.
    """
    spec = COMPONENTS.get(component)
    if not spec:
        return False, "unknown component"
    label = spec["label"]
    check = f"Check {label}"
    if progress:
        progress.mark(check, "running")
    install = f"Install {label}"
    if spec["check"]():
        if progress:
            progress.mark(check, "done")
            progress.mark(install, "skipped")
        return _make_usable(spec, progress)
    if progress:
        progress.mark(check, "done")
        progress.mark(install, "running")
    tried = []
    for packages in spec["packages"]:
        if progress:
            progress.log(f"trying {' '.join(packages)}")
        rc, out = _install_packages(packages,
                                    report=progress.log if progress else None)
        if rc == 0 and spec["check"]():
            if progress:
                progress.mark(install, "done")
            ok, detail = _make_usable(spec, progress)
            if ok:
                return True, f"installed {label} ({' '.join(packages)})."
            # The package is on the machine, so another spelling of it will
            # not help. Report why the daemon is not usable and stop.
            tried.append(f"{' '.join(packages)}: {detail}")
            break
        if rc == 0:
            tried.append(f"{' '.join(packages)}: installed, but {label} "
                         "is still not on this machine")
            continue
        tried.append(f"{' '.join(packages)}: {out.strip().splitlines()[-1][:200]}"
                     if out.strip() else f"{' '.join(packages)}: failed")
    if progress:
        progress.mark(install, "failed" if not spec["check"]() else "done")
    return False, f"could not install {label}: " + "; ".join(tried[:3])


def ensure_all(components, progress=None):
    """Install several in order, stopping at the first that will not go on.
    (ok, detail) with one line per component."""
    lines = []
    for name in components:
        ok, detail = ensure(name, progress)
        lines.append(detail)
        if not ok:
            return False, "\n".join(lines)
    return True, "\n".join(lines)


def plan(components):
    """The step labels an install of these components will walk through.

    Worked out up front so the page can show the whole path, instead of
    revealing one line at a time with no idea how much is left. A step that
    turns out to be unnecessary is marked skipped rather than removed, so the
    percentage still reaches the end.
    """
    out = []
    for key in components:
        spec = COMPONENTS.get(key)
        if not spec:
            continue
        out.append(f"Check {spec['label']}")
        out.append(f"Install {spec['label']}")
        if spec.get("services"):
            out.append(f"Start {spec['label']}")
    return out


# ------------------------------------------------------------- the job
# One installation at a time, polled by the page, in the same shape as the
# mailcow and Cloudflare jobs so the front end has one pattern to follow.
_state = {"action": "", "started": 0.0, "done": True, "ok": True,
          "output": "", "error": ""}
_progress = Progress()
_lock = threading.Lock()


def job_state():
    with _lock:
        state = {"action": _state["action"], "busy": not _state["done"],
                 "ok": _state["ok"], "error": _state["error"],
                 "output": _state["output"][-4000:],
                 "seconds": int(time.time() - _state["started"]) if _state["started"] else 0}
    state.update(_progress.state())
    return state


def install_async(components):
    """Start installing. (started, message)."""
    wanted = [c for c in components if c in COMPONENTS]
    if not wanted:
        return False, "Nothing to install."
    labels = ", ".join(COMPONENTS[c]["label"] for c in wanted)
    with _lock:
        if not _state["done"]:
            return False, f"Already busy with {_state['action']}."
        _state.update({"action": f"installing {labels}", "started": time.time(),
                       "done": False, "ok": True, "output": "", "error": ""})
    _index["done"] = False
    _progress.reset(plan(wanted))

    def work():
        try:
            ok, detail = ensure_all(wanted, _progress)
        except Exception as e:                       # pragma: no cover, defensive
            ok, detail = False, f"{type(e).__name__}: {e}"
        _progress.finish()
        with _lock:
            _state.update({"done": True, "ok": ok,
                           "output": "\n".join(_progress.state()["log"])[-4000:],
                           "error": "" if ok else detail.strip()[-400:]})

    threading.Thread(target=work, daemon=True).start()
    return True, f"Installing {labels}."
