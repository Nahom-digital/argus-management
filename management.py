#!/usr/bin/env python3
# management.py, the one-command front door for the Argus Management panel.
#
#   python3 management.py             interactive setup wizard, then run
#   python3 management.py --service   install + start the systemd service, then exit
#   python3 management.py --serve     run in the foreground from deploy.json (systemd calls this)
#   python3 management.py --status    show the service / config status
#   python3 management.py --delete    uninstall: service, database, config and this directory
#   python3 management.py --setup     force the wizard even without a TTY
#
# This file is deliberately self-sufficient: it needs nothing but a stock
# Python 3 interpreter. It installs its own Python dependencies (working around
# Debian/Kali's PEP-668 "externally-managed-environment" refusal, falling back
# to a private virtualenv when the system refuses outright), makes sure a
# PostgreSQL server is installed and running, finds a privileged way into that
# server even when the configured role does not exist yet, then provisions the
# database, the schema, and the panel's admin account.
#
# The FastAPI app itself lives in panel.py; this file is only the deployment
# front door so the whole thing ships as one easy-to-run app.

import os
import re
import sys
import glob
import json
import time
import stat
import errno
import shlex
import shutil
import socket
import getpass
import hashlib
import platform
import secrets
import tempfile
import subprocess

# Standard library only, so importing these before the dependency bootstrap is safe.
import recovery
import ssh_vault
import panel_users
import provision
import cloudflare_tunnel
import firewall
import mail
import identity

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(HERE, "deploy.json")
ENV_PATH = os.path.join(HERE, ".env")
VENV_DIR = os.path.join(HERE, ".venv")
SERVICE_NAME = "argus-management"
UNIT_PATH = f"/etc/systemd/system/{SERVICE_NAME}.service"
TUNNEL_SERVICE_NAME = "argus-tunnel"
TUNNEL_UNIT_PATH = f"/etc/systemd/system/{TUNNEL_SERVICE_NAME}.service"
UPGRADE_REPO_URL = "https://github.com/Nahom-digital/argus-management.git"
UPGRADE_REPO_BRANCH = "main"
UPGRADE_BACKUP_BRANCH = "argus-copy-backup"

# Everything under HERE that belongs to a deployment. The whole directory is
# removed at the end, but wiping these first guarantees credentials are gone
# even if a source-tree removal is refused by the filesystem.
DELETE_LOCAL_STATE = (
    ".env", "deploy.json", ".recovery", ".session_secret", ".wallet_secret",
    ".vault_key", "id_ed25519", "id_ed25519.pub", ".venv", "__pycache__",
    ".pytest_cache",
)
PROTECTED_DB_ROLES = {"postgres"}

CONNECT_TIMEOUT = 5          # seconds for a single PostgreSQL connection attempt
SEP = "\x1f"                 # ASCII unit separator, psql field delimiter

DEFAULTS = {
    "db_host": "127.0.0.1",
    "db_port": 5432,
    "db_user": "argus",
    "db_password": "",
    "db_name": "argus",
    "host": "127.0.0.1",
    "port": 8080,
    "base_path": "",         # "" -> served at the domain root (e.g. a subdomain)
}


# --------------------------------------------------------------------------- #
# terminal helpers
# --------------------------------------------------------------------------- #
_TTY = sys.stdout.isatty()

def _c(text, code):
    return f"\033[{code}m{text}\033[0m" if _TTY else str(text)

def banner():
    print()
    print(_c("  ARGUS · Management panel, deployment setup", "1;36"))
    print(_c("  " + "─" * 46, "2;36"))

def head(text):
    print("\n" + _c("── " + text + " " + "─" * max(3, 58 - len(text)), "1;36"))

def ok(text):
    print(_c("  ✓ ", "1;32") + str(text))

def warn(text):
    print(_c("  ! ", "1;33") + str(text))

def err(text):
    print(_c("  ✗ ", "1;31") + str(text))

def info(text):
    print(_c("    " + str(text), "2;37"))

def step(text):
    print(_c("  · ", "1;34") + str(text))

def ask(prompt, default=None):
    suffix = f" [{default}]" if default not in (None, "") else ""
    try:
        val = input(_c("  » ", "1;35") + prompt + suffix + ": ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        err("setup cancelled")
        sys.exit(130)
    return val or (default if default is not None else "")

def ask_secret(prompt, allow_empty=False):
    while True:
        try:
            val = getpass.getpass(_c("  » ", "1;35") + prompt + ": ")
        except (EOFError, KeyboardInterrupt):
            print()
            err("setup cancelled")
            sys.exit(130)
        if val or allow_empty:
            return val
        warn("a value is required")

def ask_yes(prompt, default=False):
    d = "Y/n" if default else "y/N"
    while True:
        val = ask(f"{prompt} ({d})", "").lower()
        if not val:
            return default
        if val in ("y", "yes"):
            return True
        if val in ("n", "no"):
            return False
        warn("please answer y or n")


# --------------------------------------------------------------------------- #
# process helpers
# --------------------------------------------------------------------------- #
def run(cmd, timeout=600, cwd=None, env=None, capture=True, stdin_input=None):
    """Run a command, never raising. Returns (returncode, stdout, stderr)."""
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            input=stdin_input,
            timeout=timeout,
            text=True,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
        )
        return proc.returncode, (proc.stdout or ""), (proc.stderr or "")
    except FileNotFoundError:
        return 127, "", f"{cmd[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"{cmd[0]}: timed out after {timeout}s"
    except Exception as e:                                   # pragma: no cover
        return 1, "", str(e)

def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0

def have_sudo():
    return shutil.which("sudo") is not None

def sudo_prefix():
    """Command prefix that escalates to root, or [] when we already are root."""
    if is_root():
        return []
    if have_sudo():
        return ["sudo"]
    return []

def can_escalate():
    return is_root() or have_sudo()

def sudo_is_cached():
    """True when sudo runs without prompting (root, NOPASSWD, or cached ticket)."""
    if is_root():
        return True
    if not have_sudo():
        return False
    rc, _, _ = run(["sudo", "-n", "true"], timeout=10)
    return rc == 0

def prime_sudo(reason):
    """Ask for the sudo password once, up front, so later steps don't stall."""
    if sudo_is_cached():
        return True
    if not have_sudo() or not sys.stdin.isatty():
        return False
    info(f"sudo is needed to {reason}")
    rc, _, _ = run(["sudo", "-v"], timeout=120, capture=False)
    return rc == 0


# --------------------------------------------------------------------------- #
# 1. Python dependency bootstrap
# --------------------------------------------------------------------------- #
# The panel needs a handful of third-party packages. Rather than making the
# operator fight `pip install -r requirements.txt` on a distro that refuses to
# touch the system site-packages, we install them ourselves and escalate through
# progressively more forceful strategies until one sticks.

# import name -> (pip specs, distro package names)
DEPENDENCIES = (
    ("psycopg2",   ("psycopg2-binary",), ("python3-psycopg2",)),
    ("fastapi",    ("fastapi",),         ("python3-fastapi",)),
    ("starlette",  ("starlette",),       ("python3-starlette",)),
    ("uvicorn",    ("uvicorn",),         ("python3-uvicorn",)),
    ("websockets", ("websockets",),      ("python3-websockets",)),  # in-browser terminal
    ("cryptography", ("cryptography",),  ("python3-cryptography",)),  # SSH vault encryption
    ("psutil",     ("psutil",),          ("python3-psutil",)),  # CPU, memory, process and socket views
    ("requests",   ("requests",),        ("python3-requests",)),  # mailcow API calls
)

def _importable(module):
    import importlib.util
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False

def _refresh_import_paths():
    """Make freshly installed packages visible to the running interpreter."""
    import importlib
    import site
    try:
        user_site = site.getusersitepackages()
        if user_site and os.path.isdir(user_site) and user_site not in sys.path:
            sys.path.insert(0, user_site)
    except Exception:
        pass
    importlib.invalidate_caches()

def _missing_dependencies():
    return [dep for dep in DEPENDENCIES if not _importable(dep[0])]

def _ensure_pip():
    rc, _, _ = run([sys.executable, "-m", "pip", "--version"], timeout=60)
    if rc == 0:
        return True
    step("pip is missing, bootstrapping it with ensurepip")
    run([sys.executable, "-m", "ensurepip", "--upgrade"], timeout=300)
    rc, _, _ = run([sys.executable, "-m", "pip", "--version"], timeout=60)
    if rc == 0:
        return True
    # Debian splits pip into its own package.
    if shutil.which("apt-get") and can_escalate():
        run(sudo_prefix() + ["apt-get", "install", "-y", "python3-pip"], timeout=900)
        rc, _, _ = run([sys.executable, "-m", "pip", "--version"], timeout=60)
    return rc == 0

# Ordered from least to most invasive. `--break-system-packages` is what gets
# past PEP-668 on Debian/Kali/Ubuntu; older pips don't know the flag, which is
# why the plain attempts come first and failures are simply stepped over.
PIP_STRATEGIES = (
    ("pip",                                     []),
    ("pip --user",                              ["--user"]),
    ("pip --break-system-packages",             ["--break-system-packages"]),
    ("pip --user --break-system-packages",      ["--user", "--break-system-packages"]),
)

def _pip_install(specs, extra_flags, python=None):
    cmd = [python or sys.executable, "-m", "pip", "install",
           "--disable-pip-version-check", "--no-input"] + list(extra_flags) + list(specs)
    return run(cmd, timeout=1800)

def _apt_install(packages):
    if not shutil.which("apt-get") or not can_escalate():
        return False
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    run(sudo_prefix() + ["apt-get", "update", "-qq"], timeout=900, env=env)
    rc, _, _ = run(sudo_prefix() + ["apt-get", "install", "-y"] + list(packages),
                   timeout=1800, env=env)
    return rc == 0

def _venv_python():
    candidate = os.path.join(VENV_DIR, "bin", "python")
    if os.path.exists(candidate):
        return candidate
    candidate = os.path.join(VENV_DIR, "Scripts", "python.exe")   # Windows
    if os.path.exists(candidate):
        return candidate
    return None

def _running_inside_venv():
    py = _venv_python()
    return bool(py) and os.path.realpath(sys.executable) == os.path.realpath(py)

def _create_venv():
    """Build .venv next to this script. Returns the interpreter path or None."""
    py = _venv_python()
    if py:
        return py
    step("creating a private virtualenv (.venv) for the panel's dependencies")
    # --system-site-packages so anything already installed system-wide is reused
    # instead of being downloaded again.
    rc, _, stderr = run([sys.executable, "-m", "venv", "--system-site-packages", VENV_DIR],
                        timeout=900)
    if rc != 0:
        # Debian ships `venv` without ensurepip until python3-venv is installed.
        if "ensurepip" in stderr or "python3-venv" in stderr or rc == 1:
            info("virtualenv support is missing, installing it from the distro")
            ver = f"python{sys.version_info.major}.{sys.version_info.minor}-venv"
            _apt_install([ver]) or _apt_install(["python3-venv"])
            shutil.rmtree(VENV_DIR, ignore_errors=True)
            rc, _, stderr = run([sys.executable, "-m", "venv", "--system-site-packages", VENV_DIR],
                                timeout=900)
    if rc != 0 and shutil.which("virtualenv"):
        shutil.rmtree(VENV_DIR, ignore_errors=True)
        rc, _, stderr = run(["virtualenv", VENV_DIR], timeout=900)
    if rc != 0:
        shutil.rmtree(VENV_DIR, ignore_errors=True)
        err(f"could not create a virtualenv: {stderr.strip()[:200]}")
        return None
    return _venv_python()

def _reexec(python):
    """Restart this script under a different interpreter, once."""
    env = dict(os.environ, ARGUS_BOOTSTRAPPED="1")
    argv = [python, os.path.abspath(__file__)] + sys.argv[1:]
    ok(f"restarting under {python}")
    sys.stdout.flush()
    os.execve(python, argv, env)

def ensure_python_deps():
    """Guarantee every runtime dependency is importable. May re-exec the process."""
    head("Runtime dependencies")

    missing = _missing_dependencies()
    if not missing:
        ok("all Python dependencies are present")
        return

    # If a venv already exists and the system interpreter is short of packages,
    # the venv is almost certainly where they live, go there first.
    venv_py = _venv_python()
    if venv_py and not _running_inside_venv() and os.environ.get("ARGUS_BOOTSTRAPPED") != "1":
        _reexec(venv_py)

    names = ", ".join(m[0] for m in missing)
    step(f"missing: {names}")
    step("installing them now, no manual pip step required")

    if _ensure_pip():
        specs = [spec for dep in missing for spec in dep[1][:1]]
        for label, flags in PIP_STRATEGIES:
            rc, _, stderr = _pip_install(specs, flags)
            _refresh_import_paths()
            if not _missing_dependencies():
                ok(f"installed via {label}")
                return
            if rc != 0:
                reason = "externally-managed environment" if "externally-managed" in stderr \
                    else (stderr.strip().splitlines() or [""])[-1][:120]
                info(f"{label} did not work ({reason}), trying the next approach")
    else:
        warn("pip is unavailable in this interpreter")

    # Distro packages: works on Debian-likes even when pip is locked down.
    missing = _missing_dependencies()
    if missing:
        distro_pkgs = [pkg for dep in missing for pkg in dep[2]]
        if distro_pkgs and shutil.which("apt-get"):
            step("falling back to distro packages (apt)")
            if _apt_install(distro_pkgs):
                _refresh_import_paths()
                if not _missing_dependencies():
                    ok("installed via apt")
                    return

    # Last resort, and the one that works everywhere: our own virtualenv.
    missing = _missing_dependencies()
    if missing:
        if os.environ.get("ARGUS_BOOTSTRAPPED") == "1":
            err("dependencies are still missing after bootstrapping: "
                + ", ".join(m[0] for m in missing))
            info("install them manually, then re-run:  python3 management.py")
            sys.exit(1)
        step("the system refuses to install packages, using a private virtualenv instead")
        py = _create_venv()
        if not py:
            err("could not build a virtualenv; cannot continue")
            sys.exit(1)
        specs = [spec for dep in missing for spec in dep[1][:1]]
        rc, _, stderr = _pip_install(specs, [], python=py)
        if rc != 0:
            err(f"installing into the virtualenv failed: {stderr.strip()[:300]}")
            sys.exit(1)
        ok("dependencies installed into .venv")
        _reexec(py)

    ok("all Python dependencies are present")


def python_for_service():
    """The interpreter systemd should launch, the venv's, when we built one."""
    return _venv_python() or sys.executable


# --------------------------------------------------------------------------- #
# 2. PostgreSQL presence
# --------------------------------------------------------------------------- #
PSQL_SEARCH_GLOBS = (
    "/usr/lib/postgresql/*/bin/psql",       # Debian / Ubuntu / Kali
    "/usr/pgsql-*/bin/psql",                # RHEL / Fedora
    "/opt/homebrew/opt/postgresql*/bin/psql",
    "/usr/local/opt/postgresql*/bin/psql",
)

def find_psql():
    found = shutil.which("psql")
    if found:
        return found
    import glob
    for pattern in PSQL_SEARCH_GLOBS:
        matches = sorted(glob.glob(pattern))
        if matches:
            return matches[-1]      # highest version
    return None

def find_pg_binary(name):
    found = shutil.which(name)
    if found:
        return found
    import glob
    for pattern in PSQL_SEARCH_GLOBS:
        for match in sorted(glob.glob(pattern.replace("psql", name))):
            return match
    return None

def port_is_open(host, port, timeout=2.0):
    """True when something accepts TCP connections there."""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False

def socket_dir_has_server(port):
    """True when a PostgreSQL unix socket for `port` exists locally."""
    for directory in ("/var/run/postgresql", "/run/postgresql", "/tmp"):
        if os.path.exists(os.path.join(directory, f".s.PGSQL.{port}")):
            return directory
    return None

def postgres_is_up(host, port):
    if host.startswith("/"):
        return os.path.exists(os.path.join(host, f".s.PGSQL.{port}"))
    return port_is_open(host, port) or bool(socket_dir_has_server(port))

def detect_package_manager():
    for mgr in ("apt-get", "dnf", "yum", "pacman", "zypper", "apk", "brew"):
        if shutil.which(mgr):
            return mgr
    return None

PG_PACKAGES = {
    "apt-get": ["postgresql", "postgresql-contrib"],
    "dnf":     ["postgresql-server", "postgresql-contrib"],
    "yum":     ["postgresql-server", "postgresql-contrib"],
    "pacman":  ["postgresql"],
    "zypper":  ["postgresql-server"],
    "apk":     ["postgresql", "postgresql-contrib"],
    "brew":    ["postgresql"],
}

NGINX_PACKAGES = {
    "apt-get": ["nginx"], "dnf": ["nginx"], "yum": ["nginx"],
    "pacman":  ["nginx"], "zypper": ["nginx"], "apk": ["nginx"], "brew": ["nginx"],
}

def nginx_installed():
    return shutil.which("nginx") is not None

def install_nginx():
    """Install nginx, needed for the panel's reverse proxy manager. Never
    fatal: the panel works without it, that feature is just unavailable."""
    if nginx_installed():
        return True
    mgr = detect_package_manager()
    if not mgr:
        warn("no supported package manager found, install nginx manually if you want the proxy manager")
        return False
    packages = NGINX_PACKAGES[mgr]
    step(f"installing nginx with {mgr}: {' '.join(packages)}")
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    if mgr == "brew":
        rc, _, stderr = run(["brew", "install"] + packages, timeout=1800)
    elif mgr == "apt-get":
        run(sudo_prefix() + ["apt-get", "update", "-qq"], timeout=900, env=env)
        rc, _, stderr = run(sudo_prefix() + ["apt-get", "install", "-y"] + packages, timeout=1800, env=env)
    elif mgr in ("dnf", "yum"):
        rc, _, stderr = run(sudo_prefix() + [mgr, "install", "-y"] + packages, timeout=1800)
    elif mgr == "pacman":
        rc, _, stderr = run(sudo_prefix() + ["pacman", "-Sy", "--noconfirm"] + packages, timeout=1800)
    elif mgr == "zypper":
        rc, _, stderr = run(sudo_prefix() + ["zypper", "--non-interactive", "install"] + packages, timeout=1800)
    else:
        rc, _, stderr = run(sudo_prefix() + ["apk", "add"] + packages, timeout=1800)
    if rc != 0:
        warn(f"nginx install failed, so the proxy manager stays unavailable: "
             f"{stderr.strip()[:300]}")
        return False
    run(sudo_prefix() + ["systemctl", "enable", "nginx"], timeout=60)
    run(sudo_prefix() + ["systemctl", "start", "nginx"], timeout=60)
    ok("nginx installed")
    return True

STREAM_MODULE_PACKAGES = {
    "apt-get": ["libnginx-mod-stream"],
    "dnf": ["nginx-mod-stream"], "yum": ["nginx-mod-stream"],
}
STREAM_DIR = "/etc/nginx/stream.d"
STREAM_INCLUDE = f"stream {{\n    include {STREAM_DIR}/*.conf;\n}}\n"

def _nginx_has_stream():
    """Whether nginx would understand a stream {} block right now."""
    rc, out, errout = run(["nginx", "-V"], timeout=30)
    build = (out or "") + (errout or "")
    if "--with-stream=dynamic" in build:
        for name in glob.glob("/etc/nginx/modules-enabled/*.conf"):
            try:
                with open(name) as fh:
                    body = fh.read()
            except OSError:
                continue
            if "load_module" in body and "stream_module" in body:
                return True
        return False
    return "--with-stream" in build

def ensure_nginx_stream():
    """Make TCP and UDP proxy hosts possible.

    Two separate things are needed and neither is the default on Debian: the
    stream module has to be loaded, and nginx.conf needs a stream {} block that
    includes somewhere for the panel to write. Without both, a TCP host is an
    unknown directive and nginx refuses to start, so the panel refuses to write
    one until this has run. Never fatal: HTTP and HTTPS hosts work regardless.
    """
    if not nginx_installed():
        return False
    mgr = detect_package_manager()
    if not _nginx_has_stream():
        packages = STREAM_MODULE_PACKAGES.get(mgr)
        if not packages:
            info("nginx has no stream module, so TCP and UDP proxy hosts stay unavailable")
            return False
        step(f"installing the nginx stream module: {' '.join(packages)}")
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        if mgr == "apt-get":
            run(sudo_prefix() + ["apt-get", "update", "-qq"], timeout=900, env=env)
            rc, _, stderr = run(sudo_prefix() + ["apt-get", "install", "-y"] + packages,
                                timeout=1800, env=env)
        else:
            rc, _, stderr = run(sudo_prefix() + [mgr, "install", "-y"] + packages, timeout=1800)
        if rc != 0 or not _nginx_has_stream():
            warn("the nginx stream module could not be installed, so TCP and UDP "
                 "proxy hosts stay unavailable")
            return False
        ok("nginx stream module installed")

    if not os.path.isdir(STREAM_DIR):
        rc, _, _ = run(sudo_prefix() + ["mkdir", "-p", STREAM_DIR], timeout=30)
        if rc != 0:
            warn(f"could not create {STREAM_DIR}, so TCP and UDP hosts stay unavailable")
            return False

    conf = "/etc/nginx/nginx.conf"
    try:
        with open(conf) as fh:
            current = fh.read()
    except OSError as e:
        warn(f"could not read {conf}: {e}")
        return False
    if STREAM_DIR in current:
        ok("nginx is ready for TCP and UDP proxy hosts")
        return True

    step(f"adding a stream block to {conf} so {STREAM_DIR} is loaded")
    backup = conf + ".argus-backup"
    run(sudo_prefix() + ["cp", conf, backup], timeout=30)
    updated = current.rstrip("\n") + "\n\n# added by argus-management, for TCP and UDP proxy hosts\n" + STREAM_INCLUDE
    if not _write_root_file(conf, updated):
        warn(f"could not write {conf}, so TCP and UDP hosts stay unavailable")
        return False
    rc, _, stderr = run(sudo_prefix() + ["nginx", "-t"], timeout=60)
    if rc != 0:
        warn(f"nginx rejected the stream block, putting {conf} back: {stderr.strip()[:200]}")
        run(sudo_prefix() + ["cp", backup, conf], timeout=30)
        return False
    run(sudo_prefix() + ["systemctl", "reload", "nginx"], timeout=60)
    ok("nginx is ready for TCP and UDP proxy hosts")
    return True

def _write_root_file(path, text):
    """Write a file that belongs to root. Goes through a temporary file so a
    failed copy leaves the original untouched rather than half written."""
    fd, tmp = tempfile.mkstemp(prefix="argus-nginx-")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        rc, _, _ = run(sudo_prefix() + ["cp", tmp, path], timeout=30)
        return rc == 0
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass

CLOUDFLARED_ARCH = {
    "x86_64": "amd64", "amd64": "amd64",
    "aarch64": "arm64", "arm64": "arm64",
    "armv7l": "arm", "armv6l": "arm", "i386": "386", "i686": "386",
}
CLOUDFLARED_BASE = "https://github.com/cloudflare/cloudflared/releases/latest/download"
CLOUDFLARED_BIN = "/usr/local/bin/cloudflared"

def cloudflared_installed():
    return shutil.which("cloudflared") is not None

def _download(url, dest):
    """Fetch a file with whichever downloader the box has."""
    if shutil.which("curl"):
        rc, _, stderr = run(["curl", "-fsSL", "-o", dest, url], timeout=900)
    elif shutil.which("wget"):
        rc, _, stderr = run(["wget", "-q", "-O", dest, url], timeout=900)
    else:
        return False, "neither curl nor wget is installed"
    if rc != 0 or not os.path.exists(dest) or os.path.getsize(dest) < 1024:
        return False, (stderr or "").strip()[:200] or "the download produced nothing"
    return True, ""

def install_cloudflared():
    """Install cloudflared, which is what makes the Cloudflare Tunnel page work.

    Cloudflare does not ship it in the distro repositories, so this takes the
    release package for this architecture, and falls back to the bare binary when
    dpkg is not the way software arrives on this machine. Never fatal: the panel
    works without it and only that one page goes unavailable.
    """
    if cloudflared_installed():
        ok(f"cloudflared present: {shutil.which('cloudflared')}")
        return True
    machine = platform.machine().lower()
    arch = CLOUDFLARED_ARCH.get(machine)
    if not arch:
        warn(f"no cloudflared build for {machine or 'this architecture'}, so the "
             "Cloudflare Tunnel page stays unavailable")
        return False
    if detect_package_manager() == "brew":
        step("installing cloudflared with brew")
        rc, _, stderr = run(["brew", "install", "cloudflared"], timeout=1800)
        if rc == 0:
            ok("cloudflared installed")
            return True
        warn(f"brew could not install cloudflared: {stderr.strip()[:200]}")
        return False

    tmpdir = tempfile.mkdtemp(prefix="argus-cloudflared-")
    try:
        if shutil.which("dpkg"):
            deb = os.path.join(tmpdir, "cloudflared.deb")
            step(f"downloading cloudflared for {arch}")
            got, why = _download(f"{CLOUDFLARED_BASE}/cloudflared-linux-{arch}.deb", deb)
            if got:
                rc, _, stderr = run(sudo_prefix() + ["dpkg", "-i", deb], timeout=600)
                if rc == 0 and cloudflared_installed():
                    ok("cloudflared installed")
                    return True
                warn(f"the cloudflared package would not install: {stderr.strip()[:200]}")
            else:
                warn(f"could not download the cloudflared package: {why}")

        binary = os.path.join(tmpdir, "cloudflared")
        step(f"downloading the cloudflared binary for {arch}")
        got, why = _download(f"{CLOUDFLARED_BASE}/cloudflared-linux-{arch}", binary)
        if not got:
            warn(f"could not download cloudflared: {why}, so the Cloudflare "
                 "Tunnel page stays unavailable")
            return False
        os.chmod(binary, 0o755)
        rc, _, stderr = run(sudo_prefix() + ["cp", binary, CLOUDFLARED_BIN], timeout=120)
        if rc != 0:
            warn(f"could not put cloudflared in {CLOUDFLARED_BIN}: {stderr.strip()[:200]}")
            return False
        run(sudo_prefix() + ["chmod", "755", CLOUDFLARED_BIN], timeout=60)
        if not cloudflared_installed():
            warn(f"cloudflared was copied to {CLOUDFLARED_BIN} but is not on PATH")
            return False
        ok("cloudflared installed")
        return True
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

class _EchoProgress:
    """Print an install as it happens rather than at the end.

    A command line that prints nothing for several minutes looks hung. This is
    the same Progress contract the web job uses, written to the terminal.
    """

    def mark(self, label, state="done"):
        if state == "running":
            step(label)
        elif state == "failed":
            warn(label + " did not work")

    def log(self, line):
        print("      " + str(line)[:200])


def install_mail_prerequisites():
    """Make inbound mail possible: mailcow needs Docker and Compose.

    The packages are named by provision.py, which is the same table the running
    panel installs from, so a machine set up here and a machine repaired from the
    Mail tab end up with the same thing. Compose in particular is called three
    different names across distributions, and this used to install one of them
    and then tell the operator to go and install another by hand.

    The mailcow stack itself is several gigabytes and needs a domain and DNS
    before it is worth pulling, so it is set up from the Mail tab where the admin
    types the domain. Never fatal: without it only inbound mail is unavailable,
    and outbound still works through a relay.
    """
    missing = [c for c in ("docker", "compose") if not provision.present(c)]
    if not missing:
        ok("Docker and Compose present, mailcow can be set up from the Mail tab")
        return True
    step("installing " + " and ".join(provision.COMPONENTS[c]["label"] for c in missing))
    installed, detail = provision.ensure_all(missing, _EchoProgress())
    for line in detail.splitlines():
        (ok if installed else warn)(line)
    if not installed:
        warn("receiving mail stays unavailable until that is installed")
        return False
    ok("Docker and Compose installed, mailcow can be set up from the Mail tab")
    return True

def install_terminal_jail():
    """Install what confines a limited terminal to its own home directory.

    A staff account with a limited terminal is meant to see its own files and
    nothing else. Without bubblewrap it still runs as their own OS user, but the
    rest of the filesystem is readable, which is not what the person granting it
    was promised. Small package, never fatal.
    """
    if provision.present("jail"):
        ok("bubblewrap present, a limited terminal is confined to its own home")
        return True
    step("installing bubblewrap, which confines a limited terminal")
    installed, detail = provision.ensure("jail")
    (ok if installed else warn)(detail)
    return installed

def install_postgres():
    """Install a PostgreSQL server with whatever package manager is present."""
    mgr = detect_package_manager()
    if not mgr:
        err("no supported package manager found, install PostgreSQL manually")
        return False
    packages = PG_PACKAGES[mgr]
    step(f"installing PostgreSQL with {mgr}: {' '.join(packages)}")
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")

    if mgr == "brew":
        rc, _, stderr = run(["brew", "install"] + packages, timeout=3600)
    elif mgr == "apt-get":
        run(sudo_prefix() + ["apt-get", "update", "-qq"], timeout=900, env=env)
        rc, _, stderr = run(sudo_prefix() + ["apt-get", "install", "-y"] + packages,
                            timeout=3600, env=env)
    elif mgr in ("dnf", "yum"):
        rc, _, stderr = run(sudo_prefix() + [mgr, "install", "-y"] + packages, timeout=3600)
    elif mgr == "pacman":
        rc, _, stderr = run(sudo_prefix() + ["pacman", "-Sy", "--noconfirm"] + packages,
                            timeout=3600)
    elif mgr == "zypper":
        rc, _, stderr = run(sudo_prefix() + ["zypper", "--non-interactive", "install"] + packages,
                            timeout=3600)
    else:  # apk
        rc, _, stderr = run(sudo_prefix() + ["apk", "add"] + packages, timeout=3600)

    if rc != 0:
        err(f"PostgreSQL install failed: {stderr.strip()[:300]}")
        return False
    ok("PostgreSQL installed")
    return True

def initialize_cluster():
    """Create the data directory on distros that don't do it during install."""
    setup = shutil.which("postgresql-setup")
    if setup:
        run(sudo_prefix() + [setup, "--initdb"], timeout=900)
        return
    initdb = find_pg_binary("initdb")
    data_dir = "/var/lib/postgres/data"      # Arch layout
    if not initdb or not os.path.isdir(os.path.dirname(data_dir)):
        return
    try:
        already_initialised = bool(os.listdir(data_dir))
    except OSError:
        already_initialised = False          # missing dir, initdb will create it
    if not already_initialised:
        run(sudo_prefix() + ["-u", "postgres", initdb, "-D", data_dir], timeout=900)

def start_postgres(port):
    """Bring the server up with whatever init system this host uses."""
    if shutil.which("systemctl"):
        for unit in ("postgresql", f"postgresql@{_debian_cluster_unit()}", "postgresql.service"):
            if not unit or unit.endswith("@"):
                continue
            run(sudo_prefix() + ["systemctl", "enable", unit], timeout=120)
            rc, _, _ = run(sudo_prefix() + ["systemctl", "start", unit], timeout=180)
            if rc == 0:
                time.sleep(2)
                if postgres_is_up("127.0.0.1", port):
                    return True
    if shutil.which("service"):
        run(sudo_prefix() + ["service", "postgresql", "start"], timeout=180)
        time.sleep(2)
        if postgres_is_up("127.0.0.1", port):
            return True
    if shutil.which("pg_ctlcluster"):
        import glob
        for conf in sorted(glob.glob("/etc/postgresql/*/main")):
            version = conf.split("/")[3]
            run(sudo_prefix() + ["pg_ctlcluster", version, "main", "start"], timeout=180)
        time.sleep(2)
        if postgres_is_up("127.0.0.1", port):
            return True
    if shutil.which("brew"):
        run(["brew", "services", "start", "postgresql"], timeout=180)
        time.sleep(3)
        return postgres_is_up("127.0.0.1", port)
    return False

def _debian_cluster_unit():
    import glob
    for conf in sorted(glob.glob("/etc/postgresql/*/main")):
        parts = conf.split("/")
        return f"{parts[3]}-main"
    return ""

def ensure_postgres(host, port):
    """Make sure a PostgreSQL server is installed and accepting connections."""
    if postgres_is_up(host, port):
        ok(f"PostgreSQL is running on {host}:{port}")
        return True

    if host not in ("127.0.0.1", "localhost", "::1") and not host.startswith("/"):
        err(f"cannot reach PostgreSQL at {host}:{port}")
        info("that is a remote host, start it there, or point the wizard somewhere else")
        return False

    server_installed = bool(find_pg_binary("postgres") or find_pg_binary("initdb")
                            or os.path.isdir("/etc/postgresql"))
    if not server_installed:
        warn("PostgreSQL is not installed on this machine")
        if not ask_yes("Install PostgreSQL now?", True):
            err("PostgreSQL is required, cannot continue")
            return False
        if not can_escalate():
            err("installing packages needs root (install sudo, or re-run as root)")
            return False
        prime_sudo("install PostgreSQL")
        if not install_postgres():
            return False
        initialize_cluster()
    else:
        warn("PostgreSQL is installed but not accepting connections, starting it")

    if not can_escalate():
        err("starting the database needs root (install sudo, or re-run as root)")
        return False
    prime_sudo("start the PostgreSQL service")
    if start_postgres(port):
        ok(f"PostgreSQL is running on {host}:{port}")
        return True

    err(f"PostgreSQL still is not reachable on {host}:{port}")
    info("check the server log, then re-run this wizard")
    return False


# --------------------------------------------------------------------------- #
# 3. A privileged way into the server
# --------------------------------------------------------------------------- #
# The old wizard gave up the moment psycopg2 could not authenticate with the
# credentials typed at the prompt, which is exactly the state a fresh server is
# in, because the role does not exist yet. Instead we try every channel a real
# operator would try, in order, and keep the first that works.

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,62}$")

def valid_ident(name):
    """Accept only plain identifiers, keeps names out of SQL injection range."""
    return bool(name) and bool(_IDENT_RE.match(name))

def qident(name):
    return '"' + str(name).replace('"', '""') + '"'

def qlit(value):
    return "'" + str(value).replace("'", "''") + "'"


class SQLChannel:
    """Something that can run SQL against the server with real privilege."""
    label = "?"
    privileged = False

    def query(self, sql, db=None):
        raise NotImplementedError

    def execute(self, sql, db=None):
        raise NotImplementedError

    def probe(self):
        """Confirm the channel works and record whether it can create things."""
        rows = self.query("SELECT current_user, "
                          "(SELECT rolsuper OR rolcreatedb FROM pg_roles "
                          " WHERE rolname = current_user)")
        self.privileged = bool(rows and str(rows[0][1]).lower() in ("true", "t", "1"))
        return str(rows[0][0]) if rows else ""


class Psycopg2Channel(SQLChannel):
    def __init__(self, host, port, user, password, maintenance_db="postgres"):
        self.host, self.port = host, int(port)
        self.user, self.password = user, password
        self.maintenance_db = maintenance_db
        where = host if host.startswith("/") else f"{host}:{port}"
        self.label = f"psycopg2 as {user}@{where}"

    def _connect(self, db=None):
        import psycopg2
        conn = psycopg2.connect(
            dbname=db or self.maintenance_db, user=self.user,
            password=self.password, host=self.host, port=self.port,
            connect_timeout=CONNECT_TIMEOUT,
        )
        conn.autocommit = True      # CREATE DATABASE cannot run inside a transaction
        return conn

    def query(self, sql, db=None):
        conn = self._connect(db)
        try:
            cur = conn.cursor()
            cur.execute(sql)
            rows = cur.fetchall() if cur.description else []
            cur.close()
            return [list(r) for r in rows]
        finally:
            conn.close()

    def execute(self, sql, db=None):
        conn = self._connect(db)
        try:
            cur = conn.cursor()
            cur.execute(sql)
            cur.close()
        finally:
            conn.close()


class PsqlChannel(SQLChannel):
    """Shell out to psql, the route that works when TCP auth does not.

    On Debian-likes the postgres superuser is reachable only as the `postgres`
    OS user over the local socket (peer authentication), so running psql as
    that user is the canonical bootstrap path and psycopg2 simply cannot get
    there. That drop can go through sudo, or, when running as root without
    sudo installed, through runuser or su.
    """

    def __init__(self, psql, port, user="postgres", host=None, sudo_user=None,
                 runas=None, maintenance_db="postgres"):
        self.psql, self.port = psql, int(port)
        self.user, self.host = user, host
        self.sudo_user = sudo_user
        self.runas = runas          # ("runuser"|"su", target_os_user)
        self.maintenance_db = maintenance_db
        if sudo_user:
            via = f"sudo -u {sudo_user} "
        elif runas:
            runner, target = runas
            via = f"{runner} -u {target} " if runner == "runuser" else f"su {target} "
        else:
            via = ""
        self.label = f"{via}psql as {user}"

    def _full_cmd(self, sql, db=None):
        psql_argv = [self.psql, "-X", "-q", "-A", "-t", "-F", SEP,
                     "-v", "ON_ERROR_STOP=1"]
        if self.host:
            psql_argv += ["-h", self.host]
        psql_argv += ["-p", str(self.port), "-U", self.user,
                      "-d", db or self.maintenance_db, "-c", sql]
        if self.sudo_user:
            # -n so a missing sudo ticket fails immediately instead of blocking
            # the wizard on a hidden password prompt.
            return ["sudo", "-n", "-u", self.sudo_user] + psql_argv
        if self.runas:
            runner, target = self.runas
            if runner == "runuser":
                return ["runuser", "-u", target, "--"] + psql_argv
            # su takes one shell string, and busybox su has no runuser
            return ["su", "-s", "/bin/sh", target, "-c",
                    " ".join(shlex.quote(a) for a in psql_argv)]
        return psql_argv

    def _run(self, sql, db=None):
        env = dict(os.environ, PGCONNECT_TIMEOUT=str(CONNECT_TIMEOUT))
        env.pop("PGPASSWORD", None)
        # cwd=/ so psql as another user never trips over an unreadable directory
        rc, stdout, stderr = run(self._full_cmd(sql, db), timeout=120, cwd="/", env=env)
        if rc != 0:
            raise RuntimeError((stderr or stdout).strip()[:400] or f"psql exited {rc}")
        return stdout

    def query(self, sql, db=None):
        out = self._run(sql, db)
        rows = []
        for line in out.splitlines():
            if line == "":
                continue
            rows.append(line.split(SEP))
        return rows

    def execute(self, sql, db=None):
        self._run(sql, db)


def _candidate_channels(cfg):
    """Every plausible way in, cheapest and most likely first."""
    host, port = cfg["db_host"], cfg["db_port"]
    user, password = cfg["db_user"], cfg["db_password"]
    os_user = getpass.getuser()
    psql = find_psql()

    # Only probe a local socket directory that genuinely has a server on it,
    # otherwise every extra candidate costs a full connect timeout.
    hosts = [host]
    sock_dir = socket_dir_has_server(port)
    if sock_dir and sock_dir not in hosts:
        hosts.append(sock_dir)

    seen = set()
    channels = []

    def add(channel):
        if channel.label not in seen:
            seen.add(channel.label)
            channels.append(channel)

    # 1. exactly what the operator configured
    if user:
        add(Psycopg2Channel(host, port, user, password))
    # 2. the superuser over the local socket, trust/peer auth on a fresh cluster
    for h in hosts:
        for u in (user, "postgres", os_user):
            if not u:
                continue
            add(Psycopg2Channel(h, port, u, ""))
            if password:
                add(Psycopg2Channel(h, port, u, password))
    # 3. psql as the postgres OS user (the Debian bootstrap path).
    #    Only when sudo will not stop to ask for a password, discovery must
    #    never block. obtain_admin_channel() primes sudo and retries if needed.
    if psql:
        if sudo_is_cached():
            add(PsqlChannel(psql, port, "postgres", sudo_user="postgres"))
        # 3b. as root without sudo, runuser/su still drops to the postgres OS
        #     user, and peer auth does the rest.
        if is_root():
            for runner in ("runuser", "su"):
                if shutil.which(runner):
                    add(PsqlChannel(psql, port, "postgres",
                                    runas=(runner, "postgres")))
                    break
        add(PsqlChannel(psql, port, "postgres"))
        add(PsqlChannel(psql, port, os_user))
    return channels

def discover_admin_channel(cfg, quiet=False):
    """Find a channel that can inspect the server; prefer one that can create."""
    best = None
    for channel in _candidate_channels(cfg):
        try:
            who = channel.probe()
        except Exception:
            continue
        if channel.privileged:
            if not quiet:
                ok(f"connected as {_c(who, '1;37')} via {channel.label}")
            return channel
        if best is None:
            best = (channel, who)
    if best:
        channel, who = best
        if not quiet:
            ok(f"connected as {_c(who, '1;37')} via {channel.label}")
            warn(f"'{who}' cannot create databases or roles, "
                 "you can still pick an existing database")
        return channel
    return None

def obtain_admin_channel(cfg):
    """Get a privileged channel, asking for superuser credentials if needed."""
    head("Connecting to PostgreSQL")
    step("looking for a way in …")
    channel = discover_admin_channel(cfg)
    if channel:
        return channel

    warn("none of the automatic connection methods worked")
    info("that usually means the server only accepts password logins")
    if have_sudo() and not sudo_is_cached() and sys.stdin.isatty():
        info("trying again with sudo, you may be asked for your password")
        if prime_sudo("reach PostgreSQL as the 'postgres' system user"):
            channel = discover_admin_channel(cfg)
            if channel:
                return channel

    for attempt in range(3):
        info("enter a PostgreSQL account that may create databases "
             "(usually 'postgres')")
        su_user = ask("PostgreSQL superuser", "postgres")
        su_pass = ask_secret(f"Password for {su_user} (blank if none)", allow_empty=True)
        probe = Psycopg2Channel(cfg["db_host"], cfg["db_port"], su_user, su_pass)
        try:
            who = probe.probe()
            ok(f"connected as {_c(who, '1;37')} via {probe.label}")
            return probe
        except Exception as e:
            err(f"could not connect: {_short_pg_error(e)}")
            if attempt < 2 and not ask_yes("Try different credentials?", True):
                break
    return None

def _short_pg_error(exc):
    text = str(exc).strip().replace("\n", " ")
    text = re.sub(r"\s+", " ", text)
    return text[:200] or exc.__class__.__name__


# --------------------------------------------------------------------------- #
# 4. Database inventory and provisioning
# --------------------------------------------------------------------------- #
SYSTEM_DATABASES = {"postgres", "template0", "template1"}

def list_databases(channel):
    rows = channel.query(
        "SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname")
    return [r[0] for r in rows]

def count_tables(channel, dbname):
    try:
        rows = channel.query(
            "SELECT count(*) FROM information_schema.tables "
            "WHERE table_schema = 'public'", db=dbname)
        return int(rows[0][0]) if rows else 0
    except Exception:
        return -1        # not readable by this channel

def database_exists(channel, name):
    rows = channel.query(f"SELECT 1 FROM pg_database WHERE datname = {qlit(name)}")
    return bool(rows)

def role_exists(channel, name):
    rows = channel.query(f"SELECT 1 FROM pg_roles WHERE rolname = {qlit(name)}")
    return bool(rows)

def ensure_role(channel, name, password):
    """Create the login role, or reset its password if it is already there."""
    if role_exists(channel, name):
        channel.execute(f"ALTER ROLE {qident(name)} WITH LOGIN PASSWORD {qlit(password)}")
        ok(f"role '{name}' updated")
    else:
        channel.execute(
            f"CREATE ROLE {qident(name)} WITH LOGIN PASSWORD {qlit(password)}")
        ok(f"role '{name}' created")

def create_database(channel, name, owner):
    if database_exists(channel, name):
        warn(f"database '{name}' already exists, reusing it")
    else:
        channel.execute(f"CREATE DATABASE {qident(name)} OWNER {qident(owner)}")
        ok(f"database '{name}' created")

def grant_database_access(channel, dbname, role):
    """Give the app role everything it needs inside its own database."""
    statements = [
        (f"GRANT ALL PRIVILEGES ON DATABASE {qident(dbname)} TO {qident(role)}", None),
        (f"GRANT ALL ON SCHEMA public TO {qident(role)}", dbname),
        (f"ALTER SCHEMA public OWNER TO {qident(role)}", dbname),
        (f"GRANT ALL ON ALL TABLES IN SCHEMA public TO {qident(role)}", dbname),
        (f"GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO {qident(role)}", dbname),
    ]
    for sql, db in statements:
        try:
            channel.execute(sql, db=db)
        except Exception:
            pass        # best effort, the owner already has most of these

def generate_password(length=24):
    alphabet = ("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
                "-_=+.:")     # no quotes, no '#', safe in .env and in SQL literals
    return "".join(secrets.choice(alphabet) for _ in range(length))

def ask_identifier(prompt, default=""):
    while True:
        value = ask(prompt, default)
        if valid_ident(value):
            return value
        warn("use letters, digits and underscores; must start with a letter")

def ask_new_password(subject):
    """Prompt for a password, offering to generate a strong one."""
    while True:
        pw = ask_secret(f"{subject} (blank = generate a strong one)", allow_empty=True)
        if not pw:
            pw = generate_password()
            ok("generated a strong password (saved to .env)")
            return pw
        if len(pw) < 8:
            warn("please use at least 8 characters")
            continue
        again = ask_secret("Repeat the password", allow_empty=True)
        if again != pw:
            warn("the passwords did not match, try again")
            continue
        return pw

def choose_database(channel, cfg):
    """Show what is on the server and let the operator pick or create."""
    head("Choose the database to use")
    try:
        databases = list_databases(channel)
    except Exception as e:
        err(f"could not list databases: {_short_pg_error(e)}")
        databases = []

    usable = [d for d in databases if d not in SYSTEM_DATABASES]

    if not usable:
        warn("there are no application databases on this server yet")
        info("the server is running, it simply has nothing but its own system "
             "databases on it")
        print()
        info("a new database will be created for the panel, with the tables it needs")
        return create_database_flow(channel, cfg)

    print(f"  Found {_c(len(usable), '1;37')} database(s) on this server:\n")
    for i, name in enumerate(usable, 1):
        tables = count_tables(channel, name)
        if tables < 0:
            note = "  (no read access)"
        elif tables == 0:
            note = "  (empty)"
        else:
            note = f"  ({tables} tables)"
        marker = _c("  ← currently configured", "1;32") if name == cfg["db_name"] else ""
        print(f"    {_c(str(i), '1;37')}. {name}{_c(note, '2;37')}{marker}")
    print(f"    {_c('n', '1;37')}. create a NEW database for the panel")
    print()

    while True:
        choice = ask("Select a database by number, or 'n' to create one", "n").lower()
        if choice == "n":
            return create_database_flow(channel, cfg)
        if choice.isdigit() and 1 <= int(choice) <= len(usable):
            return use_existing_database_flow(channel, cfg, usable[int(choice) - 1])
        warn(f"enter a number between 1 and {len(usable)}, or 'n'")


def create_database_flow(channel, cfg):
    head("Create a new database")
    if not channel.privileged:
        err("the connected account is not allowed to create databases or roles")
        info("re-run the wizard and supply a superuser (usually 'postgres')")
        sys.exit(1)

    name = ask_identifier("Database name", cfg["db_name"] or "argus")
    role = ask_identifier("Database user (owner) to create", name)
    password = ask_new_password(f"Password for database user '{role}'")

    step(f"creating role '{role}' …")
    ensure_role(channel, role, password)
    step(f"creating database '{name}' …")
    create_database(channel, name, role)
    grant_database_access(channel, name, role)

    cfg["db_name"], cfg["db_user"], cfg["db_password"] = name, role, password
    return cfg


def use_existing_database_flow(channel, cfg, name):
    head(f"Using existing database '{name}'")
    info("the panel needs a login role with access to this database")
    role = ask_identifier("Database user the panel should connect as",
                          cfg["db_user"] or name)

    exists = False
    try:
        exists = role_exists(channel, role)
    except Exception:
        pass

    if exists:
        info(f"role '{role}' already exists")
        if cfg["db_password"] and not ask_yes(f"Set a new password for '{role}'?", False):
            password = cfg["db_password"]
        else:
            password = ask_new_password(f"Password for '{role}'")
            if channel.privileged:
                ensure_role(channel, role, password)
            else:
                warn("cannot change the password, not a privileged account")
    else:
        if not channel.privileged:
            err(f"role '{role}' does not exist and this account cannot create it")
            sys.exit(1)
        password = ask_new_password(f"Password for new database user '{role}'")
        ensure_role(channel, role, password)

    if channel.privileged:
        grant_database_access(channel, name, role)

    cfg["db_name"], cfg["db_user"], cfg["db_password"] = name, role, password
    return cfg


# --------------------------------------------------------------------------- #
# 5. Schema, the tables this panel actually runs on
# --------------------------------------------------------------------------- #
# Mirrors what DB.py and panel.py expect at runtime. Everything is IF NOT EXISTS
# so running the wizard again over a live database is safe.

SCHEMA = (
    ("admin accounts", (
        """CREATE TABLE IF NOT EXISTS admin (
               id            SERIAL PRIMARY KEY,
               username      VARCHAR(100) UNIQUE NOT NULL,
               password_hash TEXT NOT NULL
           )""",
    )),
    ("account recovery codes", recovery.SCHEMA),
    ("system settings", (
        """CREATE TABLE IF NOT EXISTS system_settings (
               key        VARCHAR(40) PRIMARY KEY,
               value      TEXT NOT NULL,
               updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
           )""",
    )),
    ("panel event log", (
        """CREATE TABLE IF NOT EXISTS management_log (
               id       BIGSERIAL PRIMARY KEY,
               ts       TIMESTAMPTZ  NOT NULL DEFAULT now(),
               level    VARCHAR(10)  NOT NULL DEFAULT 'INFO',
               category VARCHAR(32)  NOT NULL DEFAULT 'SYSTEM',
               actor    VARCHAR(100) NOT NULL DEFAULT '',
               ip       VARCHAR(64)  NOT NULL DEFAULT '',
               action   VARCHAR(200) NOT NULL DEFAULT '',
               target   VARCHAR(200) NOT NULL DEFAULT '',
               detail   TEXT         NOT NULL DEFAULT '',
               status   VARCHAR(20)  NOT NULL DEFAULT 'ok'
           )""",
        "CREATE INDEX IF NOT EXISTS idx_mgmt_log_ts    ON management_log (ts DESC)",
        "CREATE INDEX IF NOT EXISTS idx_mgmt_log_cat   ON management_log (category)",
        "CREATE INDEX IF NOT EXISTS idx_mgmt_log_level ON management_log (level)",
    )),
    ("admin audit trail", (
        """CREATE TABLE IF NOT EXISTS admin_action (
               id             SERIAL PRIMARY KEY,
               admin_username TEXT NOT NULL,
               action_type    VARCHAR(40) NOT NULL,
               target_tid     TEXT,
               ip_address     TEXT,
               notes          TEXT,
               created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
           )""",
        "CREATE INDEX IF NOT EXISTS idx_admin_action_time ON admin_action (created_at)",
    )),
    ("SSH access log", (
        """CREATE TABLE IF NOT EXISTS ssh_log (
               id          SERIAL PRIMARY KEY,
               ts          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
               event_type  VARCHAR(32) NOT NULL,
               ip          TEXT,
               username    TEXT,
               fingerprint TEXT,
               session_pid INTEGER,
               port        INTEGER,
               auth_method VARCHAR(20),
               details     TEXT,
               event_hash  TEXT
           )""",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_ssh_log_hash ON ssh_log (event_hash)",
        "CREATE INDEX IF NOT EXISTS idx_ssh_log_ts ON ssh_log (ts DESC)",
        "CREATE INDEX IF NOT EXISTS idx_ssh_log_ip ON ssh_log (ip)",
    )),
    ("web login log", (
        """CREATE TABLE IF NOT EXISTS web_login_log (
               id             SERIAL PRIMARY KEY,
               ts             TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
               ip             TEXT NOT NULL,
               username       TEXT,
               success        BOOLEAN NOT NULL,
               user_agent     TEXT,
               tried_password TEXT,
               details        TEXT,
               fp_hash        TEXT,
               fingerprint    TEXT
           )""",
        "CREATE INDEX IF NOT EXISTS idx_wll_ts ON web_login_log (ts DESC)",
        "CREATE INDEX IF NOT EXISTS idx_wll_ip ON web_login_log (ip)",
        "CREATE INDEX IF NOT EXISTS idx_wll_fp ON web_login_log (fp_hash)",
    )),
    ("brute-force blocks", (
        """CREATE TABLE IF NOT EXISTS web_fp_block (
               fp_hash       TEXT PRIMARY KEY,
               fail_count    INTEGER NOT NULL DEFAULT 0,
               first_fail    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
               last_fail     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
               blocked_until TIMESTAMP,
               last_ip       TEXT,
               sample        TEXT,
               note          TEXT
           )""",
        """CREATE TABLE IF NOT EXISTS web_login_block (
               ip            TEXT PRIMARY KEY,
               fail_count    INTEGER NOT NULL DEFAULT 0,
               first_fail    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
               last_fail     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
               blocked_until TIMESTAMP,
               note          TEXT
           )""",
    )),
    ("panel sessions", (
        """CREATE TABLE IF NOT EXISTS web_session_log (
               id         SERIAL PRIMARY KEY,
               session_id TEXT UNIQUE NOT NULL,
               username   TEXT NOT NULL,
               ip         TEXT NOT NULL,
               user_agent TEXT,
               login_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
               expires_at TIMESTAMP NOT NULL,
               logout_at  TIMESTAMP,
               status     VARCHAR(16) NOT NULL DEFAULT 'active'
           )""",
        "CREATE INDEX IF NOT EXISTS idx_wsl_session ON web_session_log (session_id)",
        "CREATE INDEX IF NOT EXISTS idx_wsl_login   ON web_session_log (login_at DESC)",
    )),
    ("HTTP access log", (
        """CREATE TABLE IF NOT EXISTS http_access_log (
               id            BIGSERIAL PRIMARY KEY,
               ts            TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
               ip            TEXT NOT NULL,
               method        VARCHAR(10) NOT NULL,
               path          TEXT NOT NULL,
               query         TEXT,
               status_code   INTEGER NOT NULL,
               duration_ms   INTEGER,
               user_agent    TEXT,
               referer       TEXT,
               authed_user   TEXT,
               response_body TEXT,
               content_type  TEXT,
               response_size INTEGER
           )""",
        "CREATE INDEX IF NOT EXISTS idx_hal_ts   ON http_access_log (ts DESC)",
        "CREATE INDEX IF NOT EXISTS idx_hal_ip   ON http_access_log (ip)",
        "CREATE INDEX IF NOT EXISTS idx_hal_path ON http_access_log (path)",
    )),
    ("SSH access settings", ssh_vault.SCHEMA),
    ("panel staff accounts", panel_users.SCHEMA),
    ("firewall blocks and port rules", firewall.SCHEMA),
    ("Cloudflare tunnels and their forwards", cloudflare_tunnel.SCHEMA),
    ("mailboxes, messages and mail settings", mail.SCHEMA),
    ("names and pictures for each account", identity.SCHEMA),
    # Kept inline rather than imported from merge_servers: that module imports
    # DB and psycopg2, and this file is read before the dependency bootstrap.
    ("linked management servers", (
        """CREATE TABLE IF NOT EXISTS merge_serverkey (
               key_id       VARCHAR(64) PRIMARY KEY,
               server_uid   VARCHAR(64),
               role         VARCHAR(16) NOT NULL DEFAULT 'remote',
               label        VARCHAR(200) NOT NULL DEFAULT '',
               key_cipher   TEXT NOT NULL,
               created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
               rotated_at   TIMESTAMPTZ
           )""",
        "CREATE INDEX IF NOT EXISTS idx_merge_key_uid ON merge_serverkey(server_uid)",
        """CREATE TABLE IF NOT EXISTS merge_server (
               id              VARCHAR(64) PRIMARY KEY,
               name            VARCHAR(120) NOT NULL DEFAULT '',
               host            TEXT NOT NULL,
               port            INTEGER NOT NULL DEFAULT 80,
               scheme          VARCHAR(8) NOT NULL DEFAULT 'http',
               base_path       VARCHAR(200) NOT NULL DEFAULT '',
               key_id          VARCHAR(64) NOT NULL,
               link_key_cipher TEXT NOT NULL DEFAULT '',
               server_uid      VARCHAR(64),
               remote_hostname TEXT NOT NULL DEFAULT '',
               remote_version  VARCHAR(64) NOT NULL DEFAULT '',
               status          VARCHAR(20) NOT NULL DEFAULT 'pending',
               approved        BOOLEAN NOT NULL DEFAULT FALSE,
               last_error      TEXT NOT NULL DEFAULT '',
               last_seen       TIMESTAMPTZ,
               position        INTEGER NOT NULL DEFAULT 0,
               created_by      VARCHAR(100) NOT NULL DEFAULT '',
               created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
           )""",
        "CREATE INDEX IF NOT EXISTS idx_merge_server_pos ON merge_server(position)",
        "CREATE INDEX IF NOT EXISTS idx_merge_server_uid ON merge_server(server_uid)",
        """CREATE TABLE IF NOT EXISTS merge_request (
               server_uid     VARCHAR(64) PRIMARY KEY,
               hostname       TEXT NOT NULL DEFAULT '',
               host           TEXT NOT NULL DEFAULT '',
               remote_version VARCHAR(64) NOT NULL DEFAULT '',
               status         VARCHAR(16) NOT NULL DEFAULT 'pending',
               requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
               last_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
               decided_at   TIMESTAMPTZ,
               decided_by   VARCHAR(100) NOT NULL DEFAULT '',
               note         TEXT NOT NULL DEFAULT '',
               peer_key_cipher TEXT NOT NULL DEFAULT ''
           )""",
        "CREATE INDEX IF NOT EXISTS idx_merge_request_status ON merge_request(status)",
        """CREATE TABLE IF NOT EXISTS merge_user_access (
               username    VARCHAR(100) NOT NULL,
               server_id   VARCHAR(64) NOT NULL,
               permissions JSONB NOT NULL DEFAULT '{}'::jsonb,
               position    INTEGER NOT NULL DEFAULT 0,
               created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
               PRIMARY KEY (username, server_id)
           )""",
        "CREATE INDEX IF NOT EXISTS idx_merge_access_user ON merge_user_access(username, position)",
    )),
)

# Columns added to tables that may predate this version of the schema. Each is
# individually idempotent, so an upgrade over an existing database is safe.
SCHEMA_UPGRADES = (
    "ALTER TABLE IF EXISTS ssh_log         ADD COLUMN IF NOT EXISTS event_hash TEXT",
    "ALTER TABLE IF EXISTS web_login_log   ADD COLUMN IF NOT EXISTS tried_password TEXT",
    "ALTER TABLE IF EXISTS web_login_log   ADD COLUMN IF NOT EXISTS fp_hash TEXT",
    "ALTER TABLE IF EXISTS web_login_log   ADD COLUMN IF NOT EXISTS fingerprint TEXT",
    "ALTER TABLE IF EXISTS web_login_block ADD COLUMN IF NOT EXISTS note TEXT",
    "ALTER TABLE IF EXISTS http_access_log ADD COLUMN IF NOT EXISTS response_body TEXT",
    "ALTER TABLE IF EXISTS http_access_log ADD COLUMN IF NOT EXISTS content_type TEXT",
    "ALTER TABLE IF EXISTS http_access_log ADD COLUMN IF NOT EXISTS response_size INTEGER",
    "ALTER TABLE IF EXISTS merge_server ADD COLUMN IF NOT EXISTS remote_version VARCHAR(64) NOT NULL DEFAULT ''",
    "ALTER TABLE IF EXISTS merge_server ADD COLUMN IF NOT EXISTS link_key_cipher TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE IF EXISTS merge_request ADD COLUMN IF NOT EXISTS remote_version VARCHAR(64) NOT NULL DEFAULT ''",
    "ALTER TABLE IF EXISTS merge_request ADD COLUMN IF NOT EXISTS peer_key_cipher TEXT NOT NULL DEFAULT ''",
)

SCHEMA_TABLES = ("admin", "admin_recovery_code", "system_settings",
                 "management_log", "admin_action", "ssh_log", "web_login_log",
                 "web_fp_block", "web_login_block", "web_session_log",
                 "http_access_log", "ssh", "panel_user",
                 "fw_block", "fw_rule", "cf_tunnel", "cf_route",
                 "mail_config", "mail_box", "mail_message",
                 "panel_identity", "merge_serverkey", "merge_server",
                 "merge_request", "merge_user_access")


def app_connection(cfg):
    """A psycopg2 connection using the panel's own credentials."""
    import psycopg2
    conn = psycopg2.connect(
        dbname=cfg["db_name"], user=cfg["db_user"], password=cfg["db_password"],
        host=cfg["db_host"], port=int(cfg["db_port"]), connect_timeout=CONNECT_TIMEOUT,
    )
    conn.autocommit = True
    return conn

def verify_app_connection(cfg):
    """(True, '') when the panel's own credentials work end to end."""
    try:
        conn = app_connection(cfg)
        conn.close()
        return True, ""
    except Exception as e:
        return False, _short_pg_error(e)

def apply_schema(cfg, channel=None):
    """Create every table the panel needs, reporting each group as it lands."""
    head("Building the panel's table structure")

    try:
        conn = app_connection(cfg)
        runner = ("app", conn)
    except Exception as e:
        if channel is None:
            err(f"cannot reach the database to create tables: {_short_pg_error(e)}")
            return False
        info("using the privileged connection to build the schema")
        runner = ("channel", channel)

    failures = []

    def execute(sql):
        if runner[0] == "app":
            cur = runner[1].cursor()
            try:
                cur.execute(sql)
            finally:
                cur.close()
        else:
            runner[1].execute(sql, db=cfg["db_name"])

    try:
        for label, statements in SCHEMA:
            try:
                for sql in statements:
                    execute(sql)
                ok(f"{label}")
            except Exception as e:
                failures.append((label, _short_pg_error(e)))
                err(f"{label}: {_short_pg_error(e)}")
        for sql in SCHEMA_UPGRADES:
            try:
                execute(sql)
            except Exception:
                pass        # column already present, or table owned elsewhere
    finally:
        if runner[0] == "app":
            runner[1].close()

    if failures:
        err(f"{len(failures)} schema step(s) failed")
        return False

    created = verify_schema(cfg, channel)
    ok(f"{len(created)}/{len(SCHEMA_TABLES)} tables present in "
       f"'{cfg['db_name']}': {', '.join(created)}")
    return len(created) == len(SCHEMA_TABLES)

def verify_schema(cfg, channel=None):
    """Return the schema tables that actually exist in the target database."""
    sql = ("SELECT table_name FROM information_schema.tables "
           "WHERE table_schema = 'public' ORDER BY table_name")
    try:
        conn = app_connection(cfg)
        try:
            cur = conn.cursor()
            cur.execute(sql)
            present = {r[0] for r in cur.fetchall()}
            cur.close()
        finally:
            conn.close()
    except Exception:
        if channel is None:
            return []
        try:
            present = {r[0] for r in channel.query(sql, db=cfg["db_name"])}
        except Exception:
            return []
    return [t for t in SCHEMA_TABLES if t in present]


# --------------------------------------------------------------------------- #
# 6. pg_hba repair, only when the panel's own login is refused
# --------------------------------------------------------------------------- #
def repair_pg_hba(channel, cfg):
    """Prepend a rule allowing the panel's role to log in over loopback TCP.

    Only reached when the role exists with the right password but the host-based
    auth rules still reject it. First matching line wins in pg_hba.conf, so the
    new rules go in ahead of everything else.
    """
    try:
        rows = channel.query("SHOW hba_file")
        hba = rows[0][0]
    except Exception as e:
        warn(f"could not locate pg_hba.conf: {_short_pg_error(e)}")
        return False

    rule_v4 = f"host    {cfg['db_name']}    {cfg['db_user']}    127.0.0.1/32    scram-sha-256"
    rule_v6 = f"host    {cfg['db_name']}    {cfg['db_user']}    ::1/128         scram-sha-256"
    marker = "# --- added by Argus management.py ---"

    step(f"adding a login rule to {hba}")
    if not can_escalate():
        warn("editing pg_hba.conf needs root, skipping")
        return False
    prime_sudo("edit pg_hba.conf")

    rc, current, _ = run(sudo_prefix() + ["cat", hba], timeout=60)
    if rc != 0:
        warn("could not read pg_hba.conf")
        return False
    if rule_v4 in current:
        info("the rule is already there")
        return True

    lines = current.splitlines()
    insert_at = len(lines)
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and stripped.split()[0] in ("local", "host", "hostssl", "hostnossl"):
            insert_at = i
            break
    updated = lines[:insert_at] + [marker, rule_v4, rule_v6, ""] + lines[insert_at:]

    run(sudo_prefix() + ["cp", hba, hba + ".argus.bak"], timeout=60)
    rc, _, stderr = run(sudo_prefix() + ["tee", hba], timeout=60,
                        stdin_input="\n".join(updated) + "\n")
    if rc != 0:
        warn(f"could not write pg_hba.conf: {stderr.strip()[:200]}")
        return False
    try:
        channel.execute("SELECT pg_reload_conf()")
    except Exception:
        run(sudo_prefix() + ["systemctl", "reload", "postgresql"], timeout=120)
    ok(f"pg_hba.conf updated (backup at {hba}.argus.bak)")
    time.sleep(1)
    return True


def ensure_app_login(cfg, channel):
    """Guarantee the panel's own credentials can actually reach the database."""
    working, reason = verify_app_connection(cfg)
    if working:
        ok(f"the panel can log in as '{cfg['db_user']}' to '{cfg['db_name']}'")
        return True

    warn(f"the panel could not log in yet: {reason}")
    if channel and channel.privileged and "authentication" in reason.lower():
        if repair_pg_hba(channel, cfg):
            working, reason = verify_app_connection(cfg)
            if working:
                ok("login works after fixing pg_hba.conf")
                return True

    # A password mismatch on a pre-existing role is the other common cause.
    if channel and channel.privileged:
        step("resetting the role's password to what we just configured")
        try:
            ensure_role(channel, cfg["db_user"], cfg["db_password"])
            working, reason = verify_app_connection(cfg)
            if working:
                ok("login works after resetting the password")
                return True
        except Exception as e:
            warn(f"password reset failed: {_short_pg_error(e)}")

    err(f"the panel still cannot log in: {reason}")
    return False


# --------------------------------------------------------------------------- #
# 7. Panel admin account
# --------------------------------------------------------------------------- #
def _hash_pw(password):
    """Must stay byte-identical to DB._hash_pw or logins will not verify."""
    return recovery.hash_password(password)

def existing_admins(cfg):
    try:
        conn = app_connection(cfg)
        try:
            cur = conn.cursor()
            cur.execute("SELECT username, password_hash FROM admin ORDER BY id")
            rows = cur.fetchall()
            cur.close()
            return [(r[0], r[1]) for r in rows]
        finally:
            conn.close()
    except Exception:
        return []

def setup_admin_account(cfg):
    """Create (or reset) the account used to log into the panel's web UI."""
    head("Panel administrator account")
    current = existing_admins(cfg)
    if current:
        info(f"existing panel admin(s): {', '.join(u for u, _ in current)}")
        if not ask_yes("Create or reset an administrator account now?", True):
            return True
    else:
        info("this is the username and password you will use to sign in to the panel")

    username = ask_identifier("Admin username", "admin")
    while True:
        password = ask_secret("Admin password")
        problem = recovery.password_problem(password, username)
        if problem:
            warn(problem.lower().rstrip("."))
            continue
        if ask_secret("Repeat the admin password") != password:
            warn("the passwords did not match, try again")
            continue
        break

    try:
        conn = app_connection(cfg)
        try:
            cur = conn.cursor()
            cur.execute(
                """INSERT INTO admin (username, password_hash) VALUES (%s, %s)
                   ON CONFLICT (username)
                   DO UPDATE SET password_hash = EXCLUDED.password_hash""",
                (username, _hash_pw(password)))
            # A leftover admin/admin from a previous bootstrap is a live hole.
            weak = _hash_pw("admin")
            cur.execute(
                "DELETE FROM admin WHERE username = 'admin' "
                "AND password_hash = %s AND username <> %s", (weak, username))
            removed = cur.rowcount
            cur.close()
        finally:
            conn.close()
    except Exception as e:
        err(f"could not save the admin account: {_short_pg_error(e)}")
        return False

    ok(f"admin account '{username}' is ready")
    if removed:
        ok("removed the insecure default 'admin'/'admin' account")

    issue_recovery_codes(cfg, username)
    return True


def issue_recovery_codes(cfg, username, announce=True):
    """Mint a fresh set of single-use codes and write them to .recovery."""
    try:
        conn = app_connection(cfg)
        try:
            recovery.ensure_table(conn)
            codes = recovery.generate_codes()
            recovery.replace_codes(conn, username, codes)
        finally:
            conn.close()
        path = recovery.write_recovery_file(HERE, username, codes)
    except Exception as e:
        err(f"could not create recovery codes: {_short_pg_error(e)}")
        return None

    if announce:
        head("Account recovery codes")
        info("if you ever forget the password, these get you back in, one use each")
        for i, code in enumerate(codes, 1):
            print(f"    {_c(str(i) + '.', '2;37')}  {_c(recovery.format_code(code), '1;37')}")
        print()
        ok(f"saved to {path} (owner-only, 0600)")
        info(f"only the hashes are stored in the database, {recovery.RECOVERY_FILENAME}")
        info("is the sole plaintext copy, so keep it somewhere safe and offline")
        warn("anyone holding a code can take over the panel")
    return codes


# --------------------------------------------------------------------------- #
# 8. Config persistence
# --------------------------------------------------------------------------- #
def _env_file_value(key, default=""):
    if not os.path.exists(ENV_PATH):
        return default
    try:
        with open(ENV_PATH) as f:
            for line in f:
                line = line.strip()
                if line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                if k.strip() == key:
                    return v.strip().strip('"').strip("'")
    except Exception:
        pass
    return default

def load_config():
    cfg = dict(DEFAULTS)
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH) as f:
                cfg.update(json.load(f))
        except Exception as e:
            warn(f"could not read deploy.json: {e}")
    if not cfg.get("db_password"):
        cfg["db_password"] = os.environ.get("DB_PASSWORD",
                                            _env_file_value("DB_PASSWORD", ""))
    cfg["db_port"] = int(cfg.get("db_port") or 5432)
    cfg["port"] = int(cfg.get("port") or 8080)
    return cfg

def save_config(cfg):
    """deploy.json keeps the non-secret choices; .env keeps the DB password."""
    public = {k: v for k, v in cfg.items() if k != "db_password"}
    with open(CONFIG_PATH, "w") as f:
        json.dump(public, f, indent=2)
        f.write("\n")
    write_env(cfg)
    os.chmod(CONFIG_PATH, 0o644)

def write_env(cfg):
    lines = [
        "# Written by management.py, keep out of version control.",
        f"DB_NAME={cfg['db_name']}",
        f"DB_USER={cfg['db_user']}",
        f"DB_PASSWORD={cfg['db_password']}",
        f"DB_HOST={cfg['db_host']}",
        f"DB_PORT={cfg['db_port']}",
        "",
    ]
    with open(ENV_PATH, "w") as f:
        f.write("\n".join(lines))
    os.chmod(ENV_PATH, stat.S_IRUSR | stat.S_IWUSR)      # 0600


# --------------------------------------------------------------------------- #
# 9. Network binding
# --------------------------------------------------------------------------- #
def port_available(host, port):
    """True when we could bind here ourselves."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, int(port)))
        return True
    except OSError:
        return False

def choose_binding(cfg):
    head("Where should the panel listen?")
    info("127.0.0.1 keeps the panel private behind nginx; "
         "0.0.0.0 exposes it on every interface")
    cfg["host"] = ask("Bind host", cfg["host"])

    while True:
        raw = ask("Port to serve on", cfg["port"])
        try:
            port = int(raw)
        except ValueError:
            warn("a port must be a number")
            continue
        if not 1 <= port <= 65535:
            warn("a port must be between 1 and 65535")
            continue
        if port < 1024 and not is_root():
            warn(f"port {port} needs root; the service can use it but a "
                 "foreground run cannot")
        if not port_available(cfg["host"], port):
            # Our own service holding the port is fine, we restart it later.
            if service_is_active():
                info(f"port {port} is currently held by {SERVICE_NAME} "
                     "(it will be restarted)")
                cfg["port"] = port
                break
            warn(f"port {port} is already in use by something else")
            if not ask_yes("Use it anyway?", False):
                continue
        cfg["port"] = port
        break

    # A sub-path is only correct when a reverse proxy mounts the panel under one.
    # Setting it for a plain local install makes the browser ask for
    # "<base>/static/dash.css", which this app does not serve at the root, the
    # page then loads unstyled. Say so plainly instead of just showing a default.
    print()
    info("URL base path, leave this EMPTY unless a reverse proxy mounts the")
    info("panel under a sub-path of a bigger site (e.g. example.com/management).")
    info("For a normal or local install, empty is what you want.")
    while True:
        base = ask("URL base path (press Enter for none)", cfg["base_path"]).strip()
        if not base or base == "/":
            cfg["base_path"] = ""
            break
        if not base.startswith("/"):
            base = "/" + base
        base = base.rstrip("/")
        shown = "127.0.0.1" if cfg["host"] in ("0.0.0.0", "::") else cfg["host"]
        warn(f"the panel will only answer on http://{shown}:{cfg['port']}{base}/")
        info(f"plain http://{shown}:{cfg['port']}/ will redirect there")
        if ask_yes(f"Keep the base path '{base}'?", False):
            cfg["base_path"] = base
            break
        info("cleared, leaving the base path empty")
        cfg["base_path"] = ""
        break
    return cfg


# --------------------------------------------------------------------------- #
# 10. systemd service
# --------------------------------------------------------------------------- #
def systemd_available():
    return shutil.which("systemctl") is not None and os.path.isdir("/run/systemd/system")

def service_is_active():
    if not shutil.which("systemctl"):
        return False
    rc, out, _ = run(["systemctl", "is-active", SERVICE_NAME], timeout=30)
    return out.strip() == "active"

def build_unit(cfg):
    python = python_for_service()
    return f"""[Unit]
Description=Argus Management, Server Management Panel (FastAPI)
Documentation=https://github.com/Nahom-digital/argus-management
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory={HERE}
ExecStart={python} {os.path.join(HERE, 'management.py')} --serve
Restart=always
RestartSec=5
User=root
Environment=PYTHONUNBUFFERED=1
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"""

def write_unit(cfg):
    unit = build_unit(cfg)
    try:
        with open(UNIT_PATH, "w") as f:
            f.write(unit)
        return True
    except (PermissionError, OSError) as e:
        if e.errno not in (errno.EACCES, errno.EPERM):
            err(f"could not write {UNIT_PATH}: {e}")
            return False

    if not can_escalate():
        err(f"writing {UNIT_PATH} needs root (install sudo, or re-run as root)")
        return False
    prime_sudo("install the systemd service")
    rc, _, stderr = run(sudo_prefix() + ["tee", UNIT_PATH], timeout=60, stdin_input=unit)
    if rc != 0:
        detail = stderr.strip().splitlines()
        if any("password" in line or "terminal is required" in line for line in detail):
            err("installing a system service needs root, and sudo could not ask "
                "for your password here")
            info("re-run it yourself with:")
            print(_c("      sudo python3 management.py --service", "1;37"))
        else:
            err(f"could not write {UNIT_PATH}: {(detail or [''])[-1][:200]}")
        return False
    return True

def install_service(cfg, start=True):
    """Install, enable and (optionally) start the systemd unit."""
    head("Installing the background service")

    if not systemd_available():
        err("systemd is not available on this host")
        info("run the panel in the foreground instead:  python3 management.py --serve")
        return False

    if not write_unit(cfg):
        return False
    ok(f"wrote {UNIT_PATH}")

    run(sudo_prefix() + ["systemctl", "daemon-reload"], timeout=120)
    rc, _, stderr = run(sudo_prefix() + ["systemctl", "enable", SERVICE_NAME], timeout=120)
    if rc != 0:
        warn(f"could not enable the service: {stderr.strip()[:200]}")
    else:
        ok(f"{SERVICE_NAME} will start automatically on boot")

    if not start:
        return True

    step("starting the service …")
    rc, _, stderr = run(sudo_prefix() + ["systemctl", "restart", SERVICE_NAME], timeout=180)
    if rc != 0:
        err(f"could not start the service: {stderr.strip()[:200]}")
        info(f"look at the log:  journalctl -u {SERVICE_NAME} -n 50 --no-pager")
        return False

    # Confirm it is genuinely up rather than crash-looping.
    host, port = cfg["host"], int(cfg["port"])
    probe_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    for _ in range(20):
        time.sleep(0.5)
        if service_is_active() and port_is_open(probe_host, port, timeout=1):
            ok(f"{SERVICE_NAME} is active and listening")
            return True
    if service_is_active():
        warn(f"{SERVICE_NAME} is active but nothing is listening on port {port} yet")
        info(f"check the log:  journalctl -u {SERVICE_NAME} -n 50 --no-pager")
        return True

    err(f"{SERVICE_NAME} failed to stay running")
    rc, out, _ = run(["journalctl", "-u", SERVICE_NAME, "-n", "20", "--no-pager"], timeout=60)
    if out.strip():
        print(out.strip())
    return False

def announce_service(cfg):
    base = cfg.get("base_path", "") or "/"
    host = cfg["host"]
    shown = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    print()
    print(_c(f"  ► Your management panel is running on port {cfg['port']}", "1;32"))
    print(_c(f"    http://{shown}:{cfg['port']}{base}", "1;37"))
    print()
    info("it runs in the background and starts again on boot")
    info(f"status:   systemctl status {SERVICE_NAME}")
    info(f"restart:  systemctl restart {SERVICE_NAME}")
    info(f"stop:     systemctl stop {SERVICE_NAME}")
    info(f"logs:     journalctl -u {SERVICE_NAME} -f")
    print()


# --------------------------------------------------------------------------- #
# 11. --upgrade: pull the latest code from GitHub and restart
# --------------------------------------------------------------------------- #
def git(*args, timeout=600):
    # The panel is often run as root from a checkout the normal user cloned.
    # Git refuses those unless the directory is marked safe ("dubious
    # ownership"), so trust just this install directory for our own commands.
    # We are already executing this file from HERE, so this adds no privilege.
    safe_dir = os.path.realpath(HERE)
    return run(["git", "-c", f"safe.directory={safe_dir}", "-C", HERE] + list(args),
               timeout=timeout)

def is_git_checkout():
    # Require HERE itself to be the repository root. A copy inside some other
    # git project (a dotfiles repo, for example) must not make --upgrade pull
    # and restart the parent project instead of this install.
    rc, out, _ = git("rev-parse", "--show-toplevel", timeout=60)
    return (rc == 0
            and bool(out.strip())
            and os.path.realpath(out.strip()) == os.path.realpath(HERE))

def _has_git_metadata():
    return os.path.exists(os.path.join(HERE, ".git"))

def _keep_deployment_state_out_of_git():
    """Never stage or reset deployment secrets during a copied-install adoption.

    Modern versions ignore these in .gitignore, but an old copy may not. The
    repository-local exclude file makes the rule apply regardless.
    """
    exclude = os.path.join(HERE, ".git", "info", "exclude")
    try:
        os.makedirs(os.path.dirname(exclude), exist_ok=True)
        with open(exclude, "a") as f:
            for name in DELETE_LOCAL_STATE:
                f.write(f"/{name}\n")
    except OSError:
        pass

def _snapshot_copied_install():
    """Save the current source tree on a local branch before replacing it."""
    rc, _, _ = git("add", "-A", timeout=300)
    if rc != 0:
        return False
    rc, tree, _ = git("write-tree", timeout=60)
    if rc != 0 or not tree.strip():
        return False
    rc, commit, _ = git(
        "-c", "user.name=Argus Upgrade",
        "-c", "user.email=argus-upgrade@localhost",
        "commit-tree", tree.strip(),
        "-m", "Snapshot of the copied install before conversion to git",
        timeout=120,
    )
    if rc != 0 or not commit.strip():
        return False
    rc, _, _ = git("branch", "-f", UPGRADE_BACKUP_BRANCH, commit.strip(), timeout=60)
    return rc == 0

def adopt_git_checkout():
    """Turn a copied install into a git checkout without losing deployment state.

    A copied install has the source files but no .git directory. Initialise a
    repository here, save the old source on a local backup branch, fetch the
    upstream branch, then reset the working tree to it. deploy.json, .env and
    the other ignored runtime secrets are left untouched.
    """
    step("this directory has no git history; converting the copy into a checkout")
    rc, _, stderr = run(["git", "init", "-q", HERE], timeout=120)
    if rc != 0:
        err(f"git init failed: {stderr.strip()[:200]}")
        return False
    rc, _, stderr = git("symbolic-ref", "HEAD", f"refs/heads/{UPGRADE_REPO_BRANCH}",
                        timeout=60)
    if rc != 0:
        err(f"could not set the git branch: {stderr.strip()[:200]}")
        return False
    _keep_deployment_state_out_of_git()

    rc, _, stderr = git("remote", "add", "origin", UPGRADE_REPO_URL, timeout=60)
    if rc != 0:
        # A previous adoption may have stopped after adding the remote.
        rc, _, stderr = git("remote", "set-url", "origin", UPGRADE_REPO_URL, timeout=60)
    if rc != 0:
        err(f"could not configure the git remote: {stderr.strip()[:200]}")
        return False

    step(f"fetching {UPGRADE_REPO_BRANCH} from GitHub …")
    rc, _, stderr = git("fetch", "--prune", "origin", UPGRADE_REPO_BRANCH)
    if rc != 0:
        err(f"git fetch failed: {stderr.strip()[:200]}")
        info("check this server's network connection and that GitHub is reachable")
        return False

    if not _snapshot_copied_install():
        err("could not save a backup of the copied source files")
        info("nothing was replaced; re-clone the project instead:")
        info(f"  git clone {UPGRADE_REPO_URL}")
        return False

    step("replacing the copied source with the latest checkout (deployment files are kept)")
    rc, _, stderr = git("reset", "--hard", f"origin/{UPGRADE_REPO_BRANCH}", timeout=180)
    if rc != 0:
        err(f"git reset failed: {stderr.strip()[:200]}")
        info(f"your old source is still available on the local branch "
             f"'{UPGRADE_BACKUP_BRANCH}'")
        return False
    rc, _, stderr = git("branch", "--set-upstream-to",
                        f"origin/{UPGRADE_REPO_BRANCH}", UPGRADE_REPO_BRANCH,
                        timeout=60)
    if rc != 0:
        warn(f"could not set the upstream branch: {stderr.strip()[:200]}")
        info("the code is updated, but the next --upgrade may need a branch argument")

    ok("converted the copied install to a git checkout")
    info(f"the previous files are saved on the local branch '{UPGRADE_BACKUP_BRANCH}'")
    return True

def restart_service(cfg):
    """Restart the systemd unit and confirm it comes back listening."""
    if not systemd_available() or not os.path.exists(UNIT_PATH):
        warn(f"{SERVICE_NAME} is not installed as a service, nothing to restart")
        info("run it in the foreground with:  python3 management.py --serve")
        info("or install the service with:    python3 management.py --service")
        return False

    # The unit embeds the interpreter path; regenerate it if that has drifted
    # (e.g. the upgrade introduced a .venv that did not exist before).
    try:
        with open(UNIT_PATH) as f:
            if f.read() != build_unit(cfg):
                step("service definition changed, rewriting the unit")
                if write_unit(cfg):
                    run(sudo_prefix() + ["systemctl", "daemon-reload"], timeout=120)
    except OSError:
        pass

    step("restarting the service …")
    rc, _, stderr = run(sudo_prefix() + ["systemctl", "restart", SERVICE_NAME], timeout=180)
    if rc != 0:
        lines = stderr.strip().splitlines()
        if any("password" in ln or "terminal is required" in ln for ln in lines):
            err("restarting the service needs root, and sudo could not ask for "
                "your password here")
            info("the code is already updated, finish it with:")
            print(_c(f"      sudo systemctl restart {SERVICE_NAME}", "1;37"))
        else:
            err(f"could not restart {SERVICE_NAME}: {(lines or [''])[-1][:200]}")
            info(f"check the log:  journalctl -u {SERVICE_NAME} -n 50 --no-pager")
        return False

    host, port = cfg["host"], int(cfg["port"])
    probe_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    for _ in range(20):
        time.sleep(0.5)
        if service_is_active() and port_is_open(probe_host, port, timeout=1):
            ok(f"{SERVICE_NAME} is back up on port {port}")
            return True
    err(f"{SERVICE_NAME} did not come back on port {port}")
    info(f"check the log:  journalctl -u {SERVICE_NAME} -n 50 --no-pager")
    return False

def upgrade_mode():
    """`--upgrade`: git pull the latest code, refresh deps/schema, restart."""
    banner()
    head("Upgrading from GitHub")

    if not shutil.which("git"):
        err("git is not installed, cannot pull updates")
        return 1
    if not is_git_checkout():
        if _has_git_metadata():
            rc, out, stderr = git("rev-parse", "--is-inside-work-tree", timeout=60)
            err(f"git cannot read the checkout at {HERE}")
            detail = (stderr or out).strip().splitlines()
            if detail:
                info(detail[-1][:300])
            info("the .git directory is present, but git refused to use it")
            info("if this is an ownership error, mark the directory safe and retry:")
            info(f"  git config --global --add safe.directory "
                 f"{shlex.quote(os.path.realpath(HERE))}")
            return 1
        if not adopt_git_checkout():
            err("could not convert this copied install into a git checkout")
            info("re-clone the project and keep your deploy.json/.env files:")
            info(f"  git clone {UPGRADE_REPO_URL}")
            return 1

    rc, branch, _ = git("rev-parse", "--abbrev-ref", "HEAD", timeout=60)
    branch = branch.strip() or "main"
    rc, origin, _ = git("remote", "get-url", "origin", timeout=60)
    if rc != 0:
        err("this checkout has no 'origin' remote to pull from")
        return 1
    info(f"repository: {origin.strip()}")
    info(f"branch:     {branch}")

    # Never throw away work that is only on this machine.
    rc, dirty, _ = git("status", "--porcelain", timeout=120)
    tracked = [ln for ln in dirty.splitlines() if ln and not ln.startswith("??")]
    if tracked:
        err("there are uncommitted changes to tracked files:")
        for line in tracked[:10]:
            info("  " + line)
        info("commit or stash them, then run --upgrade again")
        return 1

    step("fetching from origin …")
    rc, _, stderr = git("fetch", "--prune", "origin")
    if rc != 0:
        err(f"git fetch failed: {stderr.strip()[:200]}")
        return 1

    rc, log, _ = git("log", "--oneline", f"HEAD..origin/{branch}", timeout=120)
    incoming = [ln for ln in log.splitlines() if ln.strip()]

    if not incoming:
        ok("already up to date, no new commits on origin")
        updated = False
    else:
        print(f"  {_c(len(incoming), '1;37')} new commit(s) to apply:")
        for line in incoming[:15]:
            info("  " + line)
        if len(incoming) > 15:
            info(f"  … and {len(incoming) - 15} more")
        step("pulling …")
        rc, _, stderr = git("pull", "--ff-only", "origin", branch)
        if rc != 0:
            err(f"fast-forward pull failed: {stderr.strip()[:200]}")
            info("your branch has diverged from origin; reconcile it by hand")
            return 1
        rc, after, _ = git("rev-parse", "--short", "HEAD", timeout=60)
        ok(f"code updated to {after.strip()}")
        updated = True

    # A new revision may have added dependencies or tables.
    if _missing_dependencies():
        ensure_python_deps()
    else:
        ok("dependencies already satisfied")

    # A new revision may also need more of the host than the last one did. This
    # is idempotent, so running it on every upgrade costs nothing when it is
    # already in place.
    if nginx_installed():
        ensure_nginx_stream()
    install_cloudflared()
    install_mail_prerequisites()
    install_terminal_jail()

    cfg = load_config()
    if os.path.exists(CONFIG_PATH):
        working, reason = verify_app_connection(cfg)
        if working:
            missing_tables = [t for t in SCHEMA_TABLES
                              if t not in verify_schema(cfg)]
            if missing_tables:
                step(f"applying {len(missing_tables)} new table(s)")
                apply_schema(cfg)
            else:
                ok("database schema already up to date")
        else:
            warn(f"skipping the schema check, database unreachable: {reason}")
    else:
        warn("no deploy.json yet, run the setup wizard before serving")
        return 1

    head("Restarting")
    if not restart_service(cfg):
        return 1
    announce_service(cfg)
    return 0


# --------------------------------------------------------------------------- #
# 12. Run the panel
# --------------------------------------------------------------------------- #
def serve(cfg):
    """Run the FastAPI panel in this process (blocks until stopped)."""
    # Credentials must be in the environment BEFORE DB.py / panel.py import,
    # because DB.py reads DB_CONFIG at import time.
    os.environ["DB_NAME"] = str(cfg["db_name"])
    os.environ["DB_USER"] = str(cfg["db_user"])
    os.environ["DB_PASSWORD"] = str(cfg["db_password"])
    os.environ["DB_HOST"] = str(cfg["db_host"])
    os.environ["DB_PORT"] = str(cfg["db_port"])
    os.environ["MGMT_BASE"] = str(cfg.get("base_path", ""))

    # Service starts should heal themselves rather than crash on a missing import.
    if _missing_dependencies():
        ensure_python_deps()

    working, reason = verify_app_connection(cfg)
    if not working:
        err(f"database connection failed: {reason}")
        info("re-run the setup wizard to fix it:  python3 management.py")
        sys.exit(1)

    import uvicorn
    import panel                      # the FastAPI app

    host, port = cfg["host"], int(cfg["port"])
    if hasattr(panel, "SERVER_RUNTIME"):
        panel.SERVER_RUNTIME["host"], panel.SERVER_RUNTIME["port"] = host, port

    # keep the panel's own Config tab in sync with what we actually bound
    try:
        import DB
        DB.set_setting("management_host", host)
        DB.set_setting("management_port", port)
    except Exception:
        pass

    base = cfg.get("base_path", "") or "/"
    shown = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    print(_c(f"\n  ► Management panel is running on http://{shown}:{port}{base}", "1;32"))
    print(_c(f"    (bound to {host}:{port})\n", "2;37"))
    # uvicorn logs to stderr; flush ours first so the two stay in order when
    # stdout is a pipe or the journal rather than a terminal.
    sys.stdout.flush()
    # proxy_headers=False on purpose. Uvicorn otherwise rewrites the socket peer
    # from X-Forwarded-For, and the panel's Cloudflare ingress gate rules on that
    # peer. A tunnel or proxy forwards the visitor's own address in that header,
    # so the gate would judge the visitor instead of the hop and answer 403 to
    # every request. panel._hop_ip reads X-Real-IP itself, from a local hop only.
    uvicorn.run(panel.app, host=host, port=port, log_level="info",
                proxy_headers=False)


def show_status():
    banner()
    cfg = load_config()
    head("Configuration")
    if os.path.exists(CONFIG_PATH):
        ok(f"deploy.json: {CONFIG_PATH}")
    else:
        warn("deploy.json does not exist, run the wizard first")
    info(f"database:  {cfg['db_user']}@{cfg['db_host']}:{cfg['db_port']}/{cfg['db_name']}")
    info(f"binding:   {cfg['host']}:{cfg['port']}{cfg.get('base_path') or ''}")
    info(f"python:    {python_for_service()}")

    head("Dependencies")
    missing = _missing_dependencies()
    if missing:
        warn("missing: " + ", ".join(m[0] for m in missing))
    else:
        ok("all Python dependencies present")

    head("Database")
    if not postgres_is_up(cfg["db_host"], cfg["db_port"]):
        err(f"no PostgreSQL server on {cfg['db_host']}:{cfg['db_port']}")
    else:
        working, reason = verify_app_connection(cfg)
        if working:
            ok(f"connected to '{cfg['db_name']}'")
            present = verify_schema(cfg)
            missing_tables = [t for t in SCHEMA_TABLES if t not in present]
            if missing_tables:
                warn(f"missing tables: {', '.join(missing_tables)}")
            else:
                ok(f"all {len(SCHEMA_TABLES)} panel tables present")
            admins = existing_admins(cfg)
            if admins:
                ok(f"admin account(s): {', '.join(u for u, _ in admins)}")
                try:
                    conn = app_connection(cfg)
                    try:
                        for username, _ in admins:
                            unused, total = recovery.remaining(conn, username)
                            if total == 0:
                                warn(f"'{username}' has no recovery codes, "
                                     "run:  python3 management.py --recovery-codes")
                            elif unused == 0:
                                warn(f"'{username}' has used all {total} recovery codes")
                            else:
                                ok(f"recovery codes for '{username}': "
                                   f"{unused} of {total} unused")
                    finally:
                        conn.close()
                except Exception:
                    pass
            else:
                warn("no admin account configured")
        else:
            err(f"cannot connect: {reason}")

    head("Service")
    if not systemd_available():
        info("systemd is not available on this host")
    elif not os.path.exists(UNIT_PATH):
        info(f"{SERVICE_NAME} is not installed, "
             "run:  python3 management.py --service")
    else:
        rc, out, _ = run(["systemctl", "is-active", SERVICE_NAME], timeout=30)
        state = out.strip() or "unknown"
        (ok if state == "active" else warn)(f"{SERVICE_NAME}: {state}")
    print()


def recovery_codes_mode():
    """`--recovery-codes`: mint a fresh set, retiring whatever came before."""
    banner()
    if not os.path.exists(CONFIG_PATH):
        err("no deploy.json yet, run the setup wizard first")
        info("  python3 management.py")
        return 1
    cfg = load_config()
    if _missing_dependencies():
        ensure_python_deps()

    working, reason = verify_app_connection(cfg)
    if not working:
        err(f"database connection failed: {reason}")
        return 1

    admins = existing_admins(cfg)
    if not admins:
        err("there is no panel admin account yet, run the wizard first")
        return 1

    if len(admins) == 1:
        username = admins[0][0]
    else:
        info("accounts: " + ", ".join(u for u, _ in admins))
        username = ask("Which account", admins[0][0])
        if username not in [u for u, _ in admins]:
            err(f"no such account: {username}")
            return 1

    warn(f"this retires every existing recovery code for '{username}'")
    if not ask_yes("Generate a new set now?", True):
        info("nothing changed")
        return 0

    return 0 if issue_recovery_codes(cfg, username) else 1


# --------------------------------------------------------------------------- #
# 13. The wizard
# --------------------------------------------------------------------------- #
def wizard():
    banner()
    cfg = load_config()

    # --- 1. dependencies (may re-exec into .venv and never return) ---------- #
    ensure_python_deps()

    # --- 2. the database server -------------------------------------------- #
    head("PostgreSQL server")
    cfg["db_host"] = ask("PostgreSQL host", cfg["db_host"])
    while True:
        try:
            cfg["db_port"] = int(ask("PostgreSQL port", cfg["db_port"]))
            break
        except ValueError:
            warn("a port must be a number")
    if not ensure_postgres(cfg["db_host"], cfg["db_port"]):
        sys.exit(1)
    if install_nginx():   # best-effort, only the Proxy page in Config needs it
        ensure_nginx_stream()
    install_cloudflared()  # best-effort too, for the Cloudflare Tunnel card
    install_mail_prerequisites()   # Docker and Compose, for receiving mail
    install_terminal_jail()        # bubblewrap, for a limited staff terminal

    # --- 3. a privileged connection ---------------------------------------- #
    channel = obtain_admin_channel(cfg)
    if channel is None:
        err("could not get into PostgreSQL with any method")
        info("check that the server accepts connections, then re-run the wizard")
        sys.exit(1)

    # --- 4. pick or build the database ------------------------------------- #
    cfg = choose_database(channel, cfg)

    # --- 5. make sure the panel itself can log in -------------------------- #
    head("Verifying the panel's database login")
    if not ensure_app_login(cfg, channel):
        info("fix the PostgreSQL authentication rules, then re-run the wizard")
        sys.exit(1)

    # --- 6. tables ---------------------------------------------------------- #
    if not apply_schema(cfg, channel):
        err("the schema is incomplete, the panel would not run correctly")
        sys.exit(1)

    # --- 7. the admin account ---------------------------------------------- #
    if not setup_admin_account(cfg):
        sys.exit(1)

    # --- 8. binding --------------------------------------------------------- #
    cfg = choose_binding(cfg)

    save_config(cfg)
    ok(f"saved {os.path.basename(CONFIG_PATH)} and .env")

    # --- 9. service or foreground ------------------------------------------ #
    head("Run as a background service?")
    info("as a service the panel keeps running after you close this terminal, "
         "and starts again on boot")
    if ask_yes("Install and run the panel as a service now?", True):
        if install_service(cfg, start=True):
            announce_service(cfg)
            sys.exit(0)
        err("the service could not be installed")
        if not ask_yes("Run in the foreground instead?", True):
            sys.exit(1)

    print()
    warn("running in the FOREGROUND, this terminal now owns the panel")
    info("if you exit here (Ctrl+C) or close this terminal, the panel stops too")
    info("to run it as a background service instead, run:")
    print(_c("      python3 management.py --service", "1;37"))
    sys.stdout.flush()
    serve(cfg)


def service_mode():
    """`--service`: install + start the service from an existing config, then exit."""
    banner()
    if not os.path.exists(CONFIG_PATH):
        err("no deploy.json yet, run the setup wizard first")
        info("  python3 management.py")
        sys.exit(1)
    cfg = load_config()
    ensure_python_deps()

    working, reason = verify_app_connection(cfg)
    if not working:
        err(f"database connection failed: {reason}")
        info("re-run the setup wizard:  python3 management.py")
        sys.exit(1)
    ok(f"database '{cfg['db_name']}' reachable")

    if install_service(cfg, start=True):
        announce_service(cfg)
        sys.exit(0)
    sys.exit(1)


# --------------------------------------------------------------------------- #
# 13. --delete: remove the service, database, credentials and the checkout
# --------------------------------------------------------------------------- #
def _unit_active(name):
    if not shutil.which("systemctl"):
        return False
    rc, out, _ = run(["systemctl", "is-active", name], timeout=30)
    return out.strip() == "active"


def _systemctl_sudo(*args, timeout=180):
    if not shutil.which("systemctl"):
        return 127, "", "systemctl: not found"
    return run(sudo_prefix() + ["systemctl"] + list(args), timeout=timeout)


def _stop_delete_service(name, unit_path):
    """Stop one Argus unit without removing its definition yet."""
    if not os.path.lexists(unit_path) and not _unit_active(name):
        return True, f"{name} is not installed"
    rc, _, stderr = _systemctl_sudo("stop", name)
    if rc != 0 and _unit_active(name):
        return False, stderr.strip()[:300] or f"could not stop {name}"
    for _ in range(10):
        if not _unit_active(name):
            return True, f"{name} stopped"
        time.sleep(0.5)
    return False, f"{name} is still active"


def _remove_delete_service(name, unit_path, best_effort=False):
    """Disable and delete a unit, its enablement links and systemd's load cache."""
    installed = os.path.lexists(unit_path)
    active = _unit_active(name)
    if not installed and not active:
        return True, f"{name} is not installed"

    if shutil.which("systemctl"):
        _systemctl_sudo("disable", "--now", name)
        _systemctl_sudo("reset-failed", name)
    removed = True
    try:
        if os.path.lexists(unit_path):
            os.remove(unit_path)
    except OSError:
        removed = False
    if not removed:
        if not can_escalate():
            if best_effort:
                warn(f"could not remove {unit_path} (needs root)")
                return False, f"{unit_path} needs root"
            return False, f"could not remove {unit_path} (needs root)"
        rc, _, stderr = run(sudo_prefix() + ["rm", "-f", "--", unit_path], timeout=60)
        removed = rc == 0
        if not removed and best_effort:
            warn(f"could not remove {unit_path}: {stderr.strip()[:200]}")

    dropin = unit_path + ".d"
    if os.path.isdir(dropin):
        try:
            shutil.rmtree(dropin)
        except OSError:
            if can_escalate():
                run(sudo_prefix() + ["rm", "-rf", "--", dropin], timeout=60)

    for link in glob.glob(f"/etc/systemd/system/*.wants/{name}.service"):
        try:
            os.remove(link)
        except OSError:
            if can_escalate():
                run(sudo_prefix() + ["rm", "-f", "--", link], timeout=60)

    if shutil.which("systemctl"):
        _systemctl_sudo("daemon-reload", timeout=120)
    if os.path.isdir(dropin):
        removed = False
    if not removed:
        return False, f"{unit_path} still exists"
    return True, f"{name} removed"


def _delete_database_channel(cfg, assume_yes):
    """Open the most privileged PostgreSQL channel we can find without guessing."""
    channel = discover_admin_channel(cfg, quiet=True)
    if (channel is None and can_escalate() and not sudo_is_cached()
            and prime_sudo("reach PostgreSQL as the 'postgres' system user")):
        channel = discover_admin_channel(cfg, quiet=True)
    if channel is None and not assume_yes and sys.stdin.isatty():
        channel = obtain_admin_channel(cfg)
    return channel


def _drop_configured_database(channel, name):
    name = str(name or "").strip()
    if not name:
        return True, "no database configured"
    if name in SYSTEM_DATABASES:
        warn(f"refusing to drop PostgreSQL system database '{name}'")
        return True, f"system database '{name}' left alone"
    try:
        exists = database_exists(channel, name)
    except Exception as e:
        return False, f"could not check database '{name}': {_short_pg_error(e)}"
    if not exists:
        return True, f"database '{name}' is already gone"

    try:
        channel.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            f"WHERE datname = {qlit(name)} AND pid <> pg_backend_pid()")
    except Exception:
        pass        # DROP ... WITH (FORCE) below is the fallback on PostgreSQL 13+.

    try:
        channel.execute(f"DROP DATABASE IF EXISTS {qident(name)}")
    except Exception as first:
        try:
            channel.execute(f"DROP DATABASE IF EXISTS {qident(name)} WITH (FORCE)")
        except Exception as second:
            return False, (f"could not drop database '{name}': "
                           f"{_short_pg_error(second if second else first)}")
    try:
        if database_exists(channel, name):
            return False, f"database '{name}' still exists after DROP"
    except Exception as e:
        return False, f"could not verify database removal: {_short_pg_error(e)}"
    return True, f"database '{name}' removed"


def _drop_configured_role(channel, role, dbname):
    """Drop the app role only when it is dedicated to this deployment.

    PostgreSQL itself refuses a DROP ROLE that is still referenced by objects
    in another database, which is the final guard against removing a role that
    somebody else is using.
    """
    role = str(role or "").strip()
    if not role:
        return True, "no database role configured"
    if role in PROTECTED_DB_ROLES:
        warn(f"refusing to drop protected PostgreSQL role '{role}'")
        return True, f"protected role '{role}' left alone"
    if str(getattr(channel, "user", "") or "") == role:
        warn(f"the active PostgreSQL connection is using '{role}', leaving the role in place")
        return True, f"role '{role}' left in place"
    try:
        rows = channel.query(
            f"SELECT rolsuper FROM pg_roles WHERE rolname = {qlit(role)}")
    except Exception as e:
        return False, f"could not inspect role '{role}': {_short_pg_error(e)}"
    if not rows:
        return True, f"role '{role}' is already gone"
    if str(rows[0][0]).lower() in ("true", "t", "1"):
        warn(f"refusing to drop superuser role '{role}'")
        return True, f"superuser role '{role}' left alone"

    try:
        owned = channel.query(
            "SELECT datname FROM pg_database WHERE datdba = "
            f"(SELECT oid FROM pg_roles WHERE rolname = {qlit(role)})")
    except Exception as e:
        return False, f"could not inspect databases owned by '{role}': {_short_pg_error(e)}"
    others = [r[0] for r in owned if r and r[0] != dbname]
    if others:
        warn(f"role '{role}' still owns {', '.join(others)}; leaving it in place")
        return True, f"shared role '{role}' left in place"

    try:
        channel.execute(f"DROP ROLE IF EXISTS {qident(role)}")
    except Exception as e:
        warn(f"role '{role}' still has dependencies in PostgreSQL: {_short_pg_error(e)}")
        return True, f"role '{role}' left in place"
    return True, f"role '{role}' removed"


def _staff_os_accounts(channel, dbname):
    """Read the generated argus_* accounts before their database is removed."""
    if not dbname or dbname in SYSTEM_DATABASES:
        return []
    try:
        rows = channel.query(
            "SELECT os_username FROM panel_user "
            "WHERE os_username IS NOT NULL AND os_username <> ''", db=dbname)
    except Exception:
        return []
    out = []
    for row in rows:
        name = str(row[0] if row else "").strip()
        if (name.startswith("argus_") and len(name) <= 32
                and re.fullmatch(r"argus_[a-z0-9_]+", name)):
            out.append(name)
    return sorted(set(out))


def _remove_staff_os_accounts(names):
    if not names:
        return True
    if not can_escalate():
        warn("staff OS accounts need root to remove: " + ", ".join(names))
        return False
    ok_all = True
    for name in names:
        if not panel_users.os_account_exists(name):
            continue
        rc, _, stderr = run(sudo_prefix() + ["userdel", "-r", name], timeout=120)
        if rc == 0:
            ok(f"removed OS account {name}")
        else:
            ok_all = False
            warn(f"could not remove OS account {name}: {stderr.strip()[:200]}")
    return ok_all


def _remove_local_state():
    ok_all = True
    for name in DELETE_LOCAL_STATE:
        path = os.path.join(HERE, name)
        if not os.path.lexists(path):
            continue
        try:
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path)
            else:
                os.remove(path)
        except OSError:
            if can_escalate():
                rc, _, stderr = run(sudo_prefix() + ["rm", "-rf", "--", path], timeout=300)
                if rc != 0:
                    ok_all = False
                    warn(f"could not remove {path}: {stderr.strip()[:200]}")
            else:
                ok_all = False
                warn(f"could not remove {path} (needs root)")
    return ok_all


def _remove_install_directory():
    """Remove the checkout itself, after proving it is the running install."""
    target = os.path.realpath(HERE)
    if target in ("/", os.path.expanduser("~")) or not os.path.isfile(
            os.path.join(target, "management.py")):
        return False, f"refusing to remove unexpected install path {target}"
    previous_cwd = os.getcwd()
    try:
        os.chdir("/")
    except OSError:
        previous_cwd = ""
    try:
        shutil.rmtree(target)
    except OSError:
        if not can_escalate():
            return False, f"could not remove {target} (needs root)"
        rc, _, stderr = run(sudo_prefix() + ["rm", "-rf", "--", target], timeout=300)
        if rc != 0:
            return False, f"could not remove {target}: {stderr.strip()[:200]}"
    if os.path.exists(target):
        return False, f"{target} still exists"
    # The normal uninstall removes the shell's working directory too, so there
    # is nowhere to return to. Tests and partial removals still get their cwd.
    if previous_cwd and os.path.isdir(previous_cwd):
        try:
            os.chdir(previous_cwd)
        except OSError:
            pass
    return True, f"{target} removed"


def _delete_confirmation(cfg, assume_yes):
    dbname = str(cfg.get("db_name") or "") if cfg else ""
    dbuser = str(cfg.get("db_user") or "") if cfg else ""
    print()
    info(f"service:   {SERVICE_NAME} ({UNIT_PATH})")
    if dbname:
        info(f"database:  {dbuser}@{cfg.get('db_host')}:{cfg.get('db_port')}/{dbname}")
    else:
        info("database:  not configured, skipping")
    info(f"directory: {HERE} (including .env, deploy.json, secrets, virtualenv and source)")
    warn("this permanently deletes the database, the service and the entire install directory")
    info("shared packages and third-party data such as nginx hosts, firewall rules, "
         "mailboxes and Cloudflare tunnel credentials are left alone")
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        err("refusing to delete without confirmation in a non-interactive shell")
        info("re-run with --delete --yes only when you are certain")
        return False
    if ask("Type DELETE to continue", "") != "DELETE":
        info("nothing was removed")
        return False
    return True


def delete_mode(assume_yes=False):
    """`--delete`: stop and remove the service, drop the configured database,
    delete generated OS accounts and remove every deployment file and the
    checkout itself. Shared system packages are deliberately left installed."""
    banner()
    head("Removing Argus Management")

    cfg = None
    if os.path.exists(CONFIG_PATH):
        try:
            cfg = load_config()
        except Exception as e:
            err(f"could not read {CONFIG_PATH}: {e}")
            info("nothing was removed")
            return 1
    else:
        warn("no deploy.json found; no database target is known")

    if not _delete_confirmation(cfg, assume_yes):
        return 1

    dbname = str(cfg.get("db_name") or "") if cfg else ""
    dbuser = str(cfg.get("db_user") or "") if cfg else ""
    channel = None
    staff_accounts = []
    if dbname:
        channel = _delete_database_channel(cfg, assume_yes)
        if channel is None:
            err(f"could not reach PostgreSQL at "
                f"{cfg.get('db_host')}:{cfg.get('db_port')}; nothing was removed")
            info("start PostgreSQL, or remove deploy.json and the install directory manually")
            return 1
        staff_accounts = _staff_os_accounts(channel, dbname)

    system_units = [p for p in (UNIT_PATH, TUNNEL_UNIT_PATH) if os.path.lexists(p)]
    source_writable = (os.access(HERE, os.W_OK)
                       and os.access(os.path.dirname(os.path.abspath(HERE)), os.W_OK))
    needs_root = bool(system_units or staff_accounts or not source_writable)
    if needs_root and not can_escalate():
        err("removing the service, OS accounts or install directory needs root")
        info("re-run as root, or with sudo available")
        return 1
    if needs_root and not sudo_is_cached():
        if not prime_sudo("remove the Argus service, OS accounts and install directory"):
            err("sudo could not be primed; nothing was removed")
            return 1

    was_active = _unit_active(SERVICE_NAME)
    ok_stop, stop_detail = _stop_delete_service(SERVICE_NAME, UNIT_PATH)
    if not ok_stop:
        err(stop_detail)
        info("nothing was removed")
        return 1
    if was_active:
        ok(stop_detail)

    if channel and dbname:
        dropped, detail = _drop_configured_database(channel, dbname)
        if not dropped:
            err(detail)
            if was_active:
                step("restarting the service so the deployment is still usable …")
                wait_rc, _, wait_err = _systemctl_sudo("start", SERVICE_NAME)
                if wait_rc == 0:
                    info("service restarted; fix PostgreSQL and run --delete again")
                else:
                    warn(f"could not restart the service: {wait_err.strip()[:200]}")
            return 1
        ok(detail)

    if channel and dbuser:
        role_gone, detail = _drop_configured_role(channel, dbuser, dbname)
        (info if role_gone else warn)(detail)

    removed, detail = _remove_delete_service(SERVICE_NAME, UNIT_PATH)
    if not removed:
        err(detail)
        info("the database is gone, but the service definition and install files remain")
        return 1
    ok(detail)

    removed, detail = _remove_delete_service(
        TUNNEL_SERVICE_NAME, TUNNEL_UNIT_PATH, best_effort=True)
    if removed:
        ok(detail)
    else:
        warn(detail)

    if staff_accounts:
        _remove_staff_os_accounts(staff_accounts)

    _remove_local_state()
    step(f"removing {HERE} …")
    sys.stdout.flush()
    removed, detail = _remove_install_directory()
    if not removed:
        err(detail)
        return 1
    print(_c("  ✓ Argus Management has been removed.", "1;32"))
    return 0


USAGE = """
  Argus Management, deployment front door

    python3 management.py             run the setup wizard, then start the panel
    python3 management.py --service   install + start the systemd service, then exit
    python3 management.py --upgrade   pull the latest code (adopting a copied install),
                                      then restart the service
    python3 management.py --update    re-check and update the system structure: dependencies,
                                      database tables, config, service
    python3 management.py --serve     run in the foreground from deploy.json
    python3 management.py --status    show configuration / database / service status
    python3 management.py --delete    permanently remove the service, configured
                                      database, credentials and this install directory
    python3 management.py --delete --yes
                                      the same, without the interactive confirmation
    python3 management.py --recovery-codes
                                      mint a new set of single-use recovery codes
    python3 management.py --setup     force the wizard even without a TTY
    python3 management.py --help      this message
"""

def main():
    args = set(sys.argv[1:])

    if sys.version_info < (3, 9):
        print("Python 3.9 or newer is required.")
        sys.exit(1)

    if args & {"-h", "--help", "help"}:
        print(USAGE)
        return
    if "--delete" in args:
        sys.exit(delete_mode(assume_yes="--yes" in args))
    if "--status" in args:
        show_status()
        return
    if "--recovery-codes" in args:
        sys.exit(recovery_codes_mode())
    if "--upgrade" in args:
        sys.exit(upgrade_mode())
    if "--update" in args:
        # The structural refresh the wizard performs: dependencies, PostgreSQL
        # reachability, database tables, config files, and the service. It never
        # touches the code or the data itself.
        wizard()
        return
    if "--service" in args:
        service_mode()
        return
    if "--serve" in args:
        serve(load_config())
        return
    if "--setup" in args or sys.stdin.isatty():
        wizard()
        return
    # non-interactive with no flag: behave like the service
    serve(load_config())


if __name__ == "__main__":
    main()
