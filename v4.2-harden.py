#!/usr/bin/env python3
"""
VPS Hardening Script v4.3.2
=========================

A provider- and distro-aware hardening orchestrator with:

  * Repeat-safe core configuration and guarded optional modules
  * Timestamped backups of every modified file
  * Best-effort configuration rollback and timed SSH/firewall recovery
  * Dry-run mode
  * Telegram notifications (hardened bot, read-only by default)
  * SSH/firewall checkpoint with independent manual verification
  * LUKS support that never touches a running root filesystem

Designed for Ubuntu 20.04/22.04/24.04 and Debian 11/12 on any VPS provider.

Read-only modes are isolated from the apply workflow. Optional modules require explicit selection.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime as _dt
import enum
try:
    import fcntl
    import pwd
except ImportError:
    fcntl = pwd = None
import uuid
import getpass
import hashlib
import html
import select
try:
    import termios
    import tty
except ImportError:
    termios = tty = None
import warnings
import ipaddress
import json
import logging
import os
import pathlib
import platform
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Iterable, Optional, Sequence

# ---------------------------------------------------------------------------
# Version & global constants
# ---------------------------------------------------------------------------

SCRIPT_VERSION = "4.3.2"
# v4.2: OCI-first provider guidance, read-only planning, safer apply lifecycle,
# explicit optional modules, credential-safe logging and regression tests.
SCRIPT_NAME = "VPS Hardening Script"

LOG_DIR_DEFAULT = pathlib.Path("/var/log")
LOG_FILE_DEFAULT = LOG_DIR_DEFAULT / "vps-hardening-v4.2.log"

BACKUP_ROOT_DEFAULT = pathlib.Path("/var/backups/vps-harden")
STATE_DIR_DEFAULT = pathlib.Path("/var/lib/vps-hardening")
STATE_FILE_DEFAULT = STATE_DIR_DEFAULT / "state.json"
SSH_MIGRATION_PATH = STATE_DIR_DEFAULT / "ssh-migration.json"

TELEGRAM_CONF_DIR = pathlib.Path("/etc/vps-hardening")
TELEGRAM_CONF_FILE = TELEGRAM_CONF_DIR / "telegram.conf"

# SSH defaults (port is always user-chosen at runtime)
SSH_CONFIG_MAIN = pathlib.Path("/etc/ssh/sshd_config")
SSH_CONFIG_DROPIN_DIR = pathlib.Path("/etc/ssh/sshd_config.d")
SSH_DROPIN_FILE = SSH_CONFIG_DROPIN_DIR / "99-vps-hardening.conf"
SSH_SOCKET_OVERRIDE_DIR = pathlib.Path("/etc/systemd/system/ssh.socket.d")

# UFW
UFW_DEFAULT_DIR = pathlib.Path("/etc/ufw")

# sysctl
SYSCTL_DROPIN = pathlib.Path("/etc/sysctl.d/99-vps-hardening.conf")

# Rollback / verification
REBOOT_REQUIRED_FILE = pathlib.Path("/var/run/reboot-required")

# Ports we never assign to SSH without a loud warning
SSH_PORT_BLOCKLIST = {22, 80, 443, 3306, 5432, 6379, 27017, 51820, 853, 25, 110, 143}

# WireGuard defaults (overridable at runtime)
DEFAULT_WG_SUBNET = "10.200.200.0/24"
DEFAULT_WG_PORT = 51820
DEFAULT_WG_INTERFACE = "wg0"

# Cloud provider identifiers
class Provider(enum.Enum):
    ORACLE = "oracle"
    AWS = "aws"
    GCP = "gcp"
    AZURE = "azure"
    DIGITALOCEAN = "digitalocean"
    LINODE = "linode"
    VULTR = "vultr"
    HETZNER = "hetzner"
    KVM = "kvm"
    OTHER = "other"


@dataclasses.dataclass
class SystemInfo:
    """Snapshot of the host environment used by every module."""
    os_id: str = "unknown"
    os_version: str = "unknown"
    os_codename: str = "unknown"
    os_pretty_name: str = "unknown"
    kernel: str = "unknown"
    arch: str = "unknown"
    virt: str = "unknown"
    provider: Provider = Provider.OTHER
    provider_evidence: str = "unknown"
    hostname: str = "unknown"
    primary_ip: str = "unknown"
    is_oracle: bool = False
    is_arm: bool = False
    has_systemd: bool = False
    has_apt: bool = False
    has_ufw: bool = False
    has_docker: bool = False
    has_tailscale: bool = False
    has_wireguard: bool = False


# Convenience: exit codes
EXIT_OK = 0
EXIT_GENERIC = 1
EXIT_PREREQ = 2
EXIT_ROLLBACK = 3
EXIT_USER_ABORT = 130

@dataclasses.dataclass
class ModuleOutcome:
    status: str
    notifier: Any = None
    checks: list[dict] = dataclasses.field(default_factory=list)
    state: str = "REVIEW"


def evidence(control: str, detail: str, status: str = "VERIFIED") -> dict:
    # No raw command output, credentials, usernames or addresses in evidence.
    return {"control": control, "status": status, "detail": detail}


def outcome(status: str, state: str, *checks: dict, notifier=None) -> ModuleOutcome:
    return ModuleOutcome(status, notifier, list(checks), state)


def classify_outcome(result: ModuleOutcome) -> str:
    # Backward-compatible outcomes from account/notification modules must never
    # be upgraded to VERIFIED merely because their function returned a value.
    if result.state != "REVIEW":
        return result.state
    if result.status.startswith("skipped"):
        return "SKIPPED"
    if result.status.startswith("failed"):
        return "FAILED"
    return "REVIEW"


def checked_result(name: str, result: ModuleOutcome, seconds: float) -> dict:
    if not isinstance(result,ModuleOutcome):
        raise HardeningError("Module returned without an explicit outcome; verification contract violated")
    state=classify_outcome(result)
    if state=="VERIFIED":
        if not any(c.get("status")=="VERIFIED" for c in result.checks):
            raise HardeningError("Module reported VERIFIED without positive checks")
        if any(c.get("status") in ("REVIEW","FAILED","UNKNOWN") for c in result.checks):
            state="REVIEW"
    return {"module":name,"status":result.status,"state":state,
            "verification":result.checks,"purpose":CONTROL_PURPOSE.get(name,""),"seconds":round(seconds,2)}


def show_module_result(result: dict, detailed: bool = True) -> None:
    for check in (result.get("verification", []) if detailed else [x for x in result.get("verification",[]) if x.get("status") in ("FAILED","UNKNOWN")]):
        print(f"    [{check['status']}] {check['control']}: {check['detail']}")
    state=result.get("state","REVIEW")
    colour=Colour.GREEN if state in ("VERIFIED","PRESERVED") else Colour.RED if state=="FAILED" else Colour.YELLOW if state=="REVIEW" else Colour.CYAN
    print(c(f"  [{state}]",colour)+f" {result['module']}: {result['status']}")
    if not detailed and state in ("VERIFIED","PRESERVED"):
        check=next((x for x in result.get("verification",[]) if x.get("status")=="VERIFIED"),None)
        if check: print("    Evidence: "+check["control"]+" — "+check["detail"])
    explanation=CONTROL_PURPOSE.get(result["module"])
    if explanation:
        wording="Why verified controls matter" if state=="VERIFIED" else "Why this control matters"
        print("    "+wording+": "+explanation)
        if state not in ("VERIFIED","PRESERVED"):
            print("    Not confirmed as implemented in this run; see the status above.")


# Short post-result explanations describe intended benefit, not an unobserved guarantee.
CONTROL_PURPOSE = {
    "ssh": "Key-based access reduces remote password guessing; a custom port is not authentication.",
    "firewall": "Limits inbound network access to explicitly permitted traffic; cloud rules are separate.",
    "ssh-cleanup": "Removes an unnecessary SSH listener or legacy allow rule; external checks still matter.",
    "personalize": "Separates a named administrator from default accounts and limits who can sign in remotely.",
    "sysctl": "Reduces selected kernel and network abuse paths without changing cloud routing.",
    "shared-memory": "Restricts execution and special files on shared memory; some applications need different flags.",
    "temporary-mounts": "Restricts executable and privileged files in existing temporary mounts.",
    "unused-protocols": "Reduces exposure to unused protocol modules without unloading active ones.",
    "core-limits": "Reduces sensitive process memory being written into core dump files.",
    "sudo-policy": "Reduces the window in which cached sudo credentials grant elevated access.",
    "legacy-review": "Highlights advanced controls that need workload-specific review.",
    "fail2ban": "Temporarily bans sources triggering repeated failed SSH authentication; it is not a firewall replacement.",
    "updates": "Schedules security patches to reduce exposure to known vulnerabilities; reboot needs separate review.",
    "apparmor": "Confinement profiles limit what covered applications can access, even if compromised.",
    "telegram": "Delivers security notifications to a verified private chat; never send secrets.",
    "crowdsec": "Analyzes supported logs for malicious behavior; enforcement requires independent verification.",
    "livepatch": "Can reduce downtime for supported kernel security fixes; this entry is guidance only.",
    "wireguard": "Encrypts VPN traffic between configured peers; verify routing and handshakes.",
    "fwknop": "Can restrict exposure with single-packet authorization; this entry does not enable it.",
    "totp": "Requires a time-based code as well as the SSH key; a stolen key alone should not grant access.",
    "luks": "Encrypts the selected lab volume at rest; losing the recovery key can permanently lock data.",
    "auditd": "Records selected security events for investigation; configured rules determine coverage.",
    "rootkit": "Looks for known suspicious indicators; a clean result does not prove absence of malware.",
    "remote-syslog": "Central log retention can aid investigation; this entry only prepares guidance/configuration.",
    "lynis": "Identifies hardening gaps; suggestions are not a compliance certification.",
    "geoip": "Highlights source filtering considerations; this entry does not activate blocking.",
    "secrets": "Encryption tools protect selected secrets at rest; keys require separate protection.",
    "docker": "Reviews container configuration and limits logs or exposure where supported.",
    "openscap": "Checks selected policy rules; results do not certify compliance.",
    "health": "Summarizes observed resource and security signals to highlight issues requiring attention.",
    "aide": "Compares files against a trusted baseline to detect unexpected changes.",
}


# ---------------------------------------------------------------------------
# CLI parsing
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class RunOptions:
    dry_run: bool = False
    verbose: bool = False
    skip_luks: bool = False
    skip_wireguard: bool = False
    skip_docker: bool = False
    skip_telegram: bool = False
    skip_geoip: bool = False
    skip_suricata: bool = False  # reserved; Suricata not implemented by default
    assume_yes: bool = False
    provider: str = "auto"
    profile: str = "balanced"
    modules: Optional[str] = None
    audit_only: bool = False
    status: bool = False
    list_modules: bool = False
    report_format: str = "text"
    allow_untested_os: bool = False
    beginner_guide: bool = False
    interactive_menu: bool = False
    guided: bool = False
    retirement_wizard: bool = False
    rotate_totp: bool = False
    health_report: bool = False
    health_send: bool = False


def parse_args(argv: Sequence[str]) -> RunOptions:
    parser = argparse.ArgumentParser(
        prog="v4.2-harden.py", description=f"{SCRIPT_NAME} v{SCRIPT_VERSION} — OCI-first",
        epilog="Run without a profile or module list for the interactive menu. Read-only modes never apply changes.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Read-only inventory and module plan")
    mode.add_argument("--audit-only", action="store_true", help="Read-only host posture checks")
    mode.add_argument("--status", action="store_true", help="Read previous run state (no changes)")
    mode.add_argument("--list-modules", action="store_true")
    mode.add_argument("--health-report", action="store_true", help="Read-only health and security snapshot (sudo; no Telegram transmission)")
    mode.add_argument("--health-send", action="store_true", help="Send a health snapshot to the configured private Telegram chat (sudo)")
    mode.add_argument("--rotate-totp", action="store_true", help="Replace exposed TOTP enrollment while an unaffected recovery administrator is available")
    mode.add_argument("--retire-default-account", dest="retirement_wizard", action="store_true", help="Retire the default Ubuntu account in one verified workflow")
    mode.add_argument("--beginner-guide", action="store_true", help="Print beginner instructions without changing the host")
    parser.add_argument("--provider", choices=["auto"] + [p.value for p in Provider], default="auto",
                        help="Override provider detection (guidance only)")
    parser.add_argument("--profile", choices=["guided", "minimal", "balanced", "maximum", "docker", "custom"],
                        help="Explicit profile; guided asks about every module. Read-only plan defaults to balanced.")
    parser.add_argument("--modules", help="Comma-separated explicit module selection; overrides profile")
    parser.add_argument("--report-format", choices=["text", "json"], default="text",
                        help="Output format for read-only modes")
    parser.add_argument("--allow-untested-os", action="store_true", help="Allow an untested Debian/Ubuntu release (interactive confirmation required)")
    parser.add_argument("--verbose", action="store_true")
    for name in ("luks", "wireguard", "docker", "telegram", "geoip"):
        parser.add_argument(f"--skip-{name}", action="store_true")
    parser.add_argument("--assume-yes", action="store_true", help="Deprecated; refused for apply")
    parser.add_argument("--version", action="version", version=f"{SCRIPT_NAME} v{SCRIPT_VERSION}")
    ns = parser.parse_args(argv)
    read_only = ns.dry_run or ns.audit_only or ns.status or ns.list_modules or ns.beginner_guide or ns.health_report or ns.health_send
    if ns.rotate_totp:
        if ns.modules is not None or ns.profile is not None:
            parser.error("--rotate-totp must run alone")
        ns.modules="totp"
    if ns.retirement_wizard:
        if ns.modules is not None or ns.profile is not None:
            parser.error("--retire-default-account must run alone")
        ns.modules="personalize"
    if ns.health_send and ns.skip_telegram:
        parser.error("--health-send conflicts with --skip-telegram")
    if (ns.health_report or ns.health_send) and (ns.modules is not None or ns.profile is not None):
        parser.error("Health report modes must run alone")
    ns.interactive_menu = not read_only and ns.profile is None and ns.modules is None
    ns.guided = ns.profile == "guided"
    if ns.guided and (read_only or ns.modules is not None):
        parser.error("--profile guided is an interactive apply wizard; use --list-modules or --dry-run --profile balanced to inspect without applying.")
    if ns.profile is None or ns.guided:
        ns.profile = "balanced"
    if ns.assume_yes and not read_only:
        parser.error("--assume-yes is no longer accepted for apply; safety confirmations are mandatory.")
    if ns.report_format == "json" and (not read_only or ns.beginner_guide or ns.health_send):
        parser.error("--report-format json is supported in read-only modes; apply saves JSON state.")
    return RunOptions(**vars(ns))
# ---------------------------------------------------------------------------
# Logging & output
# ---------------------------------------------------------------------------

class Colour:
    RED = "\033[0;31m"
    GREEN = "\033[0;32m"
    YELLOW = "\033[1;33m"
    BLUE = "\033[0;34m"
    CYAN = "\033[0;36m"
    MAGENTA = "\033[0;35m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    NC = "\033[0m"


def _is_tty() -> bool:
    return sys.stdout.isatty()


def c(text: str, colour: str) -> str:
    if not _is_tty():
        return text
    return f"{colour}{text}{Colour.NC}"


class Logger:
    """Writes structured logs to disk and friendly output to the terminal."""

    def __init__(self, log_file: pathlib.Path, verbose: bool = False):
        self.log_file = log_file
        self.verbose = verbose
        self._logger = logging.getLogger("v4-harden")
        self._logger.setLevel(logging.DEBUG if verbose else logging.INFO)
        self._logger.handlers.clear()
        self._logger.propagate = False

        # Ensure parent dir exists and file has 0600 perms
        log_file.parent.mkdir(parents=True, exist_ok=True)
        # Pre-create file with correct perms before FileHandler opens it
        if not log_file.exists():
            log_file.touch(mode=0o600, exist_ok=True)
        os.chmod(log_file, 0o600)

        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)s] [%(name)s] %(message)s"
        ))
        self._logger.addHandler(fh)

    # ---- raw log ----
    def debug(self, msg: str) -> None:
        self._logger.debug(msg)

    def info(self, msg: str) -> None:
        self._logger.info(msg)

    def warn(self, msg: str) -> None:
        self._logger.warning(msg)

    def error(self, msg: str) -> None:
        self._logger.error(msg)

    def action(self, msg: str) -> None:
        self._logger.info("ACTION: %s", msg)

    # ---- terminal output ----
    def section(self, title: str) -> None:
        print()
        heading=title if self.verbose else re.sub(r"^Module [0-9]+ [—-] ","",title)
        print(c("  ── "+heading, Colour.CYAN))
        self._logger.info("=== %s ===", title)

    def subsection(self, title: str) -> None:
        print()
        print(c(f"  ▸ {title}", Colour.CYAN))
        if self.verbose: print(c("  " + "─" * 52, Colour.DIM))
        self._logger.info("--- %s ---", title)

    def step(self, msg: str) -> None:
        print(c(f"  [→] {msg}", Colour.MAGENTA))
        self._logger.info("STEP: %s", msg)

    def ok(self, msg: str) -> None:
        print(c(f"  [✔] {msg}", Colour.GREEN))
        self._logger.info("OK: %s", msg)

    def warn_ui(self, msg: str) -> None:
        print(c(f"  [⚠] {msg}", Colour.YELLOW))
        self._logger.warning(msg)

    def err_ui(self, msg: str) -> None:
        print(c(f"  [✘] {msg}", Colour.RED))
        self._logger.error(msg)

    def info_ui(self, msg: str) -> None:
        print(c(f"  [ℹ] {msg}", Colour.CYAN))
        self._logger.info(msg)

    def raw(self, msg: str) -> None:
        print(msg)

    def banner(self) -> None:
        security_banner()


def security_banner():
    width=54
    title=f"  VPS / GUARD  |  v{SCRIPT_VERSION}"
    print()
    print(c("  ╭"+"─"*width+"╮",Colour.CYAN))
    print(c("  │"+title.ljust(width)+"│",Colour.BOLD))
    print(c("  │"+"  HARDEN  /  MONITOR  /  VERIFY".ljust(width)+"│",Colour.CYAN))
    print(c("  ╰"+"─"*width+"╯",Colour.CYAN))

GLOBAL_LOG: Optional[Logger] = None

# Set from --assume-yes in main(). When True: yes/no prompts auto-accept,
# text prompts with a default return the default, menus pick the default
# entry. Prompts WITHOUT a default (bot token, "ERASE" confirmation, etc.)
# still require real input — they cannot be auto-answered.
_ASSUME_YES: bool = False

# Set from --dry-run in main(). Functions that write files DIRECTLY (not via
# CommandRunner) consult _dry_skip() so dry-run truly makes no changes.
_DRY_RUN: bool = False


def _dry_skip(description: str) -> bool:
    """In dry-run mode, announce a skipped direct file write. Returns True if skipped."""
    if not _DRY_RUN:
        return False
    print(c(f"      [dry-run] would write: {description}", Colour.DIM))
    if GLOBAL_LOG is not None:
        GLOBAL_LOG.info(f"[DRY-RUN] would write: {description}")
    return True


def log() -> Logger:
    if GLOBAL_LOG is None:
        raise RuntimeError("Logger not initialised")
    return GLOBAL_LOG
# ---------------------------------------------------------------------------
# CommandRunner
# ---------------------------------------------------------------------------
#
# Every shell-out in this script goes through CommandRunner. It:
#   * Never uses shell=True
#   * Supports dry-run (prints the exact command and returns success)
#   * Streams stderr to the log file
#   * Raises HardeningError on failure unless check=False
#   * Provides a `capture()` helper for read-only inspection commands
# ---------------------------------------------------------------------------

class HardeningError(RuntimeError):
    """Raised when a hardening step fails irrecoverably."""


class CommandResult:
    def __init__(self, argv: Sequence[str], returncode: int,
                 stdout: str = "", stderr: str = ""):
        self.argv = list(argv)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class CommandRunner:
    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run
        self.apt_updated = False
        self.command_count = 0

    # ---- internal ----
    def _fmt(self, argv: Sequence[str]) -> str:
        return " ".join(shlex.quote(str(a)) for a in argv)

    def _log_to_file(self, argv: Sequence[str], rc: int, out: str, err: str) -> None:
        if GLOBAL_LOG is None:
            return
        # Do not log arguments or captured outputs: they may contain keys/tokens.
        GLOBAL_LOG.debug(f"CMD {pathlib.Path(argv[0]).name} rc={rc}")

    # ---- public ----
    def run(self, argv: Sequence[str], *, check: bool = True, capture: bool = True,
            timeout: Optional[int] = 300, input_text: Optional[str] = None,
            env: Optional[dict] = None) -> CommandResult:
        guard = _NETWORK_GUARD
        if guard is not None:
            guard.ensure_active()
            if list(argv)[:1] == ["apt-get"]:
                raise HardeningError("Package operations are not allowed inside the network checkpoint")
            with guard.operation():
                timeout = guard.bound_timeout(timeout)
                result = self._run(argv, check=check, capture=capture, timeout=timeout, input_text=input_text, env=env)
                guard.ensure_active()
                return result
        return self._run(argv, check=check, capture=capture, timeout=timeout, input_text=input_text, env=env)

    def _run(self, argv: Sequence[str], *, check: bool = True, capture: bool = True,
             timeout: Optional[int] = 300, input_text: Optional[str] = None,
             env: Optional[dict] = None) -> CommandResult:
        argv = [str(a) for a in argv]
        apt_update = argv[:2] == ["apt-get", "update"]
        if apt_update and self.apt_updated:
            return CommandResult(argv, 0)
        if argv and argv[0] == "apt-get":
            env = {**(env or {}), "DEBIAN_FRONTEND": "noninteractive"}
            timeout = max(timeout or 0, 1800)
            if argv[1:2] == ["install"]:
                argv[2:2] = ["-o", "DPkg::Lock::Timeout=120"]

        if self.dry_run:
            raise HardeningError("Dry-run runner cannot execute commands; use ReadOnlyRunner for inspection.")

        self.command_count += 1
        merged_env = os.environ.copy()
        merged_env.update({"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"})
        if env:
            merged_env.update(env)

        try:
            proc = subprocess.run(
                argv,
                check=False,
                capture_output=capture,
                text=True,
                timeout=timeout,
                input=input_text,
                env=merged_env,
            )
        except FileNotFoundError as e:
            raise HardeningError(f"Command not found: {argv[0]} ({e})") from e
        except subprocess.TimeoutExpired as e:
            raise HardeningError(f"Command timed out: {pathlib.Path(argv[0]).name}") from e

        out = proc.stdout or ""
        err = proc.stderr or ""
        result = CommandResult(argv, proc.returncode, out, err)
        self._log_to_file(argv, proc.returncode, out, err)
        if apt_update and proc.returncode == 0:
            self.apt_updated = True

        if check and proc.returncode != 0:
            raise HardeningError(
                f"Command {pathlib.Path(argv[0]).name} failed (rc={proc.returncode}); inspect the service or package manager locally."
            )
        return result

    def capture(self, argv: Sequence[str], **kw) -> str:
        """Run and return stdout (stripped), empty string on failure."""
        res = self.run(argv, check=False, capture=True, **kw)
        return res.stdout.strip() if res.ok else ""

    def exists(self, binary: str) -> bool:
        return shutil.which(binary, path="/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin") is not None

# ---------------------------------------------------------------------------
# System detection
# ---------------------------------------------------------------------------

def _read_dmi(path: str) -> str:
    try:
        return pathlib.Path(path).read_text(errors="replace").strip()
    except Exception:
        return ""


def classify_provider(dmi: str, cloud_id: str = "") -> tuple[Provider, str]:
    """Local evidence only. A generic hypervisor does not identify its vendor."""
    cid = cloud_id.lower().strip()
    aliases = {
        "oracle": Provider.ORACLE, "oci": Provider.ORACLE,
        "aws": Provider.AWS, "ec2": Provider.AWS, "amazon": Provider.AWS,
        "azure": Provider.AZURE, "gce": Provider.GCP, "gcp": Provider.GCP,
        "digitalocean": Provider.DIGITALOCEAN, "linode": Provider.LINODE,
        "akamai": Provider.LINODE, "vultr": Provider.VULTR,
        "hetzner": Provider.HETZNER, "hcloud": Provider.HETZNER,
    }
    if cid in aliases:
        return aliases[cid], "cloud-init cloud-id"
    dmi = dmi.lower()
    for terms, provider in [
        (("oraclecloud", "oracle cloud", "oracle cloud infrastructure"), Provider.ORACLE),
        (("amazon ec2", "amazon", "ec2"), Provider.AWS),
        (("google compute engine", "google"), Provider.GCP),
        (("azure",), Provider.AZURE),
        (("digitalocean", "droplet"), Provider.DIGITALOCEAN),
        (("linode", "akamai"), Provider.LINODE),
        (("vultr",), Provider.VULTR),
        (("hetzner", "hcloud"), Provider.HETZNER),
    ]:
        if any(term in dmi for term in terms):
            return provider, "local DMI"
    # Microsoft/Hyper-V and QEMU/KVM alone are not cloud identities.
    if "kvm" in dmi or "qemu" in dmi:
        return Provider.KVM, "generic virtualization; provider unknown"
    return Provider.OTHER, "unknown; use --provider if known"


def detect_provider_evidence() -> tuple[Provider, str]:
    dmi = " ".join(_read_dmi("/sys/class/dmi/id/" + name) for name in
                   ("sys_vendor", "product_name", "product_version", "chassis_asset_tag"))
    cid = ""
    # Local cache only, no IMDS or external HTTP. cloud-id may be missing on
    # minimal images; avoid probing cloud-init while it is still running.
    for path in ("/run/cloud-init/cloud-id", "/var/lib/cloud/data/cloud-id"):
        try:
            cid = pathlib.Path(path).read_text().strip()
        except OSError:
            continue
        if cid:
            break
    if not cid and shutil.which("cloud-id"):
        try:
            cid = subprocess.run(["cloud-id"], capture_output=True, text=True,
                                 timeout=3, check=False).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            pass
    return classify_provider(dmi, cid)


def detect_provider() -> Provider:
    return detect_provider_evidence()[0]


def detect_os() -> tuple[str, str, str, str]:
    """Return (id, version, codename, pretty_name)."""
    os_id = os_version = os_codename = os_pretty = "unknown"
    os_release = pathlib.Path("/etc/os-release")
    if os_release.is_file():
        data: dict[str, str] = {}
        for line in os_release.read_text(errors="replace").splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                v = v.strip().strip('"').strip("'")
                data[k.strip()] = v
        os_id = data.get("ID", os_id).lower()
        os_version = data.get("VERSION_ID", os_version)
        os_codename = data.get("VERSION_CODENAME", os_codename)
        os_pretty = data.get("PRETTY_NAME", os_pretty)
    return os_id, os_version, os_codename, os_pretty


def get_primary_ip() -> str:
    """Return the primary IPv4 address used for outbound traffic."""
    try:
        # No actual traffic is sent; this just asks the kernel which src IP it would pick
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("1.1.1.1", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return "unknown"


def gather_system_info(runner: CommandRunner) -> SystemInfo:
    info = SystemInfo()

    info.os_id, info.os_version, info.os_codename, info.os_pretty_name = detect_os()
    info.kernel = platform.release()
    info.arch = platform.machine()
    info.hostname = socket.gethostname()
    info.primary_ip = get_primary_ip() if not _DRY_RUN else "not probed (read-only)"
    info.provider, info.provider_evidence = detect_provider_evidence()
    info.is_oracle = info.provider is Provider.ORACLE
    info.is_arm = info.arch in ("aarch64", "arm64", "armv8l")

    # Virtualisation
    info.virt = runner.capture(["systemd-detect-virt"]) or "none/unknown" if runner.exists("systemd-detect-virt") else "unknown"

    # Capabilities
    info.has_systemd = runner.exists("systemctl") and pathlib.Path("/run/systemd/system").is_dir()
    info.has_apt = runner.exists("apt-get")
    info.has_ufw = runner.exists("ufw")
    info.has_docker = runner.exists("docker")
    info.has_tailscale = runner.exists("tailscale")
    info.has_wireguard = runner.exists("wg")

    return info


def supported_os(info: SystemInfo) -> bool:
    """Ubuntu 20.04/22.04/24.04 and Debian 11/12 are intended target releases, not VM-qualified."""
    if info.os_id == "ubuntu":
        return info.os_version in ("20.04", "22.04", "24.04")
    if info.os_id == "debian":
        return info.os_version in ("11", "12")
    return False


def print_system_info(info: SystemInfo) -> None:
    log().subsection("System Information")
    kv = [
        ("Distribution", info.os_pretty_name),
        ("OS ID", info.os_id),
        ("Version", info.os_version),
        ("Codename", info.os_codename),
        ("Kernel", info.kernel),
        ("Architecture", info.arch),
        ("Virtualisation", info.virt),
        ("Provider", info.provider.value),
        ("Detection", info.provider_evidence),
        ("Hostname", info.hostname),
        ("Primary IP", info.primary_ip),
        ("systemd", "yes" if info.has_systemd else "no"),
        ("apt", "yes" if info.has_apt else "no"),
        ("Docker present", "yes" if info.has_docker else "no"),
        ("Tailscale present", "yes" if info.has_tailscale else "no"),
    ]
    for k, v in kv:
        print(f"      {k:<18} {c(str(v), Colour.CYAN)}")

  # ---------------------------------------------------------------------------
# Pre-flight checks
# ---------------------------------------------------------------------------

def prompt_yes_no(question: str, *, default: bool = False,
                  assume_yes: bool = False) -> bool:
    """Interactive yes/no prompt. Returns True for yes."""

    hint = "[Y/n]" if default else "[y/N]"
    while True:
        try:
            ans = input(c(f"  [?] {question} {hint}: ", Colour.MAGENTA)).strip().lower()
        except EOFError:
            raise HardeningError("Confirmation requires an interactive terminal.")
        if not ans:
            return default
        if ans in ("y", "yes"):
            return True
        if ans in ("n", "no"):
            return False
        print(c("      Please answer 'yes' or 'no'.", Colour.YELLOW))


def prompt_input(question: str, *, default: Optional[str] = None,
                 validate: Optional[Callable[[str], bool]] = None,
                 validator_msg: str = "Invalid input.") -> str:
    """Prompt for free-form text with optional validation."""
    # In --assume-yes mode, honour the default without asking (when valid).
    if _ASSUME_YES and default is not None:
        if validate is None or validate(default):
            print(c(f"  [?] {question} [assume-yes → {default}]", Colour.MAGENTA))
            return default

    while True:
        try:
            if default is not None:
                raw = input(c(f"  [?] {question} [default: {default}]: ", Colour.MAGENTA)).strip()
                value = raw or default
            else:
                value = input(c(f"  [?] {question}: ", Colour.MAGENTA)).strip()
        except EOFError:
            if default is not None:
                print()
                return default
            raise HardeningError(
                f"Input required for '{question}' but stdin is closed (non-interactive run?)."
            )
        if validate is None or validate(value):
            return value
        print(c(f"      {validator_msg}", Colour.RED))


def hidden_input(prompt: str) -> str:
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt).strip()
        except getpass.GetPassWarning as exc:
            raise HardeningError("Hidden terminal input unavailable; refusing to read a credential or key") from exc


class CredentialCancelled(Exception):
    pass


def masked_terminal_input(prompt: str) -> str:
    """Read from the controlling TTY; show stars, never credential bytes."""
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError as exc:
        raise HardeningError("No controlling terminal; use a private credential file.") from exc
    original = None
    data = bytearray()
    pasted = False
    overflow = False
    try:
        original = termios.tcgetattr(fd)
        tty.setcbreak(fd)
        os.write(fd, prompt.encode() + b"\x1b[?2004h")
        while True:
            char = os.read(fd, 1)
            if not char:
                raise CredentialCancelled()
            if char == b"\x1b":
                sequence = char
                while len(sequence) < 6 and select.select([fd], [], [], 0.08)[0]:
                    sequence += os.read(fd, 1)
                    if sequence in (b"\x1b[200~", b"\x1b[201~"):
                        break
                if sequence == b"\x1b[200~":
                    pasted = True
                    continue
                if sequence == b"\x1b[201~":
                    pasted = False
                    continue
                raise CredentialCancelled()
            if char in (b"\r", b"\n") and not pasted:
                if overflow:
                    raise HardeningError("Credential too long; retry or use a private file.")
                return data.decode("ascii").strip()
            if char == b"\x04" and not pasted:
                raise CredentialCancelled()
            if char in (b"\x08", b"\x7f") and not pasted:
                if data:
                    data.pop()
                    os.write(fd, b"\b \b")
                continue
            if char == b"\x15" and not pasted:
                os.write(fd, b"\b \b" * len(data))
                data.clear()
                overflow = False
                continue
            # Reject non-ASCII and embedded line breaks rather than silently
            # changing a pasted secret. Bracketed paste never submits a prompt.
            if char[0] > 127 or (char[0] < 32 and char not in (b"\r", b"\n")):
                overflow = True
                continue
            if len(data) >= 512:
                overflow = True
                continue
            data.extend(char)
            os.write(fd, b"*")
    finally:
        try:
            if original is not None:
                termios.tcsetattr(fd, termios.TCSAFLUSH, original)
            os.write(fd, b"\x1b[?2004l\n")
        finally:
            os.close(fd)


def read_telegram_credentials_file(path: pathlib.Path) -> tuple[str, str]:
    # Refuse symlinks, pipes, shared files and unexpectedly large input.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or stat.S_IMODE(meta.st_mode) != 0o600 or meta.st_size > 1024:
            raise HardeningError("Credential file must be root-owned, regular, mode 0600, and at most 1024 bytes.")
        lines = os.read(fd, 1025).decode("ascii").splitlines()
        if len(lines) != 2:
            raise HardeningError("Credential file must contain exactly two lines.")
        return tuple(line.strip() for line in lines)
    finally:
        os.close(fd)


def telegram_credentials() -> Optional[tuple[str, str]]:
    print("  Ctrl+Shift+V / right-click to paste in most SSH terminals.")
    print("  Stars show input received; Enter submits, Backspace edits, Esc cancels.")
    for attempt in range(3):
        print("\n  [1] Masked input (recommended)    [2] Classic invisible input")
        print("  [3] Private two-line file        [0] Skip Telegram and continue")
        method = selection_prompt("Credential method", ("0","1","2","3"), "1")
        if method == "0":
            return None
        try:
            if method == "3":
                print("  In a separate root terminal: umask 077; nano /root/vps-telegram-input.txt")
                print("  Line 1 = bot token; line 2 = numeric chat ID or auto. Save, chmod 600, and remove after setup.")
                path = pathlib.Path(prompt_input("Root-owned credential file", default="/root/vps-telegram-input.txt"))
                token, chat_id = read_telegram_credentials_file(path)
            else:
                reader = masked_terminal_input if method == "1" else hidden_input
                token = reader("  Bot token: ")
                if not token:
                    return None
                if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]{30,}", token):
                    print("  Invalid token format. Copy only the token from BotFather (no quotes or spaces).")
                    continue
                chat_id = reader("  Numeric chat ID (Enter = automatic private-chat pairing): ")
            if re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]{30,}", token) and (chat_id.lower() in ("","auto") or re.fullmatch(r"-?[0-9]+", chat_id)):
                return token, chat_id
            print("  Invalid token or chat ID; values were not displayed or saved.")
        except CredentialCancelled:
            return None
        except (OSError, UnicodeError, HardeningError):
            print("  Credential input unavailable or invalid; try another method. No new credentials saved.")
    print("  Three unsuccessful attempts; skipping Telegram. You can run this module again later.")
    return None


def require_root() -> None:
    if os.geteuid() != 0:
        msg = "This script must be run as root (use sudo)."
        if GLOBAL_LOG is not None:
            log().err_ui(msg)
        else:
            print(f"{Colour.RED}  [✘] {msg}{Colour.NC}", file=sys.stderr)
        sys.exit(EXIT_PREREQ)


def check_disk_space(path: str = "/", required_mb: int = 1024) -> bool:
    try:
        usage = shutil.disk_usage(path)
    except Exception:
        return True
    free_mb = usage.free // (1024 * 1024)
    if free_mb < required_mb:
        log().warn_ui(f"Low disk space on {path}: {free_mb} MB free (need ≥ {required_mb} MB)")
        return False
    log().ok(f"Disk space on {path}: {free_mb} MB free")
    return True


def check_memory(required_mb: int = 256) -> bool:
    try:
        meminfo = pathlib.Path("/proc/meminfo").read_text()
        m = re.search(r"MemAvailable:\s+(\d+)\s+kB", meminfo)
        if not m:
            return True
        available_mb = int(m.group(1)) // 1024
    except Exception:
        return True
    if available_mb < required_mb:
        log().warn_ui(f"Low available memory: {available_mb} MB (need ≥ {required_mb} MB)")
        return False
    log().ok(f"Available memory: {available_mb} MB")
    return True


# Provider-specific human guidance, never cloud API writes.
PROVIDER_GUIDES = {
    Provider.ORACLE: ("Oracle Cloud Infrastructure (OCI)",
        "Compute > Instances > instance > Console connections (serial console / Cloud Shell).",
        "VCN > Network Security Groups attached to the VNIC (preferred) and subnet Security Lists; check ZPR if used.",
        "Check Boot Volume / Block Volume encryption and key ownership; OCI encrypts block volumes at rest. Check VNIC and host iptables separately.",
        "https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/networksecuritygroups.htm"),
    Provider.AWS: ("Amazon EC2",
        "EC2 > Instances > Connect > EC2 Serial Console; verify account, instance and IAM eligibility.",
        "EC2 > Security Groups attached to the ENI > inbound rules; also review subnet NACLs.",
        "Check EBS volume encryption and KMS key policy; snapshot before changes.",
        "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-security-groups.html"),
    Provider.GCP: ("Google Cloud Compute Engine",
        "Compute Engine > VM instance > Connect to serial console; confirm permissions and serial access.",
        "VPC network > Firewall policies/rules; scope to the intended instance using tags or service account; review hierarchical policies.",
        "Check Persistent Disk encryption and Cloud KMS options. Preserve OS Login and managed SSH key integration.",
        "https://cloud.google.com/firewall/docs/firewalls"),
    Provider.AZURE: ("Microsoft Azure Virtual Machines",
        "Virtual machine > Help/Support + troubleshooting > Serial console; confirm access and prerequisites.",
        "VM > Networking > Network security groups applied to NIC and subnet; review effective security rules.",
        "Check Azure managed disk encryption and encryption at host requirements; preserve Entra SSH login extensions.",
        "https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview"),
    Provider.DIGITALOCEAN: ("DigitalOcean Droplets", "Droplet > Access > Recovery Console.",
        "Networking > Firewalls; verify the firewall is attached to the Droplet.", "Review provider volume encryption and snapshots.", "https://docs.digitalocean.com/products/networking/firewalls/"),
    Provider.LINODE: ("Akamai/Linode", "Cloud Manager > Linode > Launch LISH Console.",
        "Cloud Firewalls > attached Linode rules.", "Review volume encryption and backups.", "https://techdocs.akamai.com/cloud-computing/docs/cloud-firewall"),
    Provider.VULTR: ("Vultr", "Instance > View Console.", "Firewall groups > attached instance.",
        "Review storage encryption and snapshots.", "https://docs.vultr.com/"),
    Provider.HETZNER: ("Hetzner Cloud", "Cloud Console > Server > Console / Rescue.",
        "Firewalls > attached server and inbound rules.", "Review storage encryption and snapshots.", "https://docs.hetzner.com/cloud/firewalls/"),
}
GENERIC_GUIDE = ("Unknown / generic hypervisor", "Verify an out-of-band virtual or physical console.",
                 "Check upstream firewall / hosting panel; do not assume there is one.",
                 "Review provider storage encryption and backup/restore.", "")
def provider_guide(info: SystemInfo) -> tuple:
    return PROVIDER_GUIDES.get(info.provider, GENERIC_GUIDE)


def select_provider(info: SystemInfo, opts: RunOptions) -> SystemInfo:
    if opts.provider != "auto":
        info.provider = Provider(opts.provider)
        info.provider_evidence = "operator override"
    info.is_oracle = info.provider is Provider.ORACLE
    return info


def print_cloud_guidance(info: SystemInfo, ports: Sequence[tuple[str, str]] = ()) -> None:
    name, console, firewall, storage, docs = provider_guide(info)
    print(f"  Provider: {name} ({info.provider_evidence})")
    print(f"  Console: {console}")
    print(f"  Cloud firewall: {firewall}")
    for protocol_port, purpose in ports:
        print(f"    {protocol_port} — {purpose}; restrict source to required CIDR(s).")
    print(f"  Storage: {storage}")
    if docs:
        print(f"  Documentation: {docs}")
    print("  Cloud firewall changes are manual; this script never changes cloud IAM or networking APIs.")

def console_reminder(info: SystemInfo) -> None:
    log().subsection("Recovery and cloud access")
    print_cloud_guidance(info)
    if not prompt_yes_no("Have you tested console access and made a recoverable snapshot/backup?", default=False):
        raise HardeningError("A verified recovery path is required before apply.")


def preflight(runner: CommandRunner, opts: RunOptions) -> SystemInfo:
    log().section("Module 01 — Pre-flight checks")

    require_root()

    info = select_provider(gather_system_info(runner), opts)
    if opts.verbose:
        print_system_info(info)
    else:
        print(f"  {info.os_pretty_name} · {info.arch} · {provider_guide(info)[0]}")
        print(f"  Kernel: {info.kernel} | Host: {info.hostname}")

    if not supported_os(info):
        log().warn_ui(
            f"OS '{info.os_id} {info.os_version}' is not in the intended target list "
            f"(Ubuntu 20.04/22.04/24.04, Debian 11/12)."
        )
        if info.os_id not in ("ubuntu", "debian") or not opts.allow_untested_os or not prompt_yes_no("Continue on this untested Debian/Ubuntu release?", default=False):
            log().err_ui("Aborted by user.")
            sys.exit(EXIT_USER_ABORT)

    if not info.has_systemd:
        log().err_ui("systemd is required. This script does not support non-systemd init.")
        sys.exit(EXIT_PREREQ)

    if not info.has_apt:
        log().err_ui("apt-get is required. This script currently supports Debian/Ubuntu only.")
        sys.exit(EXIT_PREREQ)

    if info.is_arm:
        log().info_ui("ARM64 detected — package selection will be adjusted where needed.")

    if info.provider is Provider.ORACLE:
        log().info_ui(
            "Oracle Cloud detected. Remember: OCI Security Lists / NSGs "
            "must be updated separately for every port you open in UFW."
        )

    monitoring_only=selected_modules(opts)==["health"]
    if not monitoring_only and (not check_disk_space("/", 1024) or not check_memory(256)):
        raise HardeningError("Insufficient resources for safe package installation.")
    # Package managers report repository availability; no arbitrary internet probe.
    if monitoring_only:
        print("  Monitoring only: no SSH, firewall or package changes.")
    elif opts.verbose or {"ssh","firewall","ssh-cleanup"} & set(selected_modules(opts)):
        console_reminder(info)
    else:
        print("  Recovery: "+provider_guide(info)[1])
        if not prompt_yes_no("Verified provider console and recoverable snapshot?",default=False):
            raise HardeningError("A verified recovery path is required before apply.")

    # Warn early about host-level default-deny firewalls so port changes
    # don't silently strand the user later (common on Oracle images).
    if (not monitoring_only and not info.has_ufw and runner.exists("iptables")
            and _iptables_input_has_terminal_deny(runner)):
        log().warn_ui("Host iptables default-deny firewall detected "
                      "(typical of Oracle Cloud images).")
        log().info_ui("The script preserves the existing host policy; requested port changes may be "
                      "persisted only where existing iptables persistence is available.")
 
    print()
    log().ok("Pre-flight checks passed.")
    return info

# ---------------------------------------------------------------------------
# Backup & rollback framework
# ---------------------------------------------------------------------------
#
# Managed config writes are preceded by a backup_file() call. Each backup
# registers an undo action on the rollback stack. On SIGINT/SIGTERM or any
# unhandled exception, the stack is unwound in reverse order.
#
# The stack is intentionally best-effort: an ordered list of callables. Each
# callable, when invoked, restores one thing. This covers:
#   * restoring files
#   * deleting created files
#   * closing firewall rules that were opened
#   * restarting services that were stopped
# ---------------------------------------------------------------------------

class BackupManager:
    """First-write snapshots and best-effort rollback; never claim a full disk restore."""
    def __init__(self, backup_root: pathlib.Path, runner: CommandRunner):
        if runner.dry_run:
            raise HardeningError("BackupManager cannot be used in read-only mode")
        self.session_dir = backup_root / (_dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8])
        self.session_dir.mkdir(parents=True, mode=0o700, exist_ok=False)
        self.runner = runner
        self._undo_actions: list[tuple[str, Callable[[], None]]] = []
        self._saved: dict = {}
        self._committed = False
        self._rolled_back = False
        self.rollback_errors: list[str] = []

    def backup_path_for(self, original: pathlib.Path) -> pathlib.Path:
        return self.session_dir / "files" / str(original).lstrip("/")

    def backup_file(self, path: pathlib.Path) -> Optional[pathlib.Path]:
        path = pathlib.Path(os.path.abspath(path))
        for old, record in self._saved.items():
            if path == old or old in path.parents and record["kind"] == "directory":
                return self.backup_path_for(path) if self.backup_path_for(path).exists() else None
            if path in old.parents:
                raise HardeningError(f"Cannot snapshot parent after child snapshot: {path}")
        dest = self.backup_path_for(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink():
            kind = "symlink"
            dest.symlink_to(os.readlink(path))
        elif path.is_dir():
            kind = "directory"
            # Archive ownership and modes; copytree does not preserve ownership.
            shutil.copytree(path, dest, symlinks=True)
        elif path.exists():
            if not path.is_file():
                raise HardeningError(f"Refusing to back up special file {path}")
            kind = "file"
            shutil.copy2(path, dest)
        else:
            kind = "missing"
        meta = {}
        if kind != "missing":
            for source in [path] + (list(path.rglob("*")) if kind == "directory" else []):
                st = source.lstat()
                meta[str(source.relative_to(path))] = [st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)]
        self._saved[path] = {"kind": kind, "metadata": meta}
        self.register_undo(f"restore {path}", lambda: self._restore(path, dest))
        self.write_manifest()
        return dest if kind != "missing" else None

    def write_manifest(self) -> None:
        path = self.session_dir / "manifest.json"
        raw = json.dumps({str(k): v for k, v in self._saved.items()}, indent=2)
        fd, tmp = tempfile.mkstemp(prefix=".manifest-", dir=self.session_dir)
        with os.fdopen(fd, "w") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)

    def _restore(self, original: pathlib.Path, saved: pathlib.Path) -> None:
        record = self._saved[original]
        kind = record["kind"]
        if original.is_symlink() or original.is_file():
            original.unlink()
        elif original.is_dir():
            shutil.rmtree(original)
        if kind == "missing":
            return
        original.parent.mkdir(parents=True, exist_ok=True)
        if kind == "symlink":
            original.symlink_to(os.readlink(saved))
        elif kind == "directory":
            shutil.copytree(saved, original, symlinks=True)
        else:
            shutil.copy2(saved, original)
        for rel, (uid, gid, mode) in record["metadata"].items():
            target = original / rel if rel != "." else original
            os.chown(target, uid, gid, follow_symlinks=False)
            if not target.is_symlink():
                os.chmod(target, mode)

    def register_undo(self, description: str, action: Callable[[], None]) -> None:
        self._undo_actions.append((description, action))

    def register_delete_on_rollback(self, path: pathlib.Path) -> None:
        self.backup_file(path)

    def rollback(self) -> None:
        if self._committed or self._rolled_back:
            return
        self._rolled_back = True
        log().warn_ui("Attempting configuration rollback; package changes and irreversible actions are not undone.")
        for description, action in reversed(self._undo_actions):
            try:
                action()
            except Exception as e:
                self.rollback_errors.append(description)
                log().error(f"Rollback failed: {description}: {type(e).__name__}")
        if self.rollback_errors:
            log().err_ui(f"Rollback incomplete: {len(self.rollback_errors)} error(s); use console and backup {self.session_dir}")
        else:
            log().info_ui("Registered rollback actions finished; verify services and connectivity manually.")

    def commit(self) -> None:
        self._committed = True


def atomic_write(path: pathlib.Path, data: str, mode: Optional[int] = None) -> bool:
    """Atomic, first-write-backed config write, serialized against timed recovery."""
    guard = _NETWORK_GUARD
    if guard is not None:
        guard.ensure_active()
        with guard.operation():
            result = _atomic_write(path, data, mode)
            guard.ensure_active()
            return result
    return _atomic_write(path, data, mode)


def _atomic_write(path: pathlib.Path, data: str, mode: Optional[int] = None) -> bool:
    path = pathlib.Path(path)
    if _DRY_RUN:
        raise HardeningError("Attempted write during read-only mode")
    if path.is_symlink():
        raise HardeningError(f"Refusing to replace symlink: {path}")
    existing = path.stat() if path.exists() else None
    if existing and not stat.S_ISREG(existing.st_mode):
        raise HardeningError(f"Refusing to replace non-file: {path}")
    desired_mode = mode if mode is not None else (stat.S_IMODE(existing.st_mode) if existing else 0o600)
    if existing and path.read_text() == data and stat.S_IMODE(existing.st_mode) == desired_mode:
        return False
    if BACKUP is not None:
        BACKUP.backup_file(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".vps-harden-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
            if existing:
                os.fchown(f.fileno(), existing.st_uid, existing.st_gid)
            os.fchmod(f.fileno(), desired_mode)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return True


# ---- Global instances ----
BACKUP: Optional[BackupManager] = None

def backup() -> BackupManager:
    if BACKUP is None:
        raise RuntimeError("BackupManager not initialised")
    return BACKUP


def init_backup(runner: CommandRunner, root: pathlib.Path = BACKUP_ROOT_DEFAULT) -> BackupManager:
    global BACKUP
    BACKUP = BackupManager(root, runner)
    log().info(f"Backup session directory: {BACKUP.session_dir}")
    return BACKUP


# ---- Signal / exception handlers ----


def install_signal_handlers() -> None:
    """Ctrl+C / SIGTERM → rollback via the exception path."""
    def _handler(signum, _frame):
        raise KeyboardInterrupt(f"signal {signum}")
    signal.signal(signal.SIGINT, _handler)
    signal.signal(signal.SIGTERM, _handler)

# ---------------------------------------------------------------------------
# Telegram notifications
# ---------------------------------------------------------------------------
#
# Design goals:
#   * Read-only by default: bot is a *notifier*, not a remote shell.
#   * No dangerous commands in the bot.
#   * Strict IP validation if /ban and /unban are enabled.
#   * Dedicated unprivileged user, sandboxed systemd unit.
#   * Token stored 0600, never logged.
# ---------------------------------------------------------------------------

class TelegramConfig:
    def __init__(self, token: str, chat_id: str, hostname: str, server_ip: str):
        self.token = token
        self.chat_id = chat_id
        self.hostname = hostname
        self.server_ip = server_ip

    def save(self, path: pathlib.Path = TELEGRAM_CONF_FILE) -> None:
        if _dry_skip(str(path)):
            return
        if not re.fullmatch(r"\d+:[A-Za-z0-9_-]{30,}", self.token) or not re.fullmatch(r"-?\d+", self.chat_id):
            raise HardeningError("Invalid Telegram credentials format")
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", self.hostname) or not re.fullmatch(r"[A-Za-z0-9.:_-]+", self.server_ip):
            raise HardeningError("Unsafe hostname/address in notification configuration")
        if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_uid != 0 or stat.S_IMODE(path.stat().st_mode) != 0o600)):
            raise HardeningError("Unsafe existing Telegram credential file; refusing replacement")
        path.parent.mkdir(parents=True, exist_ok=True)
        content = (
            "# VPS Hardening v4.2 — Telegram configuration\n"
            "# This file contains a credential; keep it mode 0600, owner root:root.\n"
            f'TELEGRAM_BOT_TOKEN="{self.token}"\n'
            f'TELEGRAM_CHAT_ID="{self.chat_id}"\n'
            f'TELEGRAM_HOSTNAME="{self.hostname}"\n'
            f'TELEGRAM_SERVER_IP="{self.server_ip}"\n'
        )
        atomic_write(path, content, 0o600)
        st=path.stat()
        if path.is_symlink() or not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o600 or path.read_text()!=content:
            raise HardeningError("Telegram credential file ownership/mode/readback not verified")

    @classmethod
    def load(cls, path: pathlib.Path = TELEGRAM_CONF_FILE) -> Optional["TelegramConfig"]:
        if not path.exists() and not path.is_symlink():
            return None
        if path.is_symlink() or not path.is_file():
            raise HardeningError("Unsafe existing Telegram credential path; refusing to load or overwrite")
        st=path.stat()
        if st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o600:
            raise HardeningError("Existing Telegram credential file must be root-owned and mode 0600; refusing to load or overwrite")
        data: dict[str, str] = {}
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            data[k.strip()] = v.strip().strip('"').strip("'")
        if not data.get("TELEGRAM_BOT_TOKEN") or not data.get("TELEGRAM_CHAT_ID"):
            return None
        return cls(
            token=data["TELEGRAM_BOT_TOKEN"],
            chat_id=data["TELEGRAM_CHAT_ID"],
            hostname=data.get("TELEGRAM_HOSTNAME", socket.gethostname()),
            server_ip=data.get("TELEGRAM_SERVER_IP", "unknown"),
        )


@dataclasses.dataclass
class TelegramAPIResult:
    ok: bool
    result: Any = None
    category: str = ""
    status: int = 0


def telegram_error(category):
    return {
        "chat_not_found":"Chat not found. Open the correct bot, send /start, then use automatic private-chat pairing or correct the chat ID.",
        "blocked":"The bot is blocked or cannot initiate this conversation. Unblock it, send /start and retry.",
        "forbidden":"Bot lacks permission in this destination. Use a private chat that started the bot, or check group/channel permissions.",
        "unauthorized":"Telegram rejected the token; copy the current token from BotFather.",
        "formatting":"Telegram rejected formatting; retry plain text.",
        "rate_limit":"Telegram rate limited requests. Wait and retry later; no new credential saved.",
        "poll_conflict":"A webhook or another poller is using this bot. Use a dedicated bot or manually enter the chat ID; no webhook will be changed.",
        "network":"Telegram HTTPS request failed. Check DNS, system time, outbound HTTPS and proxy settings.",
        "invalid_response":"Telegram returned an unexpected response. No success claimed.",
        "bad_request":"Telegram rejected the request (HTTP 400). Recheck the chat ID and bot access; try automatic pairing.",
        "no_pair":"Matching private-chat pairing message not found. Send the exact pairing code to your own bot and retry.",
        "not_observed":"Telegram accepted the message, but receipt in the intended chat was not confirmed. Check the chat and retry.",
    }.get(category,"Telegram request failed; review bot permissions and connectivity.")


def classify_telegram_error(code, description):
    # Match known phrases but NEVER print arbitrary server-supplied text or URL.
    text=str(description).lower()
    if code==401 or "unauthorized" in text: return "unauthorized"
    if code==429: return "rate_limit"
    if code==409 or "webhook" in text or "terminated by other" in text: return "poll_conflict"
    if "chat not found" in text or "chat_id is empty" in text: return "chat_not_found"
    if "blocked" in text or "can't initiate" in text or "cannot initiate" in text or "user is deactivated" in text: return "blocked"
    if code==403 or "not enough rights" in text or "not a member" in text: return "forbidden"
    if "can't parse entities" in text or "can't find end tag" in text or "unsupported start tag" in text: return "formatting"
    return "bad_request" if code==400 else "invalid_response"


class TelegramNotifier:
    def __init__(self, cfg: Optional[TelegramConfig], runner: CommandRunner):
        self.cfg = cfg
        self.runner = runner
        self.last_error = ""
        self.bot_username = ""

    def _api_url(self, method: str) -> str:
        assert self.cfg
        return f"https://api.telegram.org/bot{self.cfg.token}/{method}"

    def api(self, method, payload=None):
        if not self.cfg or not re.fullmatch(r"\d+:[A-Za-z0-9_-]{30,}",self.cfg.token):
            return TelegramAPIResult(False,category="unauthorized")
        req=urllib.request.Request(self._api_url(method),data=json.dumps(payload or {}).encode("utf-8"),
                                   headers={"Content-Type":"application/json"})
        try:
            with urllib.request.urlopen(req,timeout=12) as response:
                obj=json.loads(response.read(1024*1024).decode("utf-8"))
                status=getattr(response,"status",200)
            if not isinstance(obj,dict):
                return TelegramAPIResult(False,category="invalid_response",status=status)
            if 200<=status<300 and obj.get("ok") is True and "result" in obj:
                return TelegramAPIResult(True,obj["result"],status=status)
            code=obj.get("error_code",status)
            return TelegramAPIResult(False,category=classify_telegram_error(code,obj.get("description","")),status=code if isinstance(code,int) else 0)
        except urllib.error.HTTPError as exc:
            try:
                obj=json.loads(exc.read(16384).decode("utf-8"))
                desc=obj.get("description","") if isinstance(obj,dict) else ""
            except (ValueError,OSError,UnicodeError):
                desc=""
            return TelegramAPIResult(False,category=classify_telegram_error(exc.code,desc),status=exc.code)
        except (OSError,TimeoutError,urllib.error.URLError):
            return TelegramAPIResult(False,category="network")
        except (ValueError,TypeError,UnicodeError):
            return TelegramAPIResult(False,category="invalid_response")

    def report_error(self, result):
        self.last_error=result.category or "invalid_response"
        code=f" (HTTP {result.status})" if result.status else ""
        log().warn_ui("Telegram"+code+": "+telegram_error(self.last_error))

    def send(self,text: str,*,parse_mode: str="HTML",silent: bool=False) -> bool:
        if not self.cfg: return False
        if self.runner.dry_run:
            return False  # No network request or simulated verification.
        payload={"chat_id":self.cfg.chat_id,"text":text[:3900],"disable_notification":silent}
        if parse_mode: payload["parse_mode"]=parse_mode
        result=self.api("sendMessage",payload)
        if not result.ok and result.category=="formatting" and parse_mode:
            log().warn_ui("Telegram formatting rejected; retrying plain text.")
            payload.pop("parse_mode",None)
            result=self.api("sendMessage",payload)
        if result.ok and isinstance(result.result,dict):
            chat=result.result.get("chat")
            if isinstance(chat,dict) and str(chat.get("id"))==str(self.cfg.chat_id):
                self.last_error=""
                return True
            result=TelegramAPIResult(False,category="invalid_response",status=result.status)
        self.report_error(result)
        return False

    def test(self) -> bool:
        # Test plain text, not HTML; Telegram must return the intended chat ID.
        return self.send(f"VPS Hardening v{SCRIPT_VERSION}: notification test",parse_mode="")

    def verify_token(self) -> bool:
        if not self.cfg or self.runner.dry_run: return False
        result=self.api("getMe")
        if result.ok and isinstance(result.result,dict) and result.result.get("is_bot") is True:
            username=result.result.get("username","")
            self.bot_username=username if isinstance(username,str) and re.fullmatch(r"[A-Za-z0-9_]{5,64}",username) else ""
            self.last_error=""
            return True
        if result.ok: result=TelegramAPIResult(False,category="invalid_response")
        self.report_error(result)
        return False

    def pair_private_chat(self):
        # Non-destructive polling: no offset acknowledgement, no webhook
        # deletion, no selection of an arbitrary most recent chat.
        state=self.api("getWebhookInfo")
        if not state.ok:
            self.report_error(state); return None
        if not isinstance(state.result,dict) or not isinstance(state.result.get("url"),str):
            self.report_error(TelegramAPIResult(False,category="invalid_response"));return None
        if state.result["url"]:
            self.report_error(TelegramAPIResult(False,category="poll_conflict"));return None
        if self.runner.capture(["systemctl","is-active","vps-telegram-bot.service"])=="active":
            self.report_error(TelegramAPIResult(False,category="poll_conflict"));return None
        challenge="VPS-"+uuid.uuid4().hex[:12].upper()
        print("  Open your own bot"+(f" @{self.bot_username}" if self.bot_username else "")+" in Telegram.")
        print("  In a PRIVATE chat, send /start, then send this exact text:")
        print("    "+challenge)
        print("  Do not send your token, SSH key or password to the bot.")
        for _ in range(3):
            if not prompt_yes_no("Have you sent the pairing text to your bot?",default=False): return None
            updates=self.api("getUpdates",{"timeout":0,"limit":100})
            if not updates.ok:
                self.report_error(updates);return None
            matches=matching_private_chats(updates.result,challenge)
            if len(matches)==1:
                print("  [VERIFIED] Matching private chat found; numeric ID captured without displaying it.")
                return next(iter(matches))
            if len(matches)>1:
                log().warn_ui("Multiple matching private chats; pairing refused.")
                return None
            self.report_error(TelegramAPIResult(False,category="no_pair"))
        return None


def matching_private_chats(updates, challenge):
    found=set()
    if not isinstance(updates,list): return found
    for update in updates:
        if not isinstance(update,dict): continue
        msg=update.get("message")
        if not isinstance(msg,dict) or msg.get("text")!=challenge: continue
        chat=msg.get("chat");sender=msg.get("from")
        if not isinstance(chat,dict) or not isinstance(sender,dict): continue
        ident=chat.get("id")
        if chat.get("type")=="private" and type(ident) is int and ident>0 and sender.get("id")==ident and sender.get("is_bot") is False:
            found.add(str(ident))
    return found


def setup_telegram(runner: CommandRunner, opts: RunOptions,
                   info: SystemInfo) -> ModuleOutcome:
    if opts.skip_telegram:
        log().info_ui("Telegram module skipped by flag.")
        return ModuleOutcome("skipped / flag", TelegramNotifier(None, runner))

    log().section("Module 02 — Telegram notifications (hardened)")

    existing = TelegramConfig.load()
    if existing:
        log().info_ui("Existing Telegram configuration found.")
        if not prompt_yes_no("Reconfigure Telegram now?", default=False):
            notifier = TelegramNotifier(existing, runner)
            if notifier.verify_token() and notifier.test() and prompt_yes_no("Did the test message appear in the intended Telegram chat?",default=False):
                log().ok("Existing Telegram token and test delivery verified.")
                bot_checks=deploy_readonly_bot(runner,existing)
                state="REVIEW" if any(check["status"]=="REVIEW" for check in (bot_checks or [])) else "PRESERVED"
                return outcome("existing configuration and message delivery verified",state,
                                evidence("Telegram API","getMe and sendMessage succeeded"),*(bot_checks or []),notifier=notifier)
            log().warn_ui("Existing token or delivery failed verification. Reconfigure.")

    if existing and runner.capture(["systemctl","is-active","vps-telegram-bot.service"])=="active":
        log().warn_ui("An existing bot daemon is active. Pause it explicitly before changing credentials; existing configuration retained.")
        return outcome("existing active daemon must be paused before credential replacement","REVIEW",
                       evidence("Credential replacement","Existing bot daemon active; no replacement attempted","REVIEW"),notifier=TelegramNotifier(None,runner))

    if not prompt_yes_no("Set up Telegram notifications now?", default=False):
        log().info_ui("Skipping Telegram setup.")
        return ModuleOutcome("skipped / existing token review" if existing else "skipped / setup declined", TelegramNotifier(None, runner))

    print()
    print(c("  How to create a Telegram bot:", Colour.BOLD))
    print("    1. In Telegram, open a chat with @BotFather.")
    print("    2. Send /newbot and follow the prompts.")
    print("    3. Copy the HTTP API token (format: 123456789:ABCdef...).")
    print()
    print(c("  How to find your chat ID:", Colour.BOLD))
    print("    1. Open your new bot directly and send /start.")
    print("    2. Leave chat ID blank for secure automatic private-chat pairing.")
    print("    3. Or enter your numeric chat ID if known (negative IDs for groups).")
    print()

    credentials = telegram_credentials()
    if credentials is None:
        return outcome("skipped / credential input cancelled or invalid", "SKIPPED", notifier=TelegramNotifier(None, runner))
    token, chat_id = credentials

    cfg = TelegramConfig(
        token=token,
        chat_id=chat_id,
        hostname=info.hostname,
        server_ip=info.primary_ip,
    )
    notifier = TelegramNotifier(cfg, runner)

    if not notifier.verify_token():
        log().err_ui("Token verification failed (getMe).")
        log().warn_ui("Unverified token not saved; verify the token and connectivity before retrying.")
        return ModuleOutcome("failed verification / not saved", TelegramNotifier(None, runner))
    else:
        log().ok("Telegram token verified.")

    delivered=False
    for attempt in range(3):
        if cfg.chat_id.lower() in ("","auto"):
            paired=notifier.pair_private_chat()
            if paired: cfg.chat_id=paired
        if re.fullmatch(r"-?[0-9]{1,20}",cfg.chat_id):
            cfg.chat_id=str(int(cfg.chat_id))
            if notifier.test():
                if prompt_yes_no("Did the test message appear in the intended Telegram chat?",default=False):
                    delivered=True
                    break
                notifier.last_error="not_observed"
        if attempt==2: break
        print("  [1] Pair private chat automatically  [2] Enter another numeric chat ID")
        print("  [3] Retry same destination after /start or unblock   [0] Stop Telegram setup")
        choice=selection_prompt("Telegram delivery recovery",("0","1","2","3"),"0")
        if choice=="0": break
        if choice=="1":
            cfg.chat_id="auto"
        elif choice=="2":
            try:
                value=masked_terminal_input("  Numeric chat ID: ")
            except (CredentialCancelled,HardeningError):
                break
            cfg.chat_id=value if re.fullmatch(r"-?[0-9]+",value) else "auto"
    if not delivered:
        log().warn_ui("Telegram delivery was not fully verified for the intended chat; new credentials not saved.")
        return outcome("failed message verification / new credentials not saved","FAILED",
                       evidence("Telegram token","getMe succeeded"),
                       evidence("Test message",telegram_error(notifier.last_error),"FAILED"),
                       notifier=TelegramNotifier(None,runner))
    cfg.save()
    log().ok(f"Telegram configuration saved and verified at {TELEGRAM_CONF_FILE} (mode 0600)")
    bot_checks=deploy_readonly_bot(runner,cfg)
    return outcome("token and test message verified","VERIFIED",
                   evidence("Telegram API","getMe succeeded"),
                   evidence("Test message","Telegram API accepted sendMessage for the intended chat"),
                   evidence("Receipt","Operator confirmed message in the intended chat","OPERATOR"),
                   evidence("Configuration","Root-owned mode 0600, saved contents verified"),*(bot_checks or []),notifier=notifier)


def deploy_readonly_bot(runner: CommandRunner, cfg: TelegramConfig) -> Optional[list[dict]]:
    log().subsection("Read-only Telegram bot")
    if not cfg.chat_id.isdigit() or int(cfg.chat_id)<=0:
        log().info_ui("Group/channel notifications supported; interactive server-status bot requires an authorized private chat.")
        return
    if not prompt_yes_no("Deploy or update optional read-only bot daemon (in addition to notifications)?", default=False):
        if runner.capture(["systemctl","is-active","vps-telegram-bot.service"])=="active":
            print("  Existing daemon retained. Send /help to your own bot from Telegram.")
            confirmed=prompt_yes_no("Did the bot reply to /help?",default=False)
            return [evidence("Existing read-only bot","Operator confirmed /help reply" if confirmed else "Daemon active, command reply not verified","OPERATOR" if confirmed else "REVIEW")]
        return
    state=TelegramNotifier(cfg,runner).api("getWebhookInfo")
    if not state.ok or not isinstance(state.result,dict) or state.result.get("url")!="":
        log().warn_ui("Interactive long-polling bot not started: webhook state is conflicting or unverified. Notifications remain usable.")
        return [evidence("Read-only bot","Webhook/polling compatibility not verified","REVIEW")]
    # systemd credential support is version-dependent. On older systems keep
    # notifier-only; never make the primary configuration world-readable.
    version = runner.capture(["systemctl", "--version"])
    m = re.search(r"systemd (\d+)", version)
    if not m or int(m.group(1)) < 247:
        log().warn_ui("systemd LoadCredential is unavailable; notifier only (no daemon).")
        return [evidence("Interactive bot","Systemd credential support unavailable; notifications only","REVIEW")]
    if not runner.capture(["id", "-u", "vpsbot"]):
        runner.run(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "vpsbot"])
    bot_dir = pathlib.Path("/opt/vps-telegram-bot")
    bot_dir.mkdir(parents=True, exist_ok=True)
    if bot_dir.is_symlink():
        raise HardeningError("Unsafe bot directory")
    os.chown(bot_dir, 0, 0)
    os.chmod(bot_dir, 0o755)
    bot_script = bot_dir / "bot.py"
    atomic_write(bot_script, READONLY_BOT_SOURCE, 0o644)
    os.chown(bot_script, 0, 0)
    unit = pathlib.Path("/etc/systemd/system/vps-telegram-bot.service")
    backup().register_undo("reload systemd after bot config restore",
                           lambda: runner.run(["systemctl", "daemon-reload"]))
    atomic_write(unit, textwrap.dedent(f"""\
        [Unit]
        Description=VPS Hardening v4.2 read-only Telegram bot
        After=network-online.target
        Wants=network-online.target

        [Service]
        User=vpsbot
        Group=vpsbot
        LoadCredential=telegram.conf:{TELEGRAM_CONF_FILE}
        ExecStart=/usr/bin/python3 {bot_script}
        Restart=on-failure
        RestartSec=15
        NoNewPrivileges=true
        ProtectSystem=strict
        ProtectHome=true
        PrivateTmp=true
        PrivateDevices=true
        ProtectKernelTunables=true
        ProtectKernelModules=true
        ProtectControlGroups=true
        ProtectKernelLogs=true
        RestrictSUIDSGID=true
        RestrictNamespaces=true
        LockPersonality=true
        MemoryDenyWriteExecute=true
        CapabilityBoundingSet=
        RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
        UMask=0077
        StandardOutput=journal
        StandardError=journal

        [Install]
        WantedBy=multi-user.target
    """), 0o644)
    runner.run(["systemctl", "daemon-reload"])
    runner.run(["systemctl", "enable", "--now", "vps-telegram-bot.service"])
    runner.run(["systemctl", "restart", "vps-telegram-bot.service"])
    if runner.capture(["systemctl", "is-active", "vps-telegram-bot.service"]) != "active":
        raise HardeningError("Telegram bot service not active")
    log().ok("Telegram bot service active using a scoped systemd credential.")
    print("  In the authorized private Telegram chat, send /help now. Wait for the reply.")
    confirmed=prompt_yes_no("Did the bot reply to your new /help command?",default=False)
    return [evidence("Read-only bot service","Systemd service active"),
            evidence("Interactive command response","Operator confirmed /help reply" if confirmed else "Reply not verified; check service journal locally","OPERATOR" if confirmed else "REVIEW")]


READONLY_BOT_SOURCE = r'''#!/usr/bin/env python3
"""
VPS Hardening v4.2 — read-only Telegram bot.

Commands (all read-only):
  /start, /menu, /status, /help (private authorized chat only)

No command executes privileged actions. There is no /reboot, /ban, /unban.
All shell-outs go through subprocess.run(..., shell=False) with fixed argv.
"""
import json, os, re, subprocess, time, urllib.request, logging
from datetime import datetime

CONFIG_FILE = os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", "/nonexistent"), "telegram.conf")
LOG_FILE = None

try:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[logging.StreamHandler()],
    )
except OSError:
    # Fall back to stderr (captured by journald) if the log file cannot be
    # opened — the bot must keep running either way.
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
log = logging.getLogger("vpsbot")

def load_cfg():
    cfg = {}
    with open(CONFIG_FILE) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg

CFG = load_cfg()
TOKEN = CFG["TELEGRAM_BOT_TOKEN"]
CHAT_ID = str(CFG["TELEGRAM_CHAT_ID"])
HOST = CFG.get("TELEGRAM_HOSTNAME", "unknown")
API = f"https://api.telegram.org/bot{TOKEN}"

def api(method, payload):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        f"{API}/{method}", data=data,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            return json.loads(r.read().decode())
    except Exception as e:
        log.warning(f"api {method} failed")
        return None

def send(text, kb=None):
    payload = {"chat_id": CHAT_ID, "text": text[:4000]}
    if kb:
        payload["reply_markup"] = kb
    api("sendMessage", payload)

def run(argv, timeout=15):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or r.stderr or "").strip() or "no output"
    except Exception as e:
        return f"error: {e}"

def cmd_status():
    uptime = run(["uptime", "-p"])
    mem    = run(["free", "-m"])
    disk   = run(["df", "-h", "/"])
    ports  = run(["ss", "-tln"])
    send(
        f"{HOST} — server status\n"
        f"uptime: {uptime}\n\n{mem}\n{disk}\n{ports[:1500]}"
    )

def cmd_help():
    send(
        "Read-only commands\n"
        "/status — uptime, memory, disk, listening ports\n"
        "/help — this message\n"
        "Privileged firewall and authentication logs must be reviewed locally."
    )

def main():
    send(f"{HOST} bot online (read-only)\n{datetime.utcnow().isoformat()}Z")
    offset = 0
    while True:
        try:
            upd = api("getUpdates", {"offset": offset, "timeout": 30})
            if not upd or not upd.get("ok"):
                time.sleep(5)
                continue
            for u in upd.get("result", []):
                offset = u["update_id"] + 1
                msg = u.get("message") or {}
                chat = msg.get("chat") or {}
                sender = msg.get("from") or {}
                if chat.get("type") != "private" or str(chat.get("id")) != CHAT_ID or str(sender.get("id")) != CHAT_ID or sender.get("is_bot") is not False:
                    continue
                text = (msg.get("text") or "").strip()
                if text == "/status":
                    cmd_status()
                else:
                    cmd_help()
        except Exception as e:
            log.error("polling error: %s",type(e).__name__)
            time.sleep(5)

if __name__ == "__main__":
    main()
'''

# ---------------------------------------------------------------------------
# SSH hardening
# ---------------------------------------------------------------------------
#
# This is the most dangerous module. It follows a strict workflow:
#
#   1. Detect current effective SSH port.
#   2. Prompt for desired new port (validated, blocklist-checked).
#   3. If the port changes:
#        a. Print provider-specific instructions for opening the new port.
#        b. Require explicit user confirmation that it has been opened.
#        c. Open the new port in UFW *without* closing the old one.
#        d. Write drop-in, validate with sshd -t.
#        e. Restart SSH.
#        f. Verify new port is listening.
#        g. Attempt localhost connection on new port.
#        h. If any step fails → roll back to old config.
#        i. Require user to open a second terminal and confirm login works.
#        j. Only then close the old port in UFW.
#   4. Apply remaining hardening (key-only, no root login, ciphers).
# ---------------------------------------------------------------------------

def current_ssh_port(runner: CommandRunner) -> str:
    # An SSH session opened before migration can stay connected on the old
    # port even after that port stops accepting new connections.
    conn=os.environ.get("SSH_CONNECTION","").split()
    connected=conn[3] if len(conn)==4 and conn[3].isdigit() and 1<=int(conn[3])<=65535 else None
    if runner.exists("sshd"):
        cfg=runner.capture(["sshd","-T"])
        ports=re.findall(r"^port (\d+)$",cfg,re.M)
        if ports and runner.exists("ss"):
            res=runner.run(["ss","-H","-ltn"],check=False)
            if res.ok:
                active=[port for port in ports if port in listening_ports(res.stdout)]
                if connected in active: return connected
                if len(active)==1: return active[0]
                if active:
                    # Multiple configured listeners and no matching connection;
                    # require explicit operator choice in the SSH module.
                    return active[0]
        if connected in ports: return connected
        if ports: return ports[0]
    return connected or "22"


def prompt_ssh_port(current: str) -> str:
    """Port changes are optional noise reduction, not authentication hardening."""
    log().info_ui("Keeping the current SSH port is recommended unless operationally necessary.")
    return prompt_input("SSH port", default=current,
        validate=lambda v: v.isdigit() and 1 <= int(v) <= 65535 and
        (int(v) == int(current) or int(v) not in SSH_PORT_BLOCKLIST),
        validator_msg="Use an unreserved port between 1 and 65535, or retain the current port.")


# ---------------------------------------------------------------------------
# Host firewall helpers (provider-agnostic)
# ---------------------------------------------------------------------------
#
# Different VPS images ship different host firewalls:
#   * UFW (Ubuntu default, when installed and active)
#   * Raw iptables with a terminal REJECT/DROP rule — Oracle Ubuntu images,
#     some marketplace images. Only tcp/22 is pre-allowed and the ruleset is
#     persisted in /etc/iptables/rules.v4
#
# open_host_port() opens a port in whichever firewall is actually present
# and registers a matching undo action on the rollback stack.
# ---------------------------------------------------------------------------

IPTABLES_RULES_V4 = pathlib.Path("/etc/iptables/rules.v4")


def _iptables_input_has_terminal_deny(runner: CommandRunner) -> bool:
    """Detect a default-deny INPUT policy or unconditional terminal rejection."""
    out = runner.capture(["iptables", "-S", "INPUT"])
    lines = out.splitlines()
    if "-P INPUT DROP" in lines:
        return True
    rules = [line for line in lines if line.startswith("-A INPUT ")]
    return bool(rules and re.fullmatch(r"-A INPUT -j (?:DROP|REJECT)(?: --reject-with [a-z0-9-]+)?", rules[-1]))


def _persist_iptables(runner: CommandRunner, bm: BackupManager) -> None:
    """Persist rules to /etc/iptables/rules.v4 when that file is in use."""
    if not IPTABLES_RULES_V4.parent.is_dir():
        return  # no iptables-persistent style persistence on this image
    bm.backup_file(IPTABLES_RULES_V4)
    out = runner.capture(["iptables-save"])
    if not out or _dry_skip(str(IPTABLES_RULES_V4)):
        return
    atomic_write(IPTABLES_RULES_V4, out + "\n")
    os.chmod(IPTABLES_RULES_V4, 0o600)
    log().ok(f"Saved iptables rules to {IPTABLES_RULES_V4}")


def firewall_kind(runner: CommandRunner, info: SystemInfo) -> str:
    if runner.exists("ufw") and "Status: active" in runner.capture(["ufw", "status"]):
        return "ufw"
    if runner.exists("iptables") and _iptables_input_has_terminal_deny(runner):
        return "iptables"
    if runner.exists("iptables") and "-A INPUT " in runner.capture(["iptables", "-S", "INPUT"]):
        return "native-or-custom"
    if runner.exists("nft"):
        rules = runner.capture(["nft", "list", "ruleset"])
        if "hook input" in rules:
            return "native-or-custom"
    return "none-detected"


def admin_source_cidr() -> Optional[str]:
    conn = os.environ.get("SSH_CONNECTION", "").split()
    try:
        addr = ipaddress.ip_address(conn[0])
        return f"{addr}/{addr.max_prefixlen}"
    except (IndexError, ValueError):
        return None

def choose_admin_source() -> Optional[str]:
    detected = admin_source_cidr()
    print("  Administrative CIDR: allow only a trusted source (one IPv4 address ends in /32, one IPv6 address /128).")
    if detected:
        print(f"  Current SSH client suggests {detected}; confirm it is a suitable stable source.")
    source = prompt_input("Administrative source CIDR", default=detected, validate=valid_cidr)
    network = ipaddress.ip_network(source, strict=False)
    if network.prefixlen == 0:
        log().warn_ui("This allows every address in that IP family. A non-default port does not replace access control.")
        if not prompt_yes_no("Explicitly accept unrestricted host SSH access (cloud firewall is separate)?", default=False):
            raise HardeningError("Unrestricted SSH CIDR was not confirmed; no change applied")
    return str(network)


def open_host_port(runner: CommandRunner, bm: BackupManager, info: SystemInfo,
                   port: str, proto: str = "tcp", source: Optional[str] = None) -> None:
    if not str(port).isdigit() or not 1 <= int(port) <= 65535 or proto not in ("tcp", "udp"):
        raise HardeningError("Invalid port or protocol")
    kind = firewall_kind(runner, info)
    if kind == "ufw":
        cmd = ["ufw", "allow", "from", source, "to", "any", "port", str(port), "proto", proto] if source else ["ufw", "allow", f"{port}/{proto}"]
        runner.run(cmd)
    elif kind == "iptables":
        # OCI images often have a provider-shipped terminal REJECT. Preserve it,
        # existing infrastructure rules, and IPv6 instead of flushing the table.
        version = ipaddress.ip_network(source, strict=False).version if source else 4
        binary = "ip6tables" if version == 6 else "iptables"
        args = ["INPUT", "-p", proto, "--dport", str(port)]
        if source:
            args += ["-s", source]
        args += ["-j", "ACCEPT"]
        if not runner.run([binary, "-C", *args], check=False).ok:
            runner.run([binary, "-I", *args])
            bm.register_undo(f"remove managed {binary} rule", lambda: runner.run([binary, "-D", *args]))
        if version == 4:
            _persist_iptables(runner, bm)
        else:
            rules_path = pathlib.Path("/etc/iptables/rules.v6")
            if rules_path.parent.is_dir():
                output = runner.capture(["ip6tables-save"])
                if not output:
                    raise HardeningError("Failed to save IPv6 firewall")
                atomic_write(rules_path, output + "\n", 0o600)
    elif kind == "native-or-custom":
        raise HardeningError("Existing custom/native nftables policy: manual administrator review required.")
    # If no filter exists, the cloud firewall remains a separate required layer.


def provider_open_port_instructions(info: SystemInfo, port: str) -> None:
    print_cloud_guidance(info, [(f"tcp/{port}", "SSH")])
    if not prompt_yes_no(f"Have you allowed TCP/{port} from your admin source in the cloud firewall?", default=False):
        raise HardeningError("Provider firewall change not confirmed.")


def apply_sshd_dropin(port: str, *, password_auth: Optional[bool], allow_root: Optional[bool], keep_port: Optional[str] = None) -> None:
    # Preserve administrator-managed identity directives, custom ciphers, Match blocks
    # and OS Login/Entra/EC2 Instance Connect authorized-key commands.
    path = SSH_DROPIN_FILE
    previous = path.read_text() if path.exists() else ""
    if previous and "VPS Hardening v4" not in previous:
        raise HardeningError(f"{path} is not recognized as a script-managed file")
    settings = {
        "Port": port, "PermitEmptyPasswords": "no", "MaxAuthTries": "4",
        "LoginGraceTime": "45", "X11Forwarding": "no", "LogLevel": "VERBOSE",
    }
    if password_auth is not None:
        settings["PasswordAuthentication"] = "yes" if password_auth else "no"
        if not password_auth:
            settings["KbdInteractiveAuthentication"] = "no"
    if allow_root is not None and not allow_root:
        settings["PermitRootLogin"] = "no"
    # Preserve previous effective v4.1 settings except those explicitly selected.
    remaining = [line for line in previous.splitlines()
                 if line.strip() and not line.lstrip().startswith("#")
                 and line.split()[0].lower() not in {k.lower() for k in settings}]
    ordered = [f"Port {keep_port}"] if keep_port and keep_port != port else []
    body = "# VPS Hardening v4.2 — managed SSH settings\n" + "\n".join(
        ordered + [f"{key} {value}" for key, value in settings.items()] + remaining) + "\n"
    atomic_write(path, body, 0o600)
    # Active Include, not a commented string. Validate effective values before restarting.
    main = SSH_CONFIG_MAIN.read_text()
    if not re.search(r"(?mi)^\s*Include\s+[^\n]*sshd_config\.d/\*\.conf(?:\s|$)", main):
        atomic_write(SSH_CONFIG_MAIN, "Include /etc/ssh/sshd_config.d/*.conf\n" + main)


def ensure_ssh_runtime(runner: CommandRunner) -> None:
    # RuntimeDirectory can disappear when ssh.service is stopped. Recreate
    # only the standard root-owned privilege separation directory.
    if runner.dry_run:
        raise HardeningError("Runtime directory setup is not a read-only operation")
    runtime=pathlib.Path("/run/sshd")
    if runtime.is_symlink() or (runtime.exists() and not runtime.is_dir()):
        raise HardeningError("Unsafe /run/sshd; inspect from provider console")
    runner.run(["install","-d","-o","root","-g","root","-m","0755","/run/sshd"])


def sshd_test(runner: CommandRunner) -> bool:
    ensure_ssh_runtime(runner)
    return runner.run(["sshd", "-t"], check=False).ok


def ssh_socket_active(runner: CommandRunner) -> bool:
    if runner.dry_run:
        return pathlib.Path("/lib/systemd/system/ssh.socket").exists()
    return runner.capture(["systemctl", "is-active", "ssh.socket"]).strip() == "active"


def ssh_unit_value(runner, unit, property_name):
    return runner.capture(["systemctl","show","-p",property_name,"--value",unit]).strip()


def ssh_activation_mode(runner):
    """Fail closed on an orphan listener or unrecognized activation mode."""
    sock=ssh_unit_value(runner,"ssh.socket","ActiveState")
    service=ssh_unit_value(runner,"ssh.service","ActiveState")
    kill_mode=ssh_unit_value(runner,"ssh.service","KillMode")
    if sock=="active" and service in ("active","inactive"):
        mode="socket"
    elif sock in ("inactive","") and service=="active":
        mode="service"
    else:
        raise HardeningError(f"Unhealthy SSH units (socket={sock or 'unknown'}, service={service or 'unknown'}). Use provider console; do not manipulate orphan listeners automatically.")
    # Stopping or restarting a service with nonstandard KillMode can end all
    # SSH sessions. Refuse rather than override an administrator unit.
    if kill_mode!="process":
        raise HardeningError(f"SSH unit KillMode={kill_mode or 'unknown'}; automated network transition requires KillMode=process and recovery console")
    return mode


def verify_managed_ssh_listeners(runner, ports, mode):
    """Require actual listener owners to be the recognized unit or PID 1."""
    declared=socket_configured_ports(ssh_unit_value(runner,"ssh.socket","Listen")) if mode=="socket" else set()
    pid=ssh_unit_value(runner,"ssh.service","MainPID")
    rows=tcp_listener_rows(runner.run(["ss","-H","-ltnp"]).stdout)
    for port in ports:
        relevant=[row for p,row in rows if p==port]
        if not relevant:
            raise HardeningError(f"TCP/{port} listener ownership unavailable")
        for row in relevant:
            owners=re.findall(r'\("([^"]+)",pid=([0-9]+)',row)
            if not owners or any(not ((name=="systemd" and process=="1" and mode=="socket" and port in declared) or (name=="sshd" and pid not in ("","0") and process==pid)) for name,process in owners):
                raise HardeningError(f"TCP/{port} has an unmanaged/unverified listener process. Recover from provider console; do not terminate it automatically.")


def socket_configured_ports(text):
    return {m.group(1) for m in re.finditer(r"(?:^|\s)(?:\S+:)?([0-9]+)\s+\(Stream\)",text)}


def ssh_marker(name, payload=None):
    guard=_NETWORK_GUARD
    if guard is not None:
        with guard.operation():
            path=guard.path/name
            if payload is None:
                path.touch()
            else:
                path.write_text(json.dumps(payload))



def activate_ssh_configuration(runner, expected_ports, *, listener_change=True):
    """Keep original activation mode. Never disable either service/unit."""
    mode=ssh_activation_mode(runner)
    if not sshd_test(runner):
        raise HardeningError("OpenSSH syntax validation failed")
    runner.run(["systemctl","daemon-reload"])
    if mode=="socket":
        # Noble generators derive ListenStream from sshd_config. Older/custom
        # units may not; refuse before stopping working listeners.
        declared=socket_configured_ports(ssh_unit_value(runner,"ssh.socket","Listen"))
        if declared!=set(expected_ports):
            raise HardeningError(f"Socket declaration mismatch (expected {', '.join(sorted(expected_ports))}; declared {', '.join(sorted(declared)) or 'unknown'}). Keep existing access; manual unit review needed.")
        if not listener_change:
            if ssh_unit_value(runner,"ssh.service","ActiveState")=="active":
                ssh_marker("ssh-auth-reload.started")
                runner.run(["systemctl","reload","ssh.service"])
            ensure_ssh_runtime(runner)
            cfg,live=verified_ssh_ports(runner)
            if cfg!=set(expected_ports) or not cfg<=live:
                raise HardeningError("Authentication-only SSH update could not verify existing listeners")
            verify_managed_ssh_listeners(runner,cfg,mode)
            return
        ssh_marker("ssh-activation.started")
        # Stop the listener-owning daemon and socket together. Leaving the
        # inherited sshd descriptors open can cause EADDRINUSE on restart.
        runner.run(["systemctl","stop","ssh.service","ssh.socket"])
        remaining=listening_ports(runner.run(["ss","-H","-ltn"]).stdout)&set(expected_ports)
        if remaining:
            raise HardeningError("SSH listeners remained after coordinated unit stop: "+", ".join(sorted(remaining))+"; no process killed")
        ensure_ssh_runtime(runner)
        if not runner.run(["sshd","-t"],check=False).ok:
            raise HardeningError("OpenSSH runtime validation failed after stopping listener units")
        runner.run(["systemctl","start","ssh.socket"])
        if not ssh_socket_active(runner):
            raise HardeningError("SSH socket failed to become active")
    else:
        ssh_marker("ssh-activation.started" if listener_change else "ssh-auth-reload.started")
        runner.run(["systemctl","reload","ssh.service"])
        if ssh_unit_value(runner,"ssh.service","ActiveState")!="active":
            raise HardeningError("SSH service failed to remain active")
    ensure_ssh_runtime(runner)
    for _ in range(10):
        cfg,live=verified_ssh_ports(runner)
        if cfg==set(expected_ports) and cfg<=live:
            verify_managed_ssh_listeners(runner,cfg,mode)
            return
        time.sleep(1)
    raise HardeningError(f"Expected SSH configured/listening ports not verified: {', '.join(sorted(expected_ports))}")


def switch_ssh_to_service_activation(runner: CommandRunner) -> bool:
    # Retained for API compatibility; automatic activation conversion was
    # removed after the reported Ubuntu socket-recovery failure.
    raise HardeningError("Automatic SSH socket-to-service conversion is disabled")


def restart_ssh(runner: CommandRunner) -> None:
    cfg,_=verified_ssh_ports(runner)
    if not cfg:
        raise HardeningError("Effective SSH ports unavailable")
    activate_ssh_configuration(runner,cfg)


def port_listening(runner: CommandRunner, port: str) -> bool:
    return str(port) in listening_ports(runner.run(["ss", "-H", "-ltn"]).stdout)


def harden_ssh(runner: CommandRunner, opts: RunOptions, info: SystemInfo,
               notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("SSH hardening — effective configuration and remote verification")
    ssh_activation_mode(runner)
    if not sshd_test(runner):
        raise HardeningError("Existing OpenSSH configuration invalid")
    old_port = current_ssh_port(runner)
    original_ports,original_live=verified_ssh_ports(runner)
    if original_ports!={old_port} or old_port not in original_live:
        raise HardeningError("Multiple or mismatched existing SSH ports; use SSH/firewall maintenance or manual review before migration")
    target = os.environ.get("SUDO_USER") or prompt_input("Existing administrative SSH username", default="root")
    try:
        account = pwd.getpwnam(target)
    except KeyError:
        raise HardeningError("Administrator account not found")
    new_port = str(int(prompt_ssh_port(old_port)))
    if new_port != old_port:
        if port_listening(runner, new_port):
            raise HardeningError("Requested SSH port is already listening")
        provider_open_port_instructions(info, new_port)
    key_only = None
    root_allowed = None
    if target != "root":
        if prompt_yes_no("Have you independently verified this non-root account logs in using an SSH key and has sudo?", default=False):
            if prompt_yes_no("Disable password and keyboard-interactive SSH authentication? (Do not use with existing MFA/OS Login policy)", default=False):
                key_only = False
            if prompt_yes_no("Disable direct root SSH access?", default=False):
                root_allowed = False
    else:
        log().warn_ui("Root-only administration detected; existing authentication and root access are preserved.")
    # Do not weaken an existing PAM/MFA or provider-managed identity policy.
    addr = (os.environ.get("SSH_CONNECTION", "").split() or ["127.0.0.1"])[0]
    try:
        addr = str(ipaddress.ip_address(addr))
    except ValueError:
        addr = "127.0.0.1"
    context = ["sshd", "-T", "-C", f"user={target},host=localhost,addr={addr}"]
    before = runner.run(context).stdout
    if key_only is not None and re.search(r"^authenticationmethods .*keyboard-interactive", before, re.M):
        raise HardeningError("Existing MFA detected; keep authentication unchanged or review manually")
    firewall_checks=[]
    opts._ssh_new_ingress_persisted=True
    if new_port != old_port:
        source = choose_admin_source()
        ssh_marker("ssh-intended.json",{"new_port":new_port})
        kind=firewall_kind(runner,info)
        if kind=="iptables":
            binary="ip6tables" if ipaddress.ip_network(source).version==6 else "iptables"
            check=raw_input_rule(runner,binary,new_port,"tcp",source)
            if check["status"]=="REVIEW" and "no rule applied" in check["detail"]:
                raise HardeningError("Recoverable host firewall access rule unavailable")
            firewall_checks.append(check)
            opts._ssh_new_ingress_persisted=check["status"]=="VERIFIED"
        elif kind=="ufw":
            firewall_checks.extend(ufw_family_rule(runner,new_port,"tcp",source))
        elif kind=="native-or-custom":
            raise HardeningError("Custom host firewall: configure new SSH ingress manually; automation refused")
        else:
            firewall_checks.append(evidence("Host firewall","No supported active filter detected; provider ingress and login tests remain separate","REVIEW"))
        for check in firewall_checks:
            print(f"  [{check['status']}] {check['control']}: {check['detail']}")
    ssh_marker("ssh-config.changed")
    expected_ports={old_port,new_port}
    apply_sshd_dropin(new_port, password_auth=key_only, allow_root=root_allowed, keep_port=old_port if new_port!=old_port else None)
    if not sshd_test(runner):
        raise HardeningError("sshd syntax validation failed")
    effective = runner.run(context).stdout
    values = dict(line.split(None, 1) for line in effective.splitlines() if len(line.split(None, 1)) == 2)
    ports = re.findall(r"^port (\d+)$", effective, re.M)
    if set(ports)!=expected_ports:
        raise HardeningError("SSH staging configuration does not retain exactly the original and requested ports; original settings will be restored")
    if values.get("permitemptypasswords") != "no" or values.get("x11forwarding") != "no":
        raise HardeningError("SSH hardening settings overridden by earlier config")
    if key_only is not None and values.get("passwordauthentication") != "no":
        raise HardeningError("Password authentication change is overridden")
    if key_only is not None and values.get("kbdinteractiveauthentication") != "no":
        raise HardeningError("Keyboard-interactive change is overridden")
    if root_allowed is False and values.get("permitrootlogin") != "no":
        raise HardeningError("Root authentication change is overridden")
    activate_ssh_configuration(runner,expected_ports,listener_change=new_port!=old_port)
    if new_port != old_port:
        print(f"  [VERIFIED] TCP/{old_port} and TCP/{new_port} are both configured and listening; old access retained.")
    # Test remote auth, not just the banner, even when the port is unchanged.
    print(f"  Open a NEW terminal: ssh -p {new_port} {target}@<your reachable public IP/DNS or private access endpoint>")
    print("  Verify login and sudo. Keep this original session open.")
    if not prompt_yes_no("Did the independent SSH connection and required administrative access succeed?", default=False):
        raise HardeningError("Independent SSH login not verified")
    log().ok(f"Operator confirmed independent SSH access on TCP/{new_port}. Old firewall rules will be reviewed separately.")
    # SSH_CONNECTION describes the old connection; keep new effective port in run state.
    opts._ssh_port = new_port
    if new_port != old_port:
        opts._ssh_previous_port=old_port
    checks = [
        evidence("OpenSSH syntax", "sshd -t succeeded"),
        evidence("Effective SSH settings", "Empty passwords and X11 forwarding disabled in tested context"),
        evidence("Live SSH port", "Expected TCP listener observed"),
        evidence("Independent login", "Operator confirmed fresh login and administrative access", "OPERATOR"),
        *firewall_checks,
    ]
    if key_only is not None:
        checks.append(evidence("Password and keyboard-interactive SSH", "Both disabled in tested effective configuration"))
    if root_allowed is False:
        checks.append(evidence("Root SSH", "Direct root login disabled in tested effective configuration"))
    if new_port != old_port:
        checks.append(evidence("Staged previous TCP port", f"TCP/{old_port} retained until separately confirmed retirement", "OPERATOR"))
    return outcome("SSH settings and listener verified; independent access confirmed", "VERIFIED", *checks)



def listening_ports(output: str) -> set[str]:
    """Parse ss -H -ltn, local endpoint only (not the remote endpoint)."""
    return {port for port, _ in tcp_listener_rows(output)}


def tcp_listener_rows(output: str) -> list[tuple[str, str]]:
    rows = []
    for line in output.splitlines():
        fields = line.split()
        offset = 1 if fields and fields[0] == "LISTEN" else 0
        if len(fields) < offset + 4 or not all(x.isdigit() for x in fields[offset:offset+2]):
            continue
        match = re.search(r":([0-9]+)$", fields[offset+2])
        if match:
            rows.append((match.group(1), line))
    return rows


def require_local_port_closure(runner: CommandRunner, old: str, new: str) -> None:
    if old == new:
        raise HardeningError("Cannot retire the active SSH port")
    cfg = runner.run(["sshd", "-T"]).stdout
    configured = set(re.findall(r"^port (\d+)$", cfg, re.M))
    live = listening_ports(runner.run(["ss", "-H", "-ltn"]).stdout)
    if new not in configured or new not in live or old in configured or old in live:
        raise HardeningError(f"Port closure not verified: old TCP/{old} configured={old in configured}, listening={old in live}; new TCP/{new} configured={new in configured}, listening={new in live}")


def read_ssh_migration() -> dict:
    """Last recorded previous/new port (separate from last module run)."""
    try:
        if SSH_MIGRATION_PATH.is_symlink(): return {}
        obj=json.loads(SSH_MIGRATION_PATH.read_text())
        if not isinstance(obj,dict): return {}
        for field in ("old_port","new_port"):
            value=obj.get(field)
            if not isinstance(value,str) or not value.isdigit() or not 1<=int(value)<=65535: return {}
        return obj if obj["old_port"]!=obj["new_port"] else {}
    except (OSError,ValueError): return {}


def record_ssh_migration(record: dict) -> None:
    STATE_DIR_DEFAULT.mkdir(mode=0o700,parents=True,exist_ok=True)
    atomic_write(SSH_MIGRATION_PATH,json.dumps(record,indent=2)+"\n",0o600)


def external_port_observation(old: str, new: str) -> str:
    print("  From a separate authorized client (do NOT close your existing connection), test both TCP ports.")
    print(f"    Windows PowerShell: Test-NetConnection -ComputerName <VPS-address> -Port {old} -InformationLevel Quiet")
    print(f"    Windows PowerShell: Test-NetConnection -ComputerName <VPS-address> -Port {new} -InformationLevel Quiet")
    print("  1: old failed / new succeeded; 2: old reachable; 3: new unreachable; 0: not tested.")
    choice=selection_prompt("External observation (operator-reported)",("0","1","2","3"),"0")
    if choice=="3": raise HardeningError("Operator reported new external port unreachable; recovery required")
    return {"0":"not tested", "1":"old unreachable / new reachable from tested client", "2":"old reachable / review"}[choice]


def simple_tcp_allow(line: str, port: str) -> Optional[list[str]]:
    """Only an exact unconditional or source-scoped single TCP ACCEPT INPUT rule.
    Reject jumps, ranges, multiport, negation, interfaces, comments and unknown matches.
    """
    try:
        tokens = shlex.split(line)
    except ValueError:
        return None
    if tokens[:2] != ["-A", "INPUT"]:
        return None
    args = tokens[2:]
    seen = set(); idx = 0
    while idx < len(args):
        if idx + 1 >= len(args):
            return None
        key, value = args[idx:idx+2]; idx += 2
        item = (key, value) if key == "-m" else key
        if item in seen:
            return None
        seen.add(item)
        if key == "-p" and value == "tcp": pass
        elif key == "--dport" and value == port: pass
        elif key == "-j" and value == "ACCEPT": pass
        elif key == "-m" and value in ("tcp", "state", "conntrack"): pass
        elif key in ("--state", "--ctstate") and value == "NEW": pass
        elif key == "-s" and valid_cidr(value): pass
        else: return None
    if not {"-p", "--dport", "-j"} <= seen:
        return None
    if ("-m", "state") in seen and "--state" not in seen: return None
    if ("-m", "conntrack") in seen and "--ctstate" not in seen: return None
    return tokens[1:]


def cleanup_old_ssh(runner: CommandRunner, info: SystemInfo, active_port: str, old: Optional[str] = None) -> str:
    log().section("Retire stale SSH firewall allow rules — optional")
    print("  An allow rule is not a listening SSH service. Old cloud rules are manual; never close the active access path.")
    if old is None:
        old = prompt_input("Previous SSH port to review", default=read_ssh_migration().get("old_port","22"), validate=lambda x:x.isdigit() and 1<=int(x)<=65535)
    if old == active_port:
        log().warn_ui("Requested port is the active admin port; no rule removed.")
        return "skipped / active port"
    cfg = runner.run(["sshd","-T"]).stdout
    effective = set(re.findall(r"^port (\d+)$",cfg,re.M))
    live = listening_ports(runner.run(["ss","-H","-ltn"]).stdout)
    print("  Effective sshd port(s): " + (", ".join(sorted(effective)) or "unknown"))
    if active_port not in effective or active_port not in live or old in effective or old in live:
        log().warn_ui("Old port still configured/listening, or new SSH listener cannot be verified. No automatic removal; check ssh.socket and other services from the console.")
        return "review / active or unverified listener"
    if firewall_kind(runner,info) != "iptables":
        log().warn_ui("Automatic stale-rule retirement limited to recognized raw iptables policy; review UFW/nftables/custom rules manually.")
        return "review / unsupported firewall cleanup"
    candidates=[]
    for binary, path in (("iptables",IPTABLES_RULES_V4),("ip6tables",pathlib.Path("/etc/iptables/rules.v6"))):
        if not runner.exists(binary): continue
        result=runner.run([binary,"-S","INPUT"],check=False)
        if not result.ok:
            log().warn_ui(f"{binary} rules could not be inspected; review manually.")
            continue
        for line in result.stdout.splitlines():
            rule=simple_tcp_allow(line,old)
            if rule is not None:
                if path.is_file() and not path.is_symlink(): candidates.append((binary,path,rule))
                else: log().warn_ui(f"{binary} has no verified existing persistence file; retain rule for manual review.")
    if not candidates:
        log().info_ui("No exact stale allow rule suitable for automatic removal; broader policies and cloud rules still require review.")
        return "review / no eligible stale rule"
    print("  Exact candidate rules (other rules are retained):")
    for binary,path,rule in candidates: print("    " + binary + " " + shlex.join(rule))
    if not prompt_yes_no(f"Confirm a separate working SSH login on TCP/{active_port} and remove only these exact rules for TCP/{old}?",default=False):
        return "skipped / cleanup declined"
    for binary,path,rule in candidates:
        runner.run([binary,"-D",*rule])
    for binary,path in set((b,p) for b,p,_ in candidates):
        data=runner.run([binary+"-save"]).stdout
        if not data.strip(): raise HardeningError("Firewall persistence output empty")
        atomic_write(path,data.rstrip()+"\n",0o600)
    for binary,path,rule in candidates:
        if runner.run([binary,"-C",*rule],check=False).returncode != 1:
            raise HardeningError("Absence of matching stale rule was not verified; recovery required")
    require_local_port_closure(runner,old,active_port)
    if not prompt_yes_no(f"Open one more new SSH session on TCP/{active_port}. Did login and sudo succeed?",default=False):
        raise HardeningError("Connectivity after stale-rule removal not confirmed")
    print_cloud_guidance(info,[(f"tcp/{active_port}","current SSH")])
    print(f"  After verifying console and new access, inspect provider firewall rules for TCP/{old}; remove only obsolete ingress. Broad or other rules may still permit traffic.")
    return "specific stale rules removed / cloud review required"


# ---------------------------------------------------------------------------
# UFW firewall
# ---------------------------------------------------------------------------

def ensure_ufw_installed(runner: CommandRunner) -> None:
    if runner.exists("ufw"):
        return
    log().step("Installing ufw")
    runner.run(["apt-get", "update", "-qq"], check=False)
    runner.run([
        "apt-get", "install", "-y", "-qq",
        "-o", "Dpkg::Options::=--force-confdef",
        "-o", "Dpkg::Options::=--force-confold",
        "ufw",
    ])


def verified_ssh_ports(runner: CommandRunner) -> tuple[set[str], set[str]]:
    return (set(re.findall(r"^port ([0-9]+)$", runner.run(["sshd","-T"]).stdout,re.M)),
            listening_ports(runner.run(["ss","-H","-ltn"]).stdout))


def fresh_admin_login(port: str, phase: str) -> bool:
    print(f"  {phase}: open a NEW terminal: ssh -p {port} <username>@<VPS-address>")
    print("  Verify key login and sudo; keep the original session and provider console available.")
    return prompt_yes_no("Did this fresh login and administrative access succeed?", default=False)


def persist_input_rule(runner, binary, path, rule_line, *, deny=True):
    """Edit only the intended INPUT rule in an existing persistence file."""
    if not path.is_file() or path.is_symlink() or not runner.exists(binary+"-restore"):
        return False
    original = path.read_text()
    lines = original.splitlines()
    try:
        start = lines.index("*filter")
        end = lines.index("COMMIT", start+1)
    except ValueError:
        return False
    if not any(line.startswith(":INPUT ") for line in lines[start:end]):
        return False
    # iptables -S emits the canonical runtime syntax (including implicit -m tcp).
    # Insert it before other INPUT rules without saving transient Fail2ban chains.
    section = [line for line in lines[start+1:end] if line != rule_line]
    if deny:
        offset = next((i for i,line in enumerate(section) if line.startswith("-A INPUT ")),len(section))
    else:
        offset = next((i for i,line in enumerate(section) if terminal_input_deny(line)),len(section))
    section.insert(offset,rule_line)
    updated = "\n".join(lines[:start+1]+section+lines[end:])+"\n"
    if not runner.run([binary+"-restore","--test"],input_text=updated,check=False).ok:
        return False
    if original != updated:
        atomic_write(path,updated,0o600)
    # Verify both file read-back and that it is first in the persisted INPUT chain.
    if path.read_text() != updated:
        raise HardeningError("Firewall persistence read-back failed")
    return runner.capture(["systemctl","is-enabled","netfilter-persistent"]).strip() == "enabled"


def terminal_input_deny(line: str) -> bool:
    return bool(re.fullmatch(r"-A INPUT -j (?:DROP|REJECT)(?: --reject-with [a-z0-9-]+)?",line))


def first_old_port_drop(output: str, port: str) -> bool:
    line=next((x for x in output.splitlines() if x.startswith("-A INPUT ")), "")
    return line==f"-A INPUT -p tcp -m tcp --dport {port} -m conntrack --ctstate NEW -j DROP"


def raw_input_rule(runner, binary, port, proto, source, deny=False):
    """Insert a retirement deny first or allow before terminal deny; preserve other rules."""
    if not runner.exists(binary):
        return evidence(binary,"Family backend unavailable; no rule applied; inspect manually","REVIEW")
    if _NETWORK_GUARD is not None:
        snapshot=_NETWORK_GUARD.path/(binary+".save")
        if not snapshot.is_file() or "*filter\n" not in snapshot.read_text():
            return evidence(binary,"Recoverable filter-table snapshot unavailable; no rule applied","REVIEW")
    args = ["-p",proto]
    if source and ipaddress.ip_network(source,strict=False).prefixlen != 0:
        args += ["-s",source]
    args += ["-m",proto,"--dport",port]
    if deny:
        args += ["-m","conntrack","--ctstate","NEW","-j","DROP"]
    else:
        args += ["-j","ACCEPT"]
    prefix = [binary,"-w","5"]
    # -C alone does not establish order. Keep protective rules ahead of a
    # new allow; only retirement denies must precede all INPUT rules.
    def rules():
        return [line for line in runner.run(prefix+["-S","INPUT"]).stdout.splitlines()
                if line.startswith("-A INPUT ")]
    def matches(line):
        try:
            actual = shlex.split(line)
            # -S can normalize the source before the protocol.
            def pairs(values):
                if len(values)%2: return []
                result = list(zip(values[::2],values[1::2]))
                return sorted((k,str(ipaddress.ip_network(v,strict=False)) if k=="-s" else v) for k,v in result)
            return actual[:2]==["-A","INPUT"] and pairs(actual[2:])==pairs(args)
        except (ValueError,TypeError):
            return False
    def placement(lines):
        if deny:
            return (lines[0] if lines and matches(lines[0]) else None),1
        limit=next((i for i,line in enumerate(lines) if terminal_input_deny(line)),len(lines))
        return next((line for line in lines[:limit] if matches(line)),None),limit+1
    line,index=placement(rules())
    if not line:
        runner.run(prefix+["-I","INPUT",str(index),*args])
    line,_=placement(rules())
    if not line or not runner.run(prefix+["-C","INPUT",*args],check=False).ok:
        raise HardeningError(f"{binary} INPUT rule verification failed")
    path = IPTABLES_RULES_V4 if binary=="iptables" else pathlib.Path("/etc/iptables/rules.v6")
    persistent = persist_input_rule(runner,binary,path,line,deny=deny)
    action = "DROP new TCP connections" if deny else f"ALLOW {proto.upper()}"
    position = "First INPUT rule" if deny else "INPUT rule before terminal deny (earlier rules retained)"
    return evidence(binary,f"{position} verified: {action} port {port}; "
        + ("existing persistence file validated and service enabled" if persistent else "live only; boot persistence not verified"),
        "VERIFIED" if persistent else "REVIEW")


def ufw_family_rule(runner, port, proto, source, deny=False):
    # UFW maintains its own on-disk rules. Inspect numbered effective user
    # rules; do not infer entire packet-path or cloud accessibility from them.
    if _NETWORK_GUARD is not None:
        ipv6=pathlib.Path("/etc/default/ufw")
        families_to_snapshot=["iptables"]
        if ipv6.is_file() and re.search(r"(?mi)^IPV6=yes\s*$",ipv6.read_text()):
            families_to_snapshot.append("ip6tables")
        for binary in families_to_snapshot:
            snapshot=_NETWORK_GUARD.path/(binary+".save")
            if not snapshot.is_file() or "*filter\n" not in snapshot.read_text():
                raise HardeningError("UFW rule edit refused: recoverable filter table unavailable")
    cmd = ["ufw"] + (["insert","1","deny"] if deny else ["allow"]) + ["from",source or "any","to","any","port",port,"proto",proto]
    def inspection():
        report = runner.run(["ufw","status","numbered"]).stdout
        if "Status: active" not in report:
            raise HardeningError("UFW is not active")
        rows = [m.group(1).strip() for m in re.finditer(r"(?m)^\s*\[\s*\d+\]\s+(.+)$",report)]
        results = {}
        for row in rows:
            family = 6 if "(v6)" in row else 4
            results.setdefault(family,[]).append(row.replace("(v6)","").strip())
        return results
    families = [ipaddress.ip_network(source,strict=False).version] if source else [4,6]
    def matches(row):
        fields = re.split(r"\s{2,}",row or "")
        if len(fields)<3 or fields[0]!=f"{port}/{proto}" or fields[1]!=("DENY IN" if deny else "ALLOW IN"):
            return False
        actual = fields[2].split("#",1)[0].strip()
        if not source or ipaddress.ip_network(source,strict=False).prefixlen==0:
            return actual=="Anywhere"
        try:
            return ipaddress.ip_network(actual,strict=False)==ipaddress.ip_network(source,strict=False)
        except ValueError:
            return False
    def verified_family(report,family):
        rows=report.get(family,[])
        return any(matches(row) for row in (rows[:1] if deny else rows))
    before=inspection()
    if not all(verified_family(before,family) for family in families):
        # UFW may treat an existing identical rule as a duplicate instead
        # of repositioning it. In that case refuse to claim precedence.
        runner.run(cmd)
    after=inspection()
    checks=[]
    for family in families:
        if not verified_family(after,family):
            if family==6 and not source and family not in after:
                checks.append(evidence("UFW IPv6","No IPv6 user rule verified; review IPv6 configuration","REVIEW"))
                continue
            raise HardeningError(f"UFW IPv{family} requested user rule/order not verified")
        checks.append(evidence(f"UFW IPv{family}",f"{'First user rule' if deny else 'User rule (earlier rules retained)'} verified: {'DENY' if deny else 'ALLOW'} {proto.upper()}/{port}; external access separate"))
    return checks


def repair_old_ssh_listener(runner, old, active):
    configured, live = verified_ssh_ports(runner)
    if old not in live and old not in configured:
        return True
    if old in live:
        rows=[row for port,row in tcp_listener_rows(runner.run(["ss","-H","-ltnp"]).stdout) if port==old]
        owners=[set(re.findall(r'\("([^"]+)",pid=',row)) for row in rows]
        if not owners or any(not owner or not owner <= {"sshd","sshd-session","systemd"} for owner in owners) or len(rows)<1:
            print("  Old port owner is unknown or not OpenSSH. No service will be stopped.")
            return False
        if any("systemd" in owner for owner in owners):
            listen=runner.capture(["systemctl","show","-p","Listen","--value","ssh.socket"])
            if not ssh_socket_active(runner) or not re.search(r"(?:^|\s)(?:\S+:)?"+re.escape(old)+r"\s+\(Stream\)",listen):
                print("  systemd socket ownership is not confirmed; no service will be stopped.")
                return False
    if old in configured:
        ssh_activation_mode(runner)
        # Only exact Port directives in standard files; arbitrary includes,
        # ListenAddress and Match policies require manual review.
        edits=[]
        for path in [SSH_CONFIG_MAIN,*sorted(SSH_CONFIG_DROPIN_DIR.glob("*.conf"))]:
            if not path.is_file() or path.is_symlink(): continue
            original=path.read_text()
            updated=re.sub(r"(?mi)^(\s*)Port[ \t]+"+re.escape(old)+r"[ \t]*(?:#.*)?$",r"\1# VPS Hardening: retired Port "+old,original)
            if updated!=original: edits.append((path,updated))
        if not edits:
            print("  Old effective port is set outside recognized Port directives; review SSH configuration.")
            return False
        ssh_marker("ssh-config.changed")
        for path,updated in edits: atomic_write(path,updated)
        cfg,_=verified_ssh_ports(runner)
        if old in cfg or active not in cfg or not sshd_test(runner):
            raise HardeningError("SSH retirement configuration verification failed")
    if old in live or old in configured:
        current_config,_=verified_ssh_ports(runner)
        activate_ssh_configuration(runner,current_config)
    for _ in range(10):
        cfg,live=verified_ssh_ports(runner)
        if old not in cfg and old not in live and active in cfg and active in live:
            return True
        time.sleep(1)
    raise HardeningError("Old OpenSSH listener retirement could not be verified")


def retire_ssh_port(runner, info, active, old):
    log().section("SSH port retirement — explicit confirmation")
    old=str(int(old)); active=str(int(active))
    if old==active:
        return outcome("skipped / active SSH port protected","SKIPPED"),None
    configured,live=verified_ssh_ports(runner)
    if active not in configured or active not in live:
        raise HardeningError("Alternative configured and listening SSH port not verified")
    print(f"  Keep TCP/{active}     |     Retire TCP/{old}")
    print("  Changes: retire recognized OpenSSH listener; deny new inbound connections on old port.")
    print("  Other listeners are not killed. Existing cloud rules and established sessions are not removed.")
    if not prompt_yes_no(f"CLOSE TCP/{old} and keep TCP/{active}? This blocks new inbound access to the old port.",default=False):
        return outcome("skipped / retirement declined","SKIPPED"),None
    if not fresh_admin_login(active,"Before changing access"):
        raise HardeningError("Alternative administrative access not independently confirmed")
    kind=firewall_kind(runner,info)
    local_closed=repair_old_ssh_listener(runner,old,active)
    print(f"  [{'VERIFIED' if local_closed else 'REVIEW'}] TCP/{old} local SSH configuration/listener: {'absent' if local_closed else 'unresolved'}")
    if not local_closed and not prompt_yes_no(f"TCP/{old} still has an unresolved listener. Apply a host firewall block only?",default=False):
        return outcome("skipped / unresolved listener","SKIPPED"),None
    checks=[evidence("Old TCP listener",f"TCP/{old} absent from effective SSH config and local listeners" if local_closed else "Unresolved listener retained; no process killed","VERIFIED" if local_closed else "REVIEW")]
    if kind=="iptables":
        for binary in ("iptables","ip6tables"):
            checks.append(raw_input_rule(runner,binary,old,"tcp",None,deny=True))
    elif kind=="ufw":
        checks.extend(ufw_family_rule(runner,old,"tcp",None,deny=True))
    else:
        checks.append(evidence("Host firewall","Unsupported/custom or absent backend; no automatic firewall change","REVIEW"))
    for check in checks[1:]:
        print(f"  [{check['status']}] {check['control']}: {check['detail']}")
    if not fresh_admin_login(active,"After changing access"):
        raise HardeningError("New administrative connection failed after retirement")
    observed=external_port_observation(old,active)
    checks.append(evidence("Independent TCP test",observed,"OPERATOR" if observed.startswith("old unreachable") else "REVIEW"))
    checks.append(evidence("Cloud ingress","Remove stale cloud-side TCP rule yourself; this script never changes cloud APIs","MANUAL"))
    verified=local_closed and all(c["status"]!="REVIEW" for c in checks) and observed.startswith("old unreachable")
    state="VERIFIED" if verified else "REVIEW"
    status="old listener and host block verified from tested client" if verified else "retirement checked; review unresolved controls"
    return outcome(status,state,*checks),{"old_port":old,"new_port":active,"local_closed":local_closed,"host_cleanup":status,"external_observation":observed,"cloud":"manual review"}


def firewall_editor(runner, info, active, kind):
    log().section("Firewall rule editor")
    print(f"  Backend: {kind.upper()}  |  Protected SSH: TCP/{active}")
    print("  Adds narrowly scoped inbound rules. Existing rules, provider networking and defaults are retained.")
    print("  Adding a scoped allow does NOT remove existing broader allows. Cloud ingress is separate.")
    checks=[]
    while True:
        print("\n  [1] Show current rules             [2] Allow custom TCP/UDP port")
        print("  [3] Allow HTTP/HTTPS (web)         [0] Finish and verify")
        choice=selection_prompt("Firewall action",("0","1","2","3"),"0")
        if choice=="0": break
        if choice=="1":
            command=["ufw","status","numbered"] if kind=="ufw" else ["iptables","-S","INPUT"]
            print(runner.run(command).stdout)
            if kind=="iptables" and runner.exists("ip6tables"):
                print("  IPv6 INPUT:");print(runner.run(["ip6tables","-S","INPUT"]).stdout)
            continue
        if choice=="2":
            port=prompt_input("Port to allow",validate=lambda v:v.isdigit() and 1<=int(v)<=65535)
            ports=[str(int(port))]
            proto=selection_prompt("Protocol (tcp/udp)",("tcp","udp"),"tcp")
        else:
            ports=["80","443"];proto="tcp"
        retired=read_ssh_migration().get("old_port")
        if proto=="tcp" and any(port in {"22",retired} and port!=active for port in ports):
            print("  Refusing to reopen a previous/deprecated SSH port in this editor.")
            continue
        source=str(ipaddress.ip_network(prompt_input("Source CIDR (e.g. 203.0.113.10/32, 0.0.0.0/0 for public IPv4)",validate=valid_cidr),strict=False))
        if not prompt_yes_no(f"ALLOW {proto.upper()}/{' & '.join(ports)} from {source} without overriding earlier protective rules?",default=False):
            continue
        for port in ports:
            if kind=="ufw":
                checks.extend(ufw_family_rule(runner,port,proto,source))
            else:
                binary="ip6tables" if ipaddress.ip_network(source).version==6 else "iptables"
                checks.append(raw_input_rule(runner,binary,port,proto,source))
            print(f"  [{checks[-1]['status']}] {checks[-1]['detail']}")
        print_cloud_guidance(info,[(f"{proto}/{port}","requested service") for port in ports])
    if not fresh_admin_login(active,"Firewall final check"):
        raise HardeningError("Firewall access not independently verified")
    checks.append(evidence("SSH access","Independent login confirmed","OPERATOR"))
    checks.append(evidence("Cloud firewall","Provider ingress and other paths remain manual","MANUAL"))
    if len(checks)==2:
        return outcome("existing host rules preserved","PRESERVED",*checks)
    return outcome("selected host rules installed and inspected","REVIEW" if any(c["status"]=="REVIEW" for c in checks) else "VERIFIED",*checks)


def configure_ufw(runner: CommandRunner, opts: RunOptions, info: SystemInfo,
                   ssh_port: str, notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("Host firewall — preserve existing provider and workload rules")
    kind = firewall_kind(runner, info)
    if kind in ("iptables","ufw"):
        print("  Existing firewall detected. Edit it directly; do not enable a second firewall.")
        return firewall_editor(runner,info,ssh_port,kind)
    elif kind == "native-or-custom":
        log().warn_ui("Existing custom firewall detected; no automatic replacement.")
        return outcome("existing custom firewall retained", "REVIEW", evidence("Firewall policy", "Custom rules not modified; inspect effective access", "REVIEW"))
    elif kind == "none-detected" and (info.has_docker or info.has_tailscale or info.has_wireguard):
        log().warn_ui("Container/VPN networking detected; firewall changes require a workload-specific review.")
        return outcome("existing workload networking retained", "REVIEW", evidence("Firewall policy", "Workload-specific policy required; no automatic activation", "REVIEW"))
    elif kind == "none-detected":
        if not prompt_yes_no("Enable a new UFW firewall? Existing inbound services not allowed will be blocked.", default=False):
            return outcome("skipped / UFW activation declined", "SKIPPED")
        # Ensure package is installed before NetworkGuard is armed by the orchestrator.
        if not runner.exists("ufw"):
            raise HardeningError("Install UFW before running the network module")
        source = choose_admin_source()
        runner.run(["ufw", "allow", "from", source, "to", "any", "port", ssh_port, "proto", "tcp"])
        staged_old=getattr(opts,"_ssh_previous_port",None)
        if staged_old and staged_old!=ssh_port:
            print(f"  Retaining staged fallback TCP/{staged_old} for the selected administrative CIDR until retirement.")
            runner.run(["ufw","allow","from",source,"to","any","port",staged_old,"proto","tcp"])
        runner.run(["ufw", "default", "deny", "incoming"])
        runner.run(["ufw", "default", "allow", "outgoing"])
        ipv6 = pathlib.Path("/etc/default/ufw")
        if ipv6.exists():
            config = ipv6.read_text()
            config = re.sub(r"(?m)^IPV6=.*$", "IPV6=yes", config)
            if not re.search(r"(?m)^IPV6=", config):
                config += "\nIPV6=yes\n"
            atomic_write(ipv6, config)
        requested_web=[]
        for port, purpose in [(80, "HTTP"), (443, "HTTPS")]:
            if prompt_yes_no(f"Allow public {purpose} TCP/{port}?", default=False):
                runner.run(["ufw", "allow", f"{port}/tcp"])
                requested_web.append(str(port))
                print_cloud_guidance(info, [(f"tcp/{port}", purpose)])
        runner.run(["ufw", "--force", "enable"])
        report = runner.run(["ufw", "status", "verbose"]).stdout
        if "Status: active" not in report or not re.search(r"Default:\s+deny \(incoming\),\s+allow \(outgoing\)", report):
            raise HardeningError("New UFW active/default policy verification failed")
        # Verify the exact selected source/port for each active family.
        applied_rules=ufw_family_rule(runner,ssh_port,"tcp",source)
        if staged_old and staged_old!=ssh_port:
            applied_rules.extend(ufw_family_rule(runner,staged_old,"tcp",source))
        for port in requested_web:
            applied_rules.extend(ufw_family_rule(runner,port,"tcp",None))
        if not prompt_yes_no(f"Did a fresh SSH login on TCP/{ssh_port} succeed after enabling UFW?", default=False):
            raise HardeningError("Firewall access not independently verified")
        if staged_old and staged_old!=ssh_port and not fresh_admin_login(staged_old,"Verify staged fallback after UFW activation"):
            raise HardeningError("Staged fallback login not independently verified")
        return outcome("UFW activated; default policy and fresh login verified", "REVIEW" if any(c["status"]=="REVIEW" for c in applied_rules) else "VERIFIED",
            evidence("UFW", "Active; incoming deny and outgoing allow observed"), *applied_rules,
            evidence("SSH access", "Fresh login confirmed by operator", "OPERATOR"),
            evidence("Provider ingress and all individual rules", "Manual review still required", "MANUAL"))
    return outcome("no supported firewall verified", "REVIEW")


def valid_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False



def valid_personal_username(name: str) -> bool:
    return bool(re.fullmatch(r"[a-z][a-z0-9_-]{0,30}",name)) and name not in {"root","ubuntu","daemon","nobody","admin","vpsbot"}


def local_account(name: str):
    # Do not modify identities resolved exclusively via LDAP or external NSS.
    if not any(line.split(":",1)[0] == name for line in pathlib.Path("/etc/passwd").read_text().splitlines()):
        return None
    try: return pwd.getpwnam(name)
    except KeyError: return None


def public_key_line(value: str) -> bool:
    parts=value.strip().split()
    allowed={"ssh-ed25519","ssh-rsa","ecdsa-sha2-nistp256","ecdsa-sha2-nistp384","ecdsa-sha2-nistp521","sk-ssh-ed25519@openssh.com","sk-ecdsa-sha2-nistp256@openssh.com"}
    return len(parts)>=2 and parts[0] in allowed and bool(re.fullmatch(r"[A-Za-z0-9+/]+={0,2}",parts[1])) and "\n" not in value and "\r" not in value and len(value)<=16384


def verify_new_admin(runner: CommandRunner, name: str, port: str) -> bool:
    print(f"  On your OWN computer, open a NEW session using your SSH key: ssh -p {port} {name}@<VPS-address>")
    print("  In that new session run: whoami; sudo -k; sudo -v; sudo id -u")
    print("  Check the username is the personal account, sudo asks for its password, and id prints 0. Keep the original session open.")
    return prompt_yes_no("Did the independent SSH login and password-authenticated sudo succeed?",default=False)


def install_new_admin_key(home: pathlib.Path, account, key: str) -> None:
    # Use directory FDs and no-follow opens to avoid writes via user-controlled symlinks.
    dflags=os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    home_fd=os.open(home,dflags)
    try:
        if os.fstat(home_fd).st_uid!=account.pw_uid: raise HardeningError("Unexpected home ownership")
        try: os.mkdir(".ssh",mode=0o700,dir_fd=home_fd)
        except FileExistsError as exc: raise HardeningError("Unexpected .ssh in skeleton; no key overwritten") from exc
        folder_fd=os.open(".ssh",dflags,dir_fd=home_fd)
        try:
            fd=os.open("authorized_keys",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=folder_fd)
            with os.fdopen(fd,"w") as stream:
                stream.write(key+"\n");stream.flush();os.fsync(stream.fileno());os.fchown(stream.fileno(),account.pw_uid,account.pw_gid)
            os.fchown(folder_fd,account.pw_uid,account.pw_gid)
        finally: os.close(folder_fd)
    finally: os.close(home_fd)


def require_key_only_ssh(runner: CommandRunner, user: Optional[str] = None) -> None:
    args=["sshd","-T"]
    if user:
        source=admin_source_cidr() or "127.0.0.1/32"
        addr=str(ipaddress.ip_network(source,strict=False).network_address)
        args += ["-C",f"user={user},host=localhost,addr={addr}"]
    cfg=runner.run(args).stdout
    settings=dict(line.split(None,1) for line in cfg.splitlines() if len(line.split(None,1))==2)
    if settings.get("passwordauthentication")!="no" or settings.get("kbdinteractiveauthentication")!="no" or settings.get("pubkeyauthentication")!="yes":
        raise HardeningError("Key-only SSH was not verified in effective configuration. Review SSH policy first; the tool will not create a remotely password-accessible admin.")


def effective_key_source(runner: CommandRunner, account) -> bool:
    """Only use the standard local authorized_keys file; managed providers / unsupported paths need manual review."""
    address=admin_source_cidr() or "127.0.0.1/32"
    addr=str(ipaddress.ip_network(address,strict=False).network_address)
    cfg=runner.run(["sshd","-T","-C",f"user={account.pw_name},host=localhost,addr={addr}"],check=False)
    if not cfg.ok: return False
    settings=dict(line.split(None,1) for line in cfg.stdout.splitlines() if len(line.split(None,1))==2)
    paths=settings.get("authorizedkeysfile","").split()
    return (settings.get("authorizedkeyscommand")=="none" and settings.get("trustedusercakeys")=="none" and any(p in (".ssh/authorized_keys","%h/.ssh/authorized_keys",str(pathlib.Path(account.pw_dir)/".ssh/authorized_keys")) for p in paths))


def key_fingerprint(runner: CommandRunner, key: str) -> Optional[str]:
    if not public_key_line(key): return None
    with tempfile.TemporaryDirectory() as tmp:
        test=pathlib.Path(tmp)/"key.pub";test.write_text(key+"\n")
        result=runner.run(["ssh-keygen","-l","-E","sha256","-f",str(test)],check=False)
    if not result.ok: return None
    match=re.search(r"SHA256:[A-Za-z0-9+/=]+",result.stdout)
    return match.group(0) if match else None


def local_reusable_keys(runner: CommandRunner, account) -> list[tuple[str,str]]:
    """Read only owner/root-controlled non-symlink public keys; skip option-bearing lines, never strip restrictions."""
    if not effective_key_source(runner,account): return []
    dflags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
    try:
        homefd=os.open(account.pw_dir,dflags)
        try:
            home_stat=os.fstat(homefd)
            if home_stat.st_uid not in (0,account.pw_uid) or home_stat.st_mode&0o022: return []
            sshfd=os.open(".ssh",dflags,dir_fd=homefd)
            try:
                ssh_stat=os.fstat(sshfd)
                if ssh_stat.st_uid not in (0,account.pw_uid) or ssh_stat.st_mode&0o022: return []
                fd=os.open("authorized_keys",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=sshfd)
                with os.fdopen(fd,"r",encoding="utf-8",errors="replace") as stream:
                    fst=os.fstat(stream.fileno())
                    if not stat.S_ISREG(fst.st_mode) or fst.st_uid not in (0,account.pw_uid) or fst.st_mode&0o022 or fst.st_size>65536: return []
                    content=stream.read(65537)
            finally: os.close(sshfd)
        finally: os.close(homefd)
    except OSError: return []
    if len(content)>65536: return []
    candidates=[];seen=set()
    for key in content.splitlines()[:100]:
        # Only plain unrestricted key lines accepted; skip commands/from=, certs and comments.
        fp=key_fingerprint(runner,key.strip())
        if fp and fp not in seen:
            seen.add(fp);candidates.append((key.strip(),fp))
        if len(candidates)>=20: break
    return candidates


def choose_personal_public_key(runner: CommandRunner) -> str:
    source=os.environ.get("SUDO_USER","")
    account=local_account(source) if source else None
    candidates=local_reusable_keys(runner,account) if account and account.pw_uid>=1000 else []
    if candidates:
        print("  Existing local public key(s) detected. Reuse only a key you control; no new generation or private-key copy.")
        for i,(_,fp) in enumerate(candidates,1): print(f"    {i}. {fp}")
        print("    0. Supply a different public key / managed identity")
        choice=selection_prompt("Select an existing trusted public key",tuple(str(i) for i in range(len(candidates)+1)),"1" if len(candidates)==1 else "0")
        if choice!="0": return candidates[int(choice)-1][0]
    print("  Paste ONE PUBLIC SSH key from your workstation (.pub), never the private key.")
    key=hidden_input("Public key (hidden to prevent accidental secret echo): ")
    if not key_fingerprint(runner,key): raise HardeningError("Invalid OpenSSH public key; no account created")
    return key


def create_personal_admin(runner: CommandRunner, port: str) -> ModuleOutcome:
    require_key_only_ssh(runner)
    print("  Create a separate non-root sudo user; the existing account remains unchanged.")
    print("  Set a unique strong LOCAL password for sudo/console. SSH key-only remains unchanged. Never copy a private key into the VPS.")
    name=prompt_input("New personal Linux username",validate=valid_personal_username,validator_msg="Use a lowercase personal name (letters, digits, _ or -); not root or a reserved account.")
    try: existing=pwd.getpwnam(name)
    except KeyError: existing=None
    if existing is not None:
        account=local_account(name)
        if account is None or account.pw_uid<1000 or "sudo" not in runner.run(["id","-nG",name]).stdout.split():
            return ModuleOutcome("review / existing account not verified as local sudo admin; untouched")
        require_key_only_ssh(runner,name)
        keys=local_reusable_keys(runner,account)
        if not keys:
            return ModuleOutcome("review / existing identity/key policy requires manual inspection; untouched")
        print(f"  Existing personal admin and {len(keys)} valid local public key(s) detected; key and password setup skipped.")
        if verify_new_admin(runner,name,port): return outcome("existing administrator retained / operator verified","PRESERVED",
            evidence("Existing account","Local sudo group and eligible public key verified"),
            evidence("Independent login and sudo","Confirmed by operator","OPERATOR"))
        return ModuleOutcome("review / existing administrator access not confirmed; untouched")
    home=pathlib.Path("/home")/name
    if home.exists() or home.is_symlink(): return ModuleOutcome("review / home already exists; refusing to overwrite")
    parent=home.parent
    if parent.is_symlink() or parent.stat().st_uid!=0 or parent.stat().st_mode & 0o022: raise HardeningError("Unsafe /home directory")
    key=choose_personal_public_key(runner)
    if not prompt_yes_no(f"Create new local sudo administrator '{name}'? Existing accounts remain unchanged.",default=False): return ModuleOutcome("skipped / no account created")
    # Account-database changes are not restored by generic file rollback.
    runner.run(["useradd","--create-home","--home-dir",str(home),"--shell","/bin/bash","--user-group","--groups","sudo","--",name])
    account=local_account(name)
    if account is None or account.pw_uid<1000 or pathlib.Path(account.pw_dir)!=home or home.is_symlink() or home.stat().st_uid!=account.pw_uid:
        raise HardeningError("Created account requires manual inspection; existing admin unchanged")
    # Newly created account is not yet usable via a password; refuse unfamiliar skeleton contents.
    require_key_only_ssh(runner,name)
    install_new_admin_key(home,account,key)
    fingerprint=key_fingerprint(runner,key)
    installed=local_reusable_keys(runner,account)
    if not fingerprint or fingerprint not in {fp for _,fp in installed}:
        raise HardeningError("Selected public key installation not verified; original admin retained")
    if "sudo" not in runner.run(["id","-nG",name]).stdout.split():
        raise HardeningError("New local account sudo membership not verified")
    print("  Enter a strong unique password twice in the system passwd prompt. It is not printed, passed as an argument or written to the tool log.")
    runner.run(["passwd",name],capture=False,timeout=300)
    if not verify_new_admin(runner,name,port):
        log().warn_ui("New account created but access not verified; original account retained. Use console to troubleshoot.")
        return outcome("created / independent login pending","REVIEW",evidence("Local account and public key","New account, sudo group and selected fingerprint verified"),evidence("Independent login","Not confirmed; original administrator retained","REVIEW"))
    log().ok("Personal administrator login and sudo confirmed; original account retained.")
    print("  To retire ubuntu: verify the personal admin and run --retire-default-account from that account.")
    return outcome("personal administrator verified by operator","VERIFIED",
                   evidence("Local account","New local non-root account and sudo membership verified"),
                   evidence("Public key","Installed fingerprint verified; private key never copied"),
                   evidence("Password-prompted sudo and fresh key login","Confirmed by operator","OPERATOR"))


def old_account_expiry(name: str) -> str:
    for line in pathlib.Path("/etc/shadow").read_text().splitlines():
        fields=line.split(":")
        if fields[0]==name and len(fields)>=8:
            value=fields[7]
            if not value or value.isdigit(): return value
    raise HardeningError("Local account expiration could not be determined")


def retirement_receipt_path():
    return STATE_DIR_DEFAULT/"ubuntu-retirement.json"


def current_boot_id():
    try:
        return str(uuid.UUID(pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
    except (OSError,ValueError):
        raise HardeningError("Current system boot ID unavailable; cannot verify post-expiry reboot") from None


def read_retirement_receipt():
    path=retirement_receipt_path()
    if not path.exists() and not path.is_symlink():
        return None
    if path.parent.is_symlink() or path.parent.stat().st_uid!=0 or stat.S_IMODE(path.parent.stat().st_mode)!=0o700:
        raise HardeningError("Unsafe retirement checkpoint directory")
    verify_root_config(path)
    if stat.S_IMODE(path.stat().st_mode)!=0o600 or path.stat().st_size>4096:
        raise HardeningError("Unsafe retirement checkpoint file")
    try:
        result=json.loads(path.read_text())
        if not isinstance(result,dict) or type(result["old_uid"]) is not int or type(result["admin_uid"]) is not int or not re.fullmatch(r"[0-9]+",result["expiry"]):
            raise ValueError
        uuid.UUID(result["boot_id"])
        return result
    except (ValueError,TypeError,KeyError,AttributeError):
        raise HardeningError("Retirement checkpoint invalid; inspect privately") from None


def record_retirement_expiry(operator,old,expiry,*,force=False):
    receipt=read_retirement_receipt()
    expected={"old_uid":old.pw_uid,"admin_uid":operator.pw_uid,"expiry":expiry}
    if not force and receipt and all(receipt.get(k)==v for k,v in expected.items()):
        return
    path=retirement_receipt_path()
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if path.parent.is_symlink() or path.parent.stat().st_uid!=0 or stat.S_IMODE(path.parent.stat().st_mode)!=0o700:
        raise HardeningError("Unsafe retirement checkpoint directory")
    atomic_write(path,json.dumps(dict(expected,boot_id=current_boot_id()))+"\n",0o600)


def retirement_reboot_verified(operator,old,expiry):
    receipt=read_retirement_receipt()
    return bool(receipt and receipt["old_uid"]==old.pw_uid and receipt["admin_uid"]==operator.pw_uid and receipt["expiry"]==expiry and receipt["boot_id"]!=current_boot_id())


def retire_ubuntu(runner: CommandRunner, opts: RunOptions, info: SystemInfo, port: str, *, delete: bool=False) -> ModuleOutcome:
    if info.os_id!="ubuntu" or opts.modules!="personalize":
        raise HardeningError("Retirement is supported only for the local ubuntu account on Ubuntu, in a separate --modules personalize run")
    caller=os.environ.get("SUDO_USER","")
    operator=local_account(caller) if caller else None
    old=local_account("ubuntu")
    if not old: return ModuleOutcome("skipped / local ubuntu account not present")
    if not operator or caller in ("root","ubuntu") or operator.pw_uid<1000 or old.pw_uid<1000 or operator.pw_uid==old.pw_uid:
        raise HardeningError("Log in directly as the verified replacement non-root sudo user first; never retire your current account")
    if "sudo" not in runner.run(["id","-nG",caller]).stdout.split(): raise HardeningError("Replacement user must be a local sudo administrator")
    # Require a real configured SSH login path and ensure old user has no processes; never force logouts.
    if "usepam yes" not in runner.run(["sshd","-T"]).stdout.splitlines(): raise HardeningError("PAM account expiration is not verified; review managed SSH identity manually")
    procs=runner.run(["ps","-u","ubuntu","-o","pid="],check=False)
    if procs.returncode not in (0,1) or procs.stdout.strip(): raise HardeningError("ubuntu still has running processes or could not be inspected; close its sessions and review services first")
    require_managed_totp(runner,operator,port)
    if not exclusive_admin_policy(runner,caller,port):
        raise HardeningError("First finalize sole-administrator SSH access via personalization option 4")
    if not mfa_login_check(caller,port,"SSH key PLUS fresh authenticator code"):
        return outcome("skipped / fresh MFA and sudo not confirmed","SKIPPED")
    if not prompt_yes_no("Have you actually logged in as the personal admin on the provider serial console using the local password, and verified sudo?",default=False):
        return outcome("skipped / console recovery independent of ubuntu not verified","SKIPPED")
    expiry=old_account_expiry("ubuntu")
    if not prompt_yes_no("Reviewed cloud-init, scheduled tasks, service accounts, owned files, sudoers and snapshot recovery?",default=False): return ModuleOutcome("skipped / dependency review not confirmed")
    if delete:
        if not expiry or int(expiry)>int(time.time()//86400): raise HardeningError("Expire ubuntu first, verify replacement login and reboot/persistence before removing the account")
        if not retirement_reboot_verified(operator,old,expiry):
            raise HardeningError("No matching expiry checkpoint from an earlier boot; run option 2, reboot with console ready, then verify and run option 3")
        if not prompt_yes_no("A different boot ID is verified. Have you reverified exclusive SSH MFA login, sudo, console access and services after reboot?",default=False):
            return outcome("skipped / post-expiration reboot verification pending","SKIPPED")
        print("  Removal is irreversible without recovery; home and files are retained, but numeric ownership and dependencies need manual review. UID reuse can expose orphaned files.")
        typed=prompt_input("Type REMOVE ubuntu to confirm deletion (no home deletion)")
        if typed!="REMOVE ubuntu": return ModuleOutcome("skipped / deletion not confirmed")
        runner.run(["userdel","ubuntu"])
        if local_account("ubuntu") is not None: raise HardeningError("Default account still exists; verify locally")
        confirmed=mfa_login_check(caller,port,"SSH key PLUS fresh authenticator code")
        return outcome("ubuntu account removed / home retained / cloud-init review" if confirmed else "ubuntu account removed / replacement login pending / use console",
                       "VERIFIED" if confirmed else "REVIEW",
                       evidence("Default account","Local account removed; home not deleted"),
                       evidence("Exclusive SSH policy","Only personal admin allowed; managed key plus TOTP checked before removal"),
                       evidence("Replacement login","Confirmed by operator" if confirmed else "Unconfirmed; use verified console","OPERATOR" if confirmed else "REVIEW"))
    if expiry and int(expiry)<=int(time.time()//86400):
        record_retirement_expiry(operator,old,expiry)
        return outcome("already expired / ubuntu account retained / reboot checkpoint recorded","PRESERVED",
                       evidence("Account expiry","Existing past expiry verified"),
                       evidence("Retirement checkpoint","Expiry and boot ID checkpoint preserved; deletion requires a different boot"))
    if not prompt_yes_no("Expire local ubuntu account now (home retained, no password reset)?",default=False): return ModuleOutcome("skipped / expiry declined")
    backup().register_undo("restore previous ubuntu expiration",lambda:runner.run(["chage","-E",expiry or "-1","ubuntu"]))
    runner.run(["chage","-E","1","ubuntu"])
    if old_account_expiry("ubuntu")!="1": raise HardeningError("Account expiration could not be verified")
    if not mfa_login_check(caller,port,"SSH key PLUS fresh authenticator code"): raise HardeningError("Replacement MFA access was not confirmed after expiration; restoring old expiry")
    record_retirement_expiry(operator,old,"1",force=True)
    print("  ubuntu expired, not deleted. Current boot ID recorded. Verify reboot, services and backup restore before selecting removal in a new run.")
    return outcome("ubuntu account expired / operator verified replacement","VERIFIED",
                   evidence("Default account","Local expiry date read back from account database; files retained"),
                   evidence("Retirement checkpoint","Matching boot ID and expiry captured; deletion requires another boot"),
                   evidence("Replacement administrator","Fresh MFA login and sudo confirmed by operator","OPERATOR"),
                   evidence("Provider provisioning","Verify reboot and cloud-init behavior separately","MANUAL"))


def personalize_vps(runner: CommandRunner, opts: RunOptions, info: SystemInfo, port: str) -> ModuleOutcome:
    if opts.retirement_wizard: return retirement_wizard(runner,opts,info,port)
    log().section("VPS personalization — local administrator accounts")
    print("  1. Create a personal sudo user with SSH public key and local password")
    print("  5. Retire Ubuntu in one guided run (recommended after MFA)")
    print("  Advanced / staged alternatives:")
    print("  2. Advanced: expire ubuntu only (reversible)")
    print("  3. Advanced: remove expired ubuntu after reboot checks")
    print("  4. Finalize personal administrator: permit ONLY this MFA account via SSH")
    print("  0. Back / skip")
    choice=selection_prompt("Personalization choice",("0","1","2","3","4","5"),"0")
    if choice=="5": return retirement_wizard(runner,opts,info,port)
    if choice=="1": return create_personal_admin(runner,port)
    if choice=="4": return finalize_single_admin(runner,opts,info,port)
    if choice in ("2","3"): return retire_ubuntu(runner,opts,info,port,delete=choice=="3")
    return ModuleOutcome("skipped / no account changes")


# ---------------------------------------------------------------------------
# Fail2ban
# ---------------------------------------------------------------------------
#
# Only one of {Fail2ban, CrowdSec} is activated at runtime to avoid
# double-banning and log-processing contention. The module does not install
# Fail2ban if CrowdSec is active and vice versa.
# ---------------------------------------------------------------------------

FAIL2BAN_DEFAULTS = pathlib.Path("/etc/fail2ban/jail.d/00-vps-hardening.local")
FAIL2BAN_SSHD = pathlib.Path("/etc/fail2ban/jail.d/10-vps-sshd.local")


def fail2ban_active(runner: CommandRunner) -> bool:
    return runner.capture(["systemctl", "is-active", "fail2ban"]) == "active"


def crowdsec_active(runner: CommandRunner) -> bool:
    return runner.capture(["systemctl", "is-active", "crowdsec"]) == "active"


def install_fail2ban(runner: CommandRunner) -> None:
    if runner.exists("fail2ban-client"):
        log().info_ui("Fail2ban already installed.")
        return
    log().step("Installing fail2ban")
    runner.run(["apt-get", "update", "-qq"], check=False)
    runner.run([
        "apt-get", "install", "-y", "-qq",
        "-o", "Dpkg::Options::=--force-confdef",
        "-o", "Dpkg::Options::=--force-confold",
        "fail2ban",
    ])


def write_fail2ban_configs(runner: CommandRunner, ssh_port: str) -> bool:
    if not ssh_port.isdigit():
        raise HardeningError("Invalid SSH port")
    for path in (FAIL2BAN_DEFAULTS, FAIL2BAN_SSHD):
        if path.exists() and "VPS Hardening v4" not in path.read_text():
            raise HardeningError("Existing non-managed Fail2ban drop-in preserved")
    # Retire the v4.1 global defaults only if clearly script-owned.
    changed = False
    if FAIL2BAN_DEFAULTS.exists():
        backup().backup_file(FAIL2BAN_DEFAULTS)
        FAIL2BAN_DEFAULTS.unlink()
        changed = True
    ssh = f"""# VPS Hardening v4.2 — SSH jail
[sshd]
enabled = true
port = {ssh_port}
backend = systemd
filter = sshd
maxretry = 4
findtime = 10m
bantime = 1h
"""
    return atomic_write(FAIL2BAN_SSHD, ssh, 0o644) or changed


def verify_fail2ban_runtime(runner: CommandRunner, ssh_port: str) -> list[dict]:
    checks=[evidence("SSH jail","Service active and sshd jail responds")]
    for key,expected in (("maxretry","4"),("findtime","600"),("bantime","3600")):
        actual=runner.capture(["fail2ban-client","get","sshd",key])
        checks.append(evidence("Fail2ban "+key,f"Expected {expected}; effective value "+("matches" if actual==expected else "unverified or differs"),
                               "VERIFIED" if actual==expected else "REVIEW"))
    actions=runner.run(["fail2ban-client","get","sshd","actions"],check=False)
    found=False
    if actions.ok:
        for action in re.findall(r"[A-Za-z0-9_.-]+",actions.stdout.split(":",1)[-1])[:30]:
            # Only interrogate actual action identifiers; never execute an action.
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",action): continue
            port=runner.run(["fail2ban-client","get","sshd","action",action,"port"],check=False)
            if port.ok and ssh_port in re.split(r"[,\s]+",port.stdout.strip()):
                found=True
    checks.append(evidence("Fail2ban action port",f"TCP/{ssh_port} appears in an effective action's port property" if found else "Action port not verified (backend may be all-ports); review separately","VERIFIED" if found else "REVIEW"))
    return checks


def setup_fail2ban(runner: CommandRunner, opts: RunOptions, info: SystemInfo,
                   ssh_port: str, notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("Fail2ban")
    if crowdsec_active(runner):
        log().warn_ui("CrowdSec already active; no overlapping bans added.")
        return ModuleOutcome("skipped / active CrowdSec retained")
    was_active = fail2ban_active(runner)
    if was_active and not FAIL2BAN_SSHD.exists():
        log().info_ui("Existing administrator-managed Fail2ban retained; review jail port manually.")
        jail=runner.run(["fail2ban-client","status","sshd"],check=False)
        return outcome("existing administrator-managed Fail2ban retained", "PRESERVED" if jail.ok else "REVIEW",
                       evidence("Existing SSH jail","Responds; effective config retained" if jail.ok else "No responding jail verified","VERIFIED" if jail.ok else "REVIEW"))
    install_fail2ban(runner)
    backup().register_undo("restore Fail2ban service runtime",
        lambda: runner.run(["systemctl", "restart" if was_active else "stop", "fail2ban"]))
    changed = write_fail2ban_configs(runner, ssh_port)
    runner.run(["fail2ban-client", "-t"])
    runner.run(["systemctl", "enable", "fail2ban"])
    if changed or not was_active:
        runner.run(["systemctl", "restart", "fail2ban"])
    for _ in range(10):
        if runner.run(["fail2ban-client", "status", "sshd"], check=False).ok and runner.capture(["systemctl","is-active","fail2ban"]) == "active":
            checks=verify_fail2ban_runtime(runner,ssh_port)
            checks.insert(0,evidence("Fail2ban configuration","fail2ban-client -t succeeded"))
            if runner.capture(["systemctl","is-enabled","fail2ban"])!="enabled":
                checks.append(evidence("Fail2ban persistence","Service enablement not verified","REVIEW"))
            return outcome("SSH jail running; actual ban enforcement requires lab test",
                           "VERIFIED" if all(c["status"]=="VERIFIED" for c in checks) else "REVIEW",*checks)
        time.sleep(1)
    raise HardeningError("Fail2ban SSH jail failed verification")


# ---------------------------------------------------------------------------
# CrowdSec
# ---------------------------------------------------------------------------
#
# Collaborative, behaviour-based intrusion prevention. Preferred over
# Fail2ban. If Fail2ban is already active, CrowdSec is still installed
# (they can coexist technically) but we warn and recommend disabling one.
# ---------------------------------------------------------------------------

CROWDSEC_REPO_SCRIPT = "https://packagecloud.io/install/repositories/crowdsec/crowdsec/script.deb.sh"


def install_crowdsec(runner: CommandRunner) -> None:
    if runner.exists("cscli"):
        return
    runner.run(["apt-get", "update", "-qq"])
    if not runner.run(["apt-cache", "show", "crowdsec"], check=False).ok:
        raise HardeningError("CrowdSec is not in configured trusted APT sources. Add a verified signed repository manually.")
    # Never execute a downloaded repository bootstrap script as root.
    runner.run(["apt-get", "install", "-y", "crowdsec"])
    bouncer = "crowdsec-firewall-bouncer-iptables"
    if runner.run(["apt-cache", "show", bouncer], check=False).ok:
        runner.run(["apt-get", "install", "-y", bouncer])
    else:
        log().warn_ui("Firewall bouncer unavailable; detection alone does not block traffic.")


def configure_crowdsec(runner: CommandRunner, ssh_port: str) -> None:
    log().step("Installing SSH collection")
    runner.run(["cscli", "collections", "install", "crowdsecurity/sshd"])

    runner.run(["crowdsec","-t"])

    # Ensure the sshd log is parsed. On Debian/Ubuntu with journald, crowdsec
    # uses the journald datasource automatically.
    runner.run(["systemctl", "enable", "crowdsec"])
    runner.run(["systemctl", "restart", "crowdsec"])
    runner.run(["systemctl", "enable", "crowdsec-firewall-bouncer"], check=False)
    runner.run(["systemctl", "restart", "crowdsec-firewall-bouncer"], check=False)


def crowdsec_status(runner: CommandRunner) -> None:
    log().subsection("CrowdSec status")
    out = runner.capture(["cscli", "metrics"])
    for line in out.splitlines()[:25]:
        print(c(f"      {line}", Colour.DIM))
    decisions = runner.capture(["cscli", "decisions", "list"])
    log().info_ui("Active decisions:")
    for line in decisions.splitlines()[:15]:
        print(c(f"      {line}", Colour.DIM))


def setup_crowdsec(runner: CommandRunner, opts: RunOptions, info: SystemInfo,
                   ssh_port: str, notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("Module 06b — CrowdSec")

    if fail2ban_active(runner):
        log().warn_ui("Fail2ban is active; overlapping engines will not be configured.")
        return ModuleOutcome("skipped / active Fail2ban retained")

    already=crowdsec_active(runner)
    if not already:
        install_crowdsec(runner)
        configure_crowdsec(runner, ssh_port)
        time.sleep(2)

    if crowdsec_active(runner):
        log().ok("CrowdSec is active.")
    else:
        raise HardeningError("CrowdSec failed to start; inspect journalctl -u crowdsec")

    collections=runner.run(["cscli","collections","list"],check=False)
    installed=collections.ok and any("crowdsecurity/sshd" in line and re.search(r"enabled|installed",line,re.I) and not re.search(r"disabled|not installed",line,re.I) for line in collections.stdout.splitlines())
    api=runner.run(["cscli","lapi","status"],check=False).ok
    bouncer=runner.capture(["systemctl","is-active","crowdsec-firewall-bouncer"])=="active"
    checks=[evidence("CrowdSec detection","Service active"),evidence("Local API","Responds" if api else "Unavailable","VERIFIED" if api else "REVIEW"),
            evidence("SSH collection","Enabled/installed observed" if installed else "Not verified","VERIFIED" if installed else "REVIEW"),
            evidence("Firewall bouncer","Active" if bouncer else "Not verified","VERIFIED" if bouncer else "REVIEW")]
    return outcome("CrowdSec inspected; actual block enforcement requires lab test",
        ("PRESERVED" if already else "VERIFIED") if api and installed and bouncer else "REVIEW",*checks)


# Dispatcher used by the main flow

# ---------------------------------------------------------------------------
# Kernel sysctl hardening
# ---------------------------------------------------------------------------
#
# Writes a single drop-in file and calls `sysctl --system`. Idempotent by
# construction. Providers that require IP forwarding (some Oracle setups,
# users running Docker or WireGuard) have forwarding left alone.
# ---------------------------------------------------------------------------


def harden_kernel_sysctl(runner: CommandRunner, opts: RunOptions,
                         info: SystemInfo, notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("Kernel hardening — portable baseline")
    # Leave cloud/VPN routing, IPv6 router advertisements, timestamps and
    # existing forwarding policy untouched. Never enable irreversible BPF lock.
    settings = {"kernel.randomize_va_space": "2", "kernel.dmesg_restrict": "1",
                "kernel.kptr_restrict": "2", "fs.protected_hardlinks": "1",
                "fs.protected_symlinks": "1", "net.ipv4.tcp_syncookies": "1",
                "net.ipv4.conf.all.accept_redirects": "0",
                "net.ipv4.conf.default.accept_redirects": "0",
                "net.ipv4.conf.all.accept_source_route": "0",
                "net.ipv4.conf.default.accept_source_route": "0"}
    if runner.exists("sysctl"):
        supported = {}
        previous = {}
        for key, value in settings.items():
            old = runner.capture(["sysctl", "-n", key])
            if old:
                supported[key] = value
                previous[key] = old
            else:
                log().warn_ui(f"Unsupported/unreadable sysctl: {key}")
        if not supported:
            raise HardeningError("No supported sysctl settings")
        backup().register_undo("restore prior live sysctl values",
            lambda: [runner.run(["sysctl", "-w", f"{key}={value}"]) for key, value in previous.items()])
        # A separate managed file avoids deleting legacy/custom policy.
        path = pathlib.Path("/etc/sysctl.d/99-vps-hardening-v42.conf")
        atomic_write(path, "# VPS Hardening v4.2 — portable baseline\n" +
                     "".join(f"{k} = {v}\n" for k, v in supported.items()), 0o644)
        runner.run(["sysctl", "-p", str(path)])
        for key, value in supported.items():
            if runner.capture(["sysctl", "-n", key]) != value:
                raise HardeningError(f"sysctl verification failed: {key}")
        checks = [evidence(key, f"Live value = {value}; managed persistent drop-in written") for key,value in supported.items()]
        checks.extend(evidence(key, "Unsupported or unreadable; not changed", "REVIEW") for key in settings if key not in supported)
        log().ok(f"{len(supported)} supported values verified")
        return outcome(f"{len(supported)}/{len(settings)} kernel settings verified",
                       "VERIFIED" if len(supported)==len(settings) else "REVIEW", *checks)
    else:
        raise HardeningError("sysctl is unavailable")


# ---------------------------------------------------------------------------
# Kernel live patching
# ---------------------------------------------------------------------------
#
# Ubuntu Livepatch requires:
#   * Ubuntu (any LTS)
#   * A free or paid Ubuntu One / Pro token
#   * snapd installed
#
# We do NOT enable silently. Instead, we detect and offer, with a clear
# explanation that a token is required.
# ---------------------------------------------------------------------------


def setup_livepatch(runner: CommandRunner, opts: RunOptions, info: SystemInfo, notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("Kernel Livepatch")
    if info.os_id != "ubuntu":
        return outcome("Ubuntu Livepatch is not applicable to this distribution","SKIPPED")
    log().info_ui("Ubuntu Pro/Livepatch is opt-in. Use the official Ubuntu Pro client and attach your subscription interactively outside this script; never enter subscription tokens here.")
    print("https://ubuntu.com/security/livepatch")
    return outcome("manual / Ubuntu Pro activation not performed","MANUAL")


# ---------------------------------------------------------------------------
# AppArmor
# ---------------------------------------------------------------------------
#
# Install user-space tools and enforce profiles that already exist. We
# explicitly avoid aa-genprof (which is interactive and can break services
# on first run). Enforcement is limited to profiles already shipped by the
# distro.
# ---------------------------------------------------------------------------

def apparmor_kernel_available() -> bool:
    return pathlib.Path("/sys/kernel/security/apparmor").is_dir()


def setup_apparmor(runner: CommandRunner, opts: RunOptions, info: SystemInfo, notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("AppArmor")
    if not apparmor_kernel_available():
        return outcome("kernel AppArmor unavailable; no boot parameters changed", "REVIEW",
                       evidence("Kernel AppArmor", "Unavailable; review provider image", "REVIEW"))
    changed = False
    if not runner.exists("aa-status"):
        if not prompt_yes_no("Install AppArmor userspace tools from distro packages?", default=False):
            return outcome("skipped / AppArmor tools not installed", "SKIPPED")
        runner.run(["apt-get","update","-qq"])
        runner.run(["apt-get","install","-y","apparmor","apparmor-utils"])
        changed = True
    if not runner.exists("aa-status"):
        raise HardeningError("AppArmor tools not installed")
    if runner.capture(["systemctl","is-active","apparmor"]) != "active":
        if prompt_yes_no("Enable existing distro AppArmor profiles? Applications may be affected.", default=False):
            runner.run(["systemctl","enable","--now","apparmor"])
            if runner.capture(["systemctl","is-active","apparmor"]) != "active":
                raise HardeningError("AppArmor service not active after activation")
            changed = True
        else:
            return outcome("skipped / AppArmor service activation declined", "SKIPPED")
    status = runner.run(["aa-status"], check=False)
    enforce = re.search(r"(?m)^\s*(\d+) profiles? (?:are|is) in enforce mode\.", status.stdout)
    loaded = re.search(r"(?m)^\s*(\d+) profiles? (?:are|is) loaded\.", status.stdout)
    if not status.ok or not enforce or not loaded or int(enforce.group(1)) == 0:
        return outcome("AppArmor service active; enforced profiles not verified", "REVIEW",
                       evidence("AppArmor service","Active"), evidence("Enforcement","No positive enforced profile count verified","REVIEW"))
    enabled=runner.capture(["systemctl","is-enabled","apparmor"])=="enabled"
    return outcome(f"AppArmor: {enforce.group(1)} enforced / {loaded.group(1)} loaded profiles",
                   ("VERIFIED" if changed else "PRESERVED") if enabled else "REVIEW",
                   evidence("AppArmor service","Active"), evidence("Loaded policy",f"{loaded.group(1)} loaded; {enforce.group(1)} enforcing; no blanket profile changes"),
                   evidence("Boot persistence","Unit enabled" if enabled else "Enablement not verified","VERIFIED" if enabled else "REVIEW"))


def _dpkg_installed(runner: CommandRunner, pkg: str) -> bool:
    res = runner.run(["dpkg", "-s", pkg], check=False)
    return res.returncode == 0


# ---------------------------------------------------------------------------
# WireGuard
# ---------------------------------------------------------------------------
#
# Adds a WireGuard interface, generates server + client keys, writes config,
# and optionally binds SSH to the WireGuard interface only. Public SSH is
# kept open as a fallback and the user is explicitly told how to close it.
#
# Safety: public SSH is NEVER closed by this module. The user must do that
# manually after verifying the VPN works from a second device.
# ---------------------------------------------------------------------------

# WireGuard IPv4 internet gateway. One firewall owner: existing raw
# iptables-persistent. Never save the entire runtime ruleset or flush tables.
WG_DIR = pathlib.Path("/etc/wireguard")
WG_FORWARD_FILE = pathlib.Path("/etc/sysctl.d/99-vps-wireguard-forward.conf")
WG_PRIVATE_RANGES = tuple(ipaddress.ip_network(x) for x in
                          ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
WG_CHAINS = (("filter", "INPUT"), ("filter", "FORWARD"), ("nat", "POSTROUTING"))


def wg_name(value):
    return isinstance(value, str) and re.fullmatch(r"wg[0-9]{1,13}", value) is not None


def wg_public_key(value):
    # WireGuard 32-byte base64 key; reject zero or noncanonical encodings.
    import base64
    try:
        decoded = base64.b64decode(value, validate=True)
        return len(decoded) == 32 and any(decoded) and base64.b64encode(decoded).decode() == value
    except (ValueError, TypeError):
        return False


def wg_config_values(iface, address, port, egress):
    try:
        addr = ipaddress.IPv4Interface(address)
        net = addr.network
        if (not wg_name(iface) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", egress)
                or egress == iface or not 1 <= int(port) <= 65535
                or not 16 <= net.prefixlen <= 30
                or not any(net.subnet_of(private) for private in WG_PRIVATE_RANGES)
                or addr.ip in (net.network_address, net.broadcast_address)):
            raise ValueError()
    except (ValueError, TypeError):
        raise HardeningError("Use one RFC1918 IPv4 subnet (/16-/30), a valid UDP port and a distinct egress interface")
    return {"iface":iface,"subnet":str(net),"server_ip":str(addr.ip),
            "prefixlen":net.prefixlen,"port":int(port),"phys_iface":egress}


def wg_default_interface(runner):
    result = runner.run(["ip","-j","-4","route","show","default"])
    try:
        routes = json.loads(result.stdout)
        if len(routes) == 1 and not routes[0].get("nexthops"):
            dev = routes[0]["dev"]
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",dev) and not wg_name(dev):
                return dev
    except (ValueError, KeyError, TypeError):
        pass
    raise HardeningError("A single ordinary IPv4 default route is required; review custom routing manually")


def wg_check_overlap(runner,cfg,existing=False):
    net=ipaddress.ip_network(cfg["subnet"])
    try:
        routes=json.loads(runner.run(["ip","-j","-4","route","show","table","main"]).stdout)
        for route in routes:
            if route.get("dst") in (None,"default"): continue
            other=ipaddress.IPv4Network(route["dst"],strict=False)
            if other.overlaps(net) and not (existing and route.get("dev")==cfg["iface"] and other==net):
                raise HardeningError("VPN subnet overlaps an existing IPv4 route; stop and review")
    except (ValueError, KeyError, TypeError):
        raise HardeningError("IPv4 route overlap could not be checked")


def wg_root_file(path, private=False):
    if path.is_symlink() or not path.is_file():
        raise HardeningError("Expected a regular, non-symlinked configuration file")
    st=path.stat()
    if st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o022 or (private and stat.S_IMODE(st.st_mode) not in (0o400,0o600)):
        raise HardeningError("Configuration ownership or permissions are unsafe; review manually")
    if path.parent.is_symlink() or path.parent.stat().st_uid!=0 or path.parent.stat().st_mode&(0o077 if private else 0o022):
        raise HardeningError("Configuration parent is not securely root controlled")
    return path.read_text()


def wg_legacy_hooks(cfg):
    net,dev=cfg["subnet"],cfg["phys_iface"]
    def hook(op):
        return (f"iptables {op} FORWARD -i %i -j ACCEPT; "
                f"iptables {op} FORWARD -o %i -j ACCEPT; "
                f"iptables -t nat {op} POSTROUTING -s {net} -o {dev} -j MASQUERADE")
    return {"PostUp":hook("-A"),"PostDown":hook("-D")}


def wg_parse_config(text,iface,egress):
    """Only simple script-generated servers. Never execute hooks from a file."""
    if not any(line.startswith(("# VPS Hardening v4.2"," # VPS Hardening v4.2","# VPS Guard managed WireGuard")) for line in text.splitlines()[:3]):
        raise HardeningError("Unrecognized WireGuard configuration; preserve it and review manually")
    interface=None; peers=[]; section=None
    for raw in text.splitlines():
        line=raw.split("#",1)[0].strip()
        if not line: continue
        if line=="[Interface]" and interface is None and not peers:
            interface={}; section=interface; continue
        if line=="[Peer]" and interface is not None:
            section={}; peers.append(section); continue
        if section is None or "=" not in line:
            raise HardeningError("Unsupported WireGuard configuration syntax")
        key,value=map(str.strip,line.split("=",1))
        if key in section or not value:
            raise HardeningError("Duplicate or empty WireGuard setting; no automatic edit")
        section[key]=value
    if interface is None or not {"Address","ListenPort","PrivateKey"}<=interface.keys():
        raise HardeningError("Missing required WireGuard interface settings")
    if interface.keys()-{"Address","ListenPort","PrivateKey","MTU","PostUp","PostDown"}:
        raise HardeningError("Custom WireGuard interface directives; no automatic edit")
    cfg=wg_config_values(iface,interface["Address"],interface["ListenPort"],egress)
    if not wg_public_key(interface["PrivateKey"]):
        raise HardeningError("Invalid WireGuard server key; no automatic replacement")
    hooks={key:interface[key] for key in ("PostUp","PostDown") if key in interface}
    if hooks and hooks!=wg_legacy_hooks(cfg):
        raise HardeningError("Custom or incomplete WireGuard hooks; no automatic edit")
    net=ipaddress.ip_network(cfg["subnet"]); allocated={}
    for peer in peers:
        if peer.keys()!={"PublicKey","AllowedIPs"} or not wg_public_key(peer["PublicKey"]):
            raise HardeningError("Custom peer settings or invalid key; review manually")
        try:
            address=ipaddress.IPv4Network(peer["AllowedIPs"])
            if (address.prefixlen!=32 or address.network_address not in net
                    or address.network_address in (net.network_address,net.broadcast_address,ipaddress.ip_address(cfg["server_ip"]))
                    or str(address) in allocated.values() or peer["PublicKey"] in allocated):
                raise ValueError()
        except ValueError:
            raise HardeningError("Peer tunnel addresses must be unique client /32 addresses in the VPN subnet")
        allocated[peer["PublicKey"]]=str(address)
    cfg["peers"]=allocated
    cfg["legacy_hooks"]=bool(hooks)
    cfg["private_key"]=interface["PrivateKey"]
    return cfg


def wg_live_peers(runner,iface):
    result=runner.run(["wg","show",iface,"allowed-ips"])
    peers={}
    for line in result.stdout.splitlines():
        fields=line.split()
        if len(fields)!=2 or not wg_public_key(fields[0]) or fields[0] in peers:
            raise HardeningError("Runtime peer routes are ambiguous; no automatic edit")
        try: peers[fields[0]]=str(ipaddress.IPv4Network(fields[1]))
        except ValueError: raise HardeningError("Runtime peer route is unsupported")
    return peers


def wg_verify_runtime(runner,cfg):
    iface=cfg["iface"]
    if (runner.capture(["systemctl","is-active","wg-quick@"+iface])!="active"
            or runner.capture(["wg","show","interfaces"]).split()!=[iface]
            or runner.capture(["wg","show",iface,"listen-port"])!=str(cfg["port"])
            or wg_live_peers(runner,iface)!=cfg["peers"]):
        raise HardeningError("Saved and live WireGuard interface, port or peers differ; reconcile manually before editing")
    public=runner.capture(["wg","pubkey"],input_text=cfg["private_key"]+"\n")
    if not wg_public_key(public) or public!=runner.capture(["wg","show",iface,"public-key"]):
        raise HardeningError("Saved and live server keys differ; no automatic overwrite")
    try:
        addresses=json.loads(runner.run(["ip","-j","-4","addr","show","dev",iface]).stdout)
        observed=[f"{entry['local']}/{entry['prefixlen']}" for row in addresses for entry in row["addr_info"] if entry["family"]=="inet"]
        if observed!=[f"{cfg['server_ip']}/{cfg['prefixlen']}"]: raise ValueError()
    except (ValueError,KeyError,TypeError):
        raise HardeningError("Saved and live tunnel addresses differ; no automatic edit")
    if cfg["port"] not in wg_udp_ports(runner):
        raise HardeningError("WireGuard UDP socket was not observed")
    return public


def wg_rule_key(line):
    # Canonicalize implicit UDP match and conntrack state order emitted by -S.
    args=shlex.split(line)
    normalized=[]; pos=0
    while pos<len(args):
        if args[pos:pos+2]==["-m","udp"] and "-p" in args and args[args.index("-p")+1]=="udp":
            pos+=2; continue
        if args[pos]=="--ctstate" and pos+1<len(args):
            normalized.extend(("--ctstate",",".join(sorted(args[pos+1].split(",")))))
            pos+=2; continue
        normalized.append(args[pos]); pos+=1
    return tuple(normalized)


def wg_rule_spec(cfg,chain,obsolete=None):
    iface,dev,net,port=cfg["iface"],cfg["phys_iface"],cfg["subnet"],cfg["port"]
    if chain=="INPUT":
        desired=[f"-A INPUT -p udp -m udp --dport {port} -j ACCEPT"]
        legacy=[f"-A INPUT -p udp -m udp --dport {obsolete} -j ACCEPT"] if obsolete else []
    elif chain=="FORWARD":
        desired=[f"-A FORWARD -s {net} ! -d 169.254.0.0/16 -i {iface} -o {dev} -m conntrack --ctstate NEW,RELATED,ESTABLISHED -j ACCEPT",
                 f"-A FORWARD -d {net} -i {dev} -o {iface} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"]
        legacy=[f"-A FORWARD -i {iface} -j ACCEPT",f"-A FORWARD -o {iface} -j ACCEPT"]
    elif chain=="POSTROUTING":
        desired=[f"-A POSTROUTING -s {net} -o {dev} -j MASQUERADE"]; legacy=[]
    else: raise HardeningError("Unsupported firewall chain")
    return desired,{wg_rule_key(row) for row in desired+legacy}


def wg_terminal(line,chain):
    return bool(re.fullmatch(r"-A "+chain+r" -j (?:DROP|REJECT)(?: --reject-with [a-z0-9-]+)?",line))


def wg_chain_plan(cfg,chain,lines,policy,obsolete=None):
    desired,owned=wg_rule_spec(cfg,chain,obsolete)
    retained=[line for line in lines if wg_rule_key(line) not in owned]
    # A custom routed policy could contain isolation, forwarding or NAT
    # exceptions. Do not bypass it with an automatically inserted allow.
    if chain=="FORWARD" and (any(not wg_terminal(line,chain) for line in retained)
            or not (policy=="DROP" or any(wg_terminal(line,chain) for line in retained))):
        raise HardeningError("Custom or unrestricted FORWARD policy; manual VPN firewall review required")
    if chain=="POSTROUTING" and retained:
        raise HardeningError("Custom POSTROUTING rules; automatic VPN NAT would be ambiguous")
    if chain=="INPUT" and not (policy=="DROP" or any(wg_terminal(line,chain) for line in retained)):
        raise HardeningError("No supported default-deny INPUT policy found")
    if chain=="INPUT":
        first_deny=next((i for i,line in enumerate(lines) if wg_terminal(line,chain)),len(lines))
        matched=[i for i,line in enumerate(lines) if wg_rule_key(line) in owned]
        if len(matched)==1 and matched[0]<first_deny and wg_rule_key(lines[matched[0]])==wg_rule_key(desired[0]):
            return list(lines),owned
    index=next((i for i,line in enumerate(retained) if wg_terminal(line,chain)),len(retained))
    return retained[:index]+desired+retained[index:],owned


def wg_rule_equal(left,right):
    return [wg_rule_key(x) for x in left]==[wg_rule_key(x) for x in right]


def wg_persisted_plan(text,cfg,obsolete=None):
    lines=text.splitlines()
    for table,chain in WG_CHAINS:
        try:
            if lines.count("*"+table)!=1: raise ValueError()
            start=lines.index("*"+table)+1; end=lines.index("COMMIT",start)
            block=lines[start:end]
            policy=next(row.split()[1] for row in block if row.startswith(":"+chain+" "))
        except (ValueError,StopIteration,IndexError):
            raise HardeningError("Existing IPv4 persistence file missing a required table/chain")
        if policy not in ("ACCEPT","DROP"):raise HardeningError("Unexpected persisted built-in policy")
        positions=[i for i,row in enumerate(block) if row.startswith("-A "+chain+" ")]
        original=[block[i] for i in positions]
        updated,_=wg_chain_plan(cfg,chain,original,policy,obsolete)
        if not wg_rule_equal(original,updated):
            offset=positions[0] if positions else len(block)
            block=[line for i,line in enumerate(block) if i not in positions]
            block[offset:offset]=updated
            lines[start:end]=block
    return "\n".join(lines)+"\n"


def wg_iptables_prefix(table):
    return ["iptables","-w","5"]+([] if table=="filter" else ["-t",table])


def wg_chain_read(runner,table,chain):
    res=runner.run(wg_iptables_prefix(table)+["-S",chain])
    rows=res.stdout.splitlines()
    policy=next((row.split()[2] for row in rows if row.startswith("-P "+chain+" ") and len(row.split())==3),"")
    if policy not in ("ACCEPT","DROP"): raise HardeningError("Firewall built-in chain policy unavailable")
    return [row for row in rows if row.startswith("-A "+chain+" ")],policy


def wg_apply_chain(runner,bm,table,chain,original,updated,owned):
    if wg_rule_equal(original,updated): return
    prefix=wg_iptables_prefix(table)
    if not wg_rule_equal(wg_chain_read(runner,table,chain)[0],original):
        raise HardeningError("Firewall changed concurrently; no further VPN rule edits")
    # Remove only known exact rules, remembering the position of each.
    for row in original:
        if wg_rule_key(row) not in owned: continue
        live,_=wg_chain_read(runner,table,chain)
        index=next((i for i,x in enumerate(live) if wg_rule_key(x)==wg_rule_key(row)),None)
        if index is None: raise HardeningError("VPN rule disappeared during maintenance")
        args=shlex.split(live[index])[2:]
        runner.run(prefix+["-D",chain,*args])
        bm.register_undo("restore previous VPN rule",lambda args=args,index=index:runner.run(prefix+["-I",chain,str(index+1),*args]))
    for index,row in enumerate(updated):
        if wg_rule_key(row) not in owned: continue
        args=shlex.split(row)[2:]
        runner.run(prefix+["-I",chain,str(index+1),*args])
        bm.register_undo("remove inserted VPN rule",lambda args=args:runner.run(prefix+["-D",chain,*args]))
    if not wg_rule_equal(wg_chain_read(runner,table,chain)[0],updated):
        raise HardeningError("VPN firewall order/read-back failed")


def wg_firewall_preflight(runner,info):
    ufw_active=False
    if runner.exists("ufw"):
        status=runner.run(["ufw","status"],check=False)
        if not status.ok:raise HardeningError("UFW state unavailable; do not combine firewall managers")
        ufw_active="Status: active" in status.stdout
    if (info.has_docker or info.has_tailscale or ufw_active or not runner.exists("iptables")
            or not runner.exists("iptables-restore")
            or runner.capture(["systemctl","is-enabled","netfilter-persistent"])!="enabled"
            or runner.capture(["systemctl","is-active","netfilter-persistent"])!="active"):
        raise HardeningError("Automatic VPN changes require a supported raw IPv4 firewall with active/enabled netfilter-persistent; UFW/custom/container/VPN policies require manual review")
    rows,policy=wg_chain_read(runner,"filter","INPUT")
    if policy!="DROP" and not any(wg_terminal(line,"INPUT") for line in rows):
        raise HardeningError("No supported default-deny IPv4 INPUT policy")
    wg_root_file(IPTABLES_RULES_V4)


def wg_plan_firewall(runner,cfg,obsolete=None):
    original=wg_root_file(IPTABLES_RULES_V4)
    persisted=wg_persisted_plan(original,cfg,obsolete)
    if not runner.run(["iptables-restore","--test"],input_text=persisted,check=False).ok:
        raise HardeningError("Proposed saved firewall failed iptables-restore --test")
    plans=[]
    for table,chain in WG_CHAINS:
        rows,policy=wg_chain_read(runner,table,chain)
        after,owned=wg_chain_plan(cfg,chain,rows,policy,obsolete)
        plans.append((table,chain,rows,after,owned))
    return original,persisted,plans


def wg_apply_firewall(runner,cfg,plan):
    original,persisted,plans=plan
    if wg_root_file(IPTABLES_RULES_V4)!=original:
        raise HardeningError("Saved firewall changed concurrently")
    for table,chain,before,after,owned in plans:
        wg_apply_chain(runner,backup(),table,chain,before,after,owned)
    if original!=persisted:
        atomic_write(IPTABLES_RULES_V4,persisted,0o600)
    if wg_root_file(IPTABLES_RULES_V4)!=persisted:
        raise HardeningError("Saved VPN firewall read-back failed")
    for table,chain,_,after,_ in plans:
        if not wg_rule_equal(wg_chain_read(runner,table,chain)[0],after):
            raise HardeningError("Live VPN firewall read-back failed")


def wg_enable_forwarding(runner):
    prior=runner.run(["sysctl","-n","net.ipv4.ip_forward"]).stdout.strip()
    if prior not in ("0","1"): raise HardeningError("IPv4 forwarding state unavailable")
    if WG_FORWARD_FILE.exists() or WG_FORWARD_FILE.is_symlink():
        existing=wg_root_file(WG_FORWARD_FILE)
        if existing.strip() not in ("net.ipv4.ip_forward = 1","net.ipv4.ip_forward = 1\n# IPv6 forwarding left unchanged"):
            raise HardeningError("Custom WireGuard sysctl file; review manually")
    desired="net.ipv4.ip_forward = 1\n# IPv6 forwarding left unchanged\n"
    atomic_write(WG_FORWARD_FILE,desired,0o644)
    if wg_root_file(WG_FORWARD_FILE)!=desired:raise HardeningError("IPv4 forwarding persistence read-back failed")
    if prior!="1":
        runner.run(["sysctl","-w","net.ipv4.ip_forward=1"])
        backup().register_undo("restore IPv4 forwarding",lambda:runner.run(["sysctl","-w","net.ipv4.ip_forward="+prior]))
    if runner.capture(["sysctl","-n","net.ipv4.ip_forward"])!="1":
        raise HardeningError("IPv4 forwarding read-back failed")


def wg_udp_ports(runner):
    ports=set()
    sockets=runner.run(["ss","-H","-lun"])
    # UDP rows use UNCONN/ESTAB, not TCP's LISTEN.
    for line in sockets.stdout.splitlines():
        fields=line.split()
        if len(fields)<5 or not fields[1].isdigit() or not fields[2].isdigit():
            raise HardeningError("UDP socket ownership could not be inspected")
        match=re.search(r":([0-9]+)$",fields[3])
        if not match:raise HardeningError("UDP local port could not be parsed")
        ports.add(int(match.group(1)))
    return ports


def wg_obsolete_port(runner,current):
    value=prompt_input("Old UDP port to retire (0 = keep other ports)",default="0",
                       validate=lambda v:v.isdigit() and 0<=int(v)<=65535 and (int(v)==0 or int(v)!=current))
    old=int(value)
    if not old:return None
    if old in wg_udp_ports(runner):
        raise HardeningError("Old UDP port is still held by a socket; retain it")
    if not prompt_yes_no(f"Remove only exact unrestricted UDP/{old} allows from both IPv4 firewalls?",default=False):
        return None
    return old


def wg_transfer_counters(runner,iface):
    result=runner.run(["wg","show",iface,"transfer"],check=False)
    if not result.ok:return None
    counters={}
    try:
        for line in result.stdout.splitlines():
            key,rx,tx=line.split()
            if not wg_public_key(key) or key in counters or min(int(rx),int(tx))<0:return None
            counters[key]=(int(rx),int(tx))
    except ValueError:return None
    return counters


def wg_peer_test(runner,cfg):
    before=wg_transfer_counters(runner,cfg["iface"])
    print("  Reconnect an authorized client. Open https://1.1.1.1 or an ordinary website.")
    print("  For an IPv4 full tunnel, verify the public IPv4 address matches this VPS.")
    print("  IPv6 is not tunneled by this IPv4 gateway; review IPv6 on the client.")
    if not prompt_yes_no("Did the client actually reach the internet through this VPS?",default=False):
        return evidence("Client connectivity","End-to-end client test still required","REVIEW")
    times=runner.run(["wg","show",cfg["iface"],"latest-handshakes"],check=False)
    after=wg_transfer_counters(runner,cfg["iface"])
    try:
        recent={row.split()[0] for row in times.stdout.splitlines()
                if 0<=time.time()-int(row.split()[1])<=180 and int(row.split()[1])>0}
    except (IndexError,ValueError):
        recent=set()
    both={key for key in before.keys()&after.keys()
          if after[key][0]>before[key][0] and after[key][1]>before[key][1]} if before is not None and after is not None else set()
    if not times.ok or not (recent&both&cfg["peers"].keys()):
        return evidence("Client connectivity","Operator reported success; fresh handshake and increasing two-way transfer not corroborated","REVIEW")
    return evidence("Client connectivity","Recent handshake and increasing two-way counters observed; operator confirmed internet test","OPERATOR")


def wg_result(runner,cfg,status):
    client=wg_peer_test(runner,cfg)
    return outcome(status,"REVIEW" if client["status"]=="REVIEW" else "VERIFIED",
                   evidence("WireGuard runtime","Interface, listen port, server key, peers and tunnel address match saved configuration"),
                   evidence("IPv4 firewall","Exact scoped live/saved accepts and NAT verified; existing rejection retained"),
                   evidence("Persistence","Existing firewall file validated; actual reboot remains a separate operator test","MANUAL"),
                   client)


def wg_repair(runner,info,path,text,cfg):
    wg_firewall_preflight(runner,info)
    wg_check_overlap(runner,cfg,existing=True)
    public=wg_verify_runtime(runner,cfg)
    if runner.capture(["systemctl","is-enabled","wg-quick@"+cfg["iface"]])!="enabled":
        raise HardeningError("WireGuard boot unit is not enabled; review its ownership manually")
    print_cloud_guidance(info,[(f"udp/{cfg['port']}","WireGuard")])
    if not prompt_yes_no("Cloud UDP port allowed, no concurrent firewall edits, tested recovery console?",default=False):
        return outcome("skipped / network prerequisites unconfirmed","SKIPPED")
    old=wg_obsolete_port(runner,cfg["port"])
    plan=wg_plan_firewall(runner,cfg,old)
    if not prompt_yes_no("Apply scoped IPv4 rules and remove only recognized legacy hooks/duplicates?",default=False):
        return outcome("skipped / repair declined","SKIPPED")
    wg_apply_firewall(runner,cfg,plan)
    wg_enable_forwarding(runner)
    if cfg["legacy_hooks"]:
        if wg_root_file(path,private=True)!=text: raise HardeningError("WireGuard config changed concurrently")
        new="\n".join(line for line in text.splitlines() if not re.match(r"^\s*Post(?:Up|Down)\s*=",line))+"\n"
        atomic_write(path,new,0o600)
        updated=wg_parse_config(wg_root_file(path,private=True),cfg["iface"],cfg["phys_iface"])
        if updated["legacy_hooks"] or updated["peers"]!=cfg["peers"] or updated["private_key"]!=cfg["private_key"]:
            raise HardeningError("WireGuard hook migration read-back failed")
    wg_verify_runtime(runner,cfg)
    return wg_result(runner,cfg,"WireGuard firewall reconciled; existing server key and peers preserved")


def wg_peer_edit(runner,path,text,cfg,public,action):
    # Raw peer mutation only for simple managed peer blocks. This intentionally
    # refuses custom credentials, preshared keys, routing and configuration drift.
    peers=dict(cfg["peers"])
    if action=="2":
        net=ipaddress.ip_network(cfg["subnet"])
        taken=set(peers.values())|{cfg["server_ip"]+"/32"}
        address=next((str(ip)+"/32" for ip in net.hosts() if str(ip)+"/32" not in taken),None)
        if address is None: raise HardeningError("No unused client IPv4 address")
        print("  In the phone WireGuard app, create a tunnel and copy ONLY its public key.")
        key=prompt_input("Client public key",validate=lambda value:wg_public_key(value) and value not in peers and value!=public)
        if not prompt_yes_no("Add this client without changing existing peers?",default=False):
            return outcome("skipped / peer addition declined","SKIPPED")
        new=text.rstrip()+f"\n\n[Peer]\nPublicKey = {key}\nAllowedIPs = {address}\n"
        command=["wg","set",cfg["iface"],"peer",key,"allowed-ips",address]
        undo=["wg","set",cfg["iface"],"peer",key,"remove"]
        peers[key]=address
    else:
        if not peers: return outcome("skipped / no peers to remove","SKIPPED")
        for index,(key,address) in enumerate(peers.items(),1):
            print(f"  [{index}] {address}  key ending {key[-8:]}")
        number=prompt_input("Peer number to remove (0 = cancel)",default="0",validate=lambda v:v.isdigit() and 0<=int(v)<=len(peers))
        if number=="0":return outcome("skipped / peer removal declined","SKIPPED")
        key=list(peers)[int(number)-1]; address=peers[key]
        if prompt_input(f"Type REMOVE {address} to revoke this client")!=f"REMOVE {address}":
            return outcome("skipped / peer removal declined","SKIPPED")
        parts=re.split(r"(?m)(?=^\s*\[Peer\]\s*(?:#.*)?$)",text)
        chosen=[part for part in parts[1:] if re.search(r"(?m)^\s*PublicKey\s*=\s*"+re.escape(key)+r"\s*(?:#.*)?$",part)]
        if len(chosen)!=1:raise HardeningError("Peer block could not be uniquely identified")
        new="".join(part for part in parts if part != chosen[0])
        command=["wg","set",cfg["iface"],"peer",key,"remove"]
        undo=["wg","set",cfg["iface"],"peer",key,"allowed-ips",address]
        del peers[key]
    parsed=wg_parse_config(new,cfg["iface"],cfg["phys_iface"])
    if (parsed["peers"]!=peers or any(parsed[key]!=cfg[key] for key in ("private_key","port","subnet","server_ip","legacy_hooks"))):
        raise HardeningError("Proposed peer configuration differs beyond requested edit")
    if wg_root_file(path,private=True)!=text or wg_live_peers(runner,cfg["iface"])!=cfg["peers"]:
        raise HardeningError("Concurrent WireGuard configuration change")
    atomic_write(path,new,0o600)
    if wg_root_file(path,private=True)!=new:raise HardeningError("Peer configuration read-back failed")
    runner.run(command)
    backup().register_undo("restore previous peer membership",lambda:runner.run(undo))
    wg_verify_runtime(runner,parsed)
    if action=="2":
        print(f"  Client address: {address}\n  Server public key: {public}\n  Endpoint: <VPS public address>:{cfg['port']}\n  AllowedIPs: 0.0.0.0/0 | DNS: 1.1.1.1 | Keepalive: 25")
        print("  Client keeps its own private key. IPv6 is not tunneled.")
    return outcome("Peer membership updated; saved and live configurations match","VERIFIED",
                   evidence("Peer membership","Requested membership verified without changing other peers or server key"),
                   evidence("Connectivity","Independent client test and reboot still required","MANUAL"))


def setup_wireguard(runner: CommandRunner, opts: RunOptions, info: SystemInfo,
                    ssh_port: str, notifier: TelegramNotifier) -> ModuleOutcome:
    if opts.skip_wireguard or not prompt_yes_no("Set up or maintain WireGuard VPN?",default=True):
        return outcome("skipped / WireGuard declined","SKIPPED")
    log().section("WireGuard · IPv4 VPN")
    active=runner.run(["wg","show","interfaces"]).stdout.split() if runner.exists("wg") else []
    if active:
        if len(active)!=1 or not wg_name(active[0]):
            raise HardeningError("Multiple or custom WireGuard interfaces; retain them and review manually")
        path=WG_DIR/(active[0]+".conf")
        text=wg_root_file(path,private=True)
        cfg=wg_parse_config(text,active[0],wg_default_interface(runner))
        public=wg_verify_runtime(runner,cfg)
        print(f"  {cfg['iface']} · UDP/{cfg['port']} · {len(cfg['peers'])} peer(s)")
        print("  [1] Verify/repair firewall and persistence\n  [2] Add phone/device peer\n  [3] Remove peer\n  [4] List peers\n  [0] Back")
        choice=selection_prompt("VPN maintenance",("0","1","2","3","4"),"0")
        if choice=="0":return outcome("skipped / no changes","SKIPPED")
        if choice=="4":
            for index,(key,address) in enumerate(cfg["peers"].items(),1):
                print(f"  [{index}] {address}  key ending {key[-8:]}")
            return outcome("existing peer membership inspected; no changes","PRESERVED",evidence("Peers","Saved and live membership match"))
        if choice=="1":return wg_repair(runner,info,path,text,cfg)
        return wg_peer_edit(runner,path,text,cfg,public,choice)
    if WG_DIR.exists() and (WG_DIR.is_symlink() or any(WG_DIR.iterdir())):
        raise HardeningError("Existing inactive WireGuard files retained; start/reconcile existing configuration manually")
    wg_firewall_preflight(runner,info)
    net=prompt_input("Private WireGuard IPv4 subnet",default=DEFAULT_WG_SUBNET)
    port=prompt_input("WireGuard UDP port",default=str(DEFAULT_WG_PORT),
                      validate=lambda v:v.isdigit() and 1<=int(v)<=65535)
    iface=prompt_input("WireGuard interface",default=DEFAULT_WG_INTERFACE,validate=wg_name)
    try:
        subnet=ipaddress.IPv4Network(net,strict=True)
        cfg=wg_config_values(iface,f"{subnet.network_address+1}/{subnet.prefixlen}",port,wg_default_interface(runner))
    except ValueError:raise HardeningError("Enter a valid private network address with CIDR")
    cfg["peers"]={}
    wg_check_overlap(runner,cfg)
    if cfg["port"] in wg_udp_ports(runner):raise HardeningError("Requested UDP port already has a listener")
    if runner.capture(["systemctl","is-active","wg-quick@"+iface])=="active" or runner.capture(["systemctl","is-enabled","wg-quick@"+iface])=="enabled":
        raise HardeningError("Existing service state retained")
    print_cloud_guidance(info,[(f"udp/{port}","WireGuard")])
    if not prompt_yes_no("Cloud UDP port allowed, subnet free, tested recovery console and no concurrent firewall edits?",default=False):
        return outcome("skipped / network prerequisites not confirmed","SKIPPED")
    plan=wg_plan_firewall(runner,cfg)
    if not runner.exists("wg"):
        runner.run(["apt-get","update","-qq"])
        runner.run(["apt-get","install","-y","-qq","wireguard","wireguard-tools"])
    key=runner.capture(["wg","genkey"])
    if not wg_public_key(key):raise HardeningError("Server key generation failed")
    cfg["private_key"]=key
    public=runner.capture(["wg","pubkey"],input_text=key+"\n")
    if not wg_public_key(public):raise HardeningError("Server public key derivation failed")
    print("  Create a tunnel in the phone app. Enter its public key only, or add a peer later.")
    client=prompt_input("Client public key (0 = later)",default="0",validate=lambda v:v=="0" or (wg_public_key(v) and v!=public))
    if client!="0":
        net=ipaddress.ip_network(cfg["subnet"])
        address=str(net.network_address+2)+"/32"
        cfg["peers"][client]=address
    # Take directory snapshot before creation. Package installation may create
    # an empty /etc/wireguard; never replace a preexisting nonempty directory.
    if WG_DIR.exists() and (WG_DIR.is_symlink() or any(WG_DIR.iterdir())):raise HardeningError("WireGuard configuration appeared during setup")
    backup().backup_file(WG_DIR)
    WG_DIR.mkdir(mode=0o700,exist_ok=True)
    os.chmod(WG_DIR,0o700)
    path=WG_DIR/(iface+".conf")
    text=f"# VPS Guard managed WireGuard IPv4 gateway\n[Interface]\nAddress = {cfg['server_ip']}/{cfg['prefixlen']}\nListenPort = {port}\nMTU = 1420\nPrivateKey = {key}\n"
    for peer,address in cfg["peers"].items():
        text+=f"\n[Peer]\nPublicKey = {peer}\nAllowedIPs = {address}\n"
    atomic_write(path,text,0o600)
    if wg_root_file(path,private=True)!=text:raise HardeningError("New WireGuard config read-back failed")
    wg_apply_firewall(runner,cfg,plan)
    wg_enable_forwarding(runner)
    unit="wg-quick@"+iface
    backup().register_undo("disable new WireGuard service",lambda:runner.run(["systemctl","disable","--now",unit]))
    runner.run(["systemctl","enable","--now",unit])
    wg_verify_runtime(runner,cfg)
    print(f"  Server public key: {public}\n  Endpoint: <VPS public address>:{port}")
    if cfg["peers"]: print(f"  Client address: {next(iter(cfg['peers'].values()))} | AllowedIPs: 0.0.0.0/0 | DNS: 1.1.1.1 | Keepalive: 25")
    return wg_result(runner,cfg,"IPv4 WireGuard gateway configured; reboot test remains required")


# ---------------------------------------------------------------------------
# LUKS lab support (no existing-device formatting or boot config)
# ---------------------------------------------------------------------------

def luks_available(runner: CommandRunner) -> bool:
    return runner.exists("cryptsetup")


def install_cryptsetup(runner: CommandRunner) -> None:
    if luks_available(runner):
        return
    log().step("Installing cryptsetup")
    runner.run(["apt-get", "update", "-qq"], check=False)
    runner.run([
        "apt-get", "install", "-y", "-qq",
        "-o", "Dpkg::Options::=--force-confdef",
        "-o", "Dpkg::Options::=--force-confold",
        "cryptsetup", "cryptsetup-initramfs",
    ])


def luks_generate_keyfile(runner: CommandRunner, mapper_name: str) -> pathlib.Path:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", mapper_name):
        raise HardeningError("Invalid mapper name")
    key_dir = pathlib.Path("/root/.vps-luks-keys")
    key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    key_file = key_dir / f"{mapper_name}.key"
    if key_file.exists() or key_file.is_symlink():
        raise HardeningError("Existing keyfile retained; refusing to replace it")
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(os.urandom(64))
        f.flush()
        os.fsync(f.fileno())
    log().warn_ui("Recovery keyfile remains on this host; protect it and keep an independent secure copy.")
    return key_file


def enroll_luks_key(runner: CommandRunner, source: str, key_file: pathlib.Path) -> None:
    # Existing passphrase is required interactively; no secrets on argv or logs.
    runner.run(["cryptsetup", "luksAddKey", source, str(key_file)], capture=False, timeout=300)
    runner.run(["cryptsetup", "open", "--test-passphrase", "--key-file", str(key_file), source])
    log().ok("New LUKS recovery key enrolled and test-passphrase accepted.")


def setup_luks(runner: CommandRunner, opts: RunOptions, info: SystemInfo,
               notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("LUKS — disposable lab data volume")
    print_cloud_guidance(info)
    print("Native volume encryption is recommended for provider-managed boot storage. Guest LUKS has a separate threat model.")
    print("v4.2 does not format existing disks, edit fstab/crypttab automatically, or touch a root filesystem.")
    if not prompt_yes_no("Create a NEW encrypted file-backed lab volume only (manual unlock/mount)?", default=False):
        return ModuleOutcome("skipped / no volume created")
    install_cryptsetup(runner)
    image = STATE_DIR_DEFAULT / "cryptloop.img"
    image.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if image.exists() or image.is_symlink() or pathlib.Path("/dev/mapper/vps-lab").exists():
        raise HardeningError("Existing LUKS image/mapper detected; preserving it")
    size = int(prompt_input("New image size in GiB", default="2",
                            validate=lambda v: v.isdigit() and 1 <= int(v) <= 100))
    if shutil.disk_usage(image.parent).free < (size+1)*1024**3:
        raise HardeningError("Insufficient available disk space plus reserve")
    if prompt_input("Type CREATE to allocate and encrypt a new image", default="") != "CREATE":
        return outcome("skipped / image creation not confirmed","SKIPPED")
    # O_EXCL prevents accidental clobber. An allocated/partially formatted
    # image is evidence, not silently deleted by rollback.
    fd = os.open(image, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    runner.run(["fallocate", "-l", f"{size}G", str(image)])
    runner.run(["cryptsetup", "luksFormat", "--type", "luks2", str(image)], capture=False)
    runner.run(["cryptsetup", "open", str(image), "vps-lab"], capture=False)
    backup().register_undo("close new lab mapper", lambda: runner.run(["cryptsetup","close","vps-lab"]))
    runner.run(["mkfs.ext4", "/dev/mapper/vps-lab"])
    if runner.run(["blkid","-o","value","-s","TYPE","/dev/mapper/vps-lab"]).stdout.strip() != "ext4":
        raise HardeningError("Lab filesystem type not verified")
    if not runner.run(["cryptsetup","isLuks",str(image)],check=False).ok:
        raise HardeningError("LUKS image header not verified")
    if prompt_yes_no("Enroll a recovery keyfile and test it? (Store a copy securely off-host; not auto-boot)", default=False):
        key = luks_generate_keyfile(runner, "vps-lab")
        enroll_luks_key(runner, str(image), key)
    runner.run(["cryptsetup", "close", "vps-lab"])
    # The mapper is already closed; the image remains for manual use.
    backup()._undo_actions = [item for item in backup()._undo_actions if item[0] != "close new lab mapper"]
    if pathlib.Path("/dev/mapper/vps-lab").exists():
        raise HardeningError("Lab mapper still open; inspect manually")
    return outcome("new lab LUKS image verified and mapper closed", "VERIFIED",
                   evidence("LUKS header","cryptsetup isLuks succeeded"),
                   evidence("Lab filesystem","ext4 observed inside mapper"),
                   evidence("Mapper","Closed; no boot/mount configuration changed"))


# ---------------------------------------------------------------------------
# AIDE
# ---------------------------------------------------------------------------
#
# Installs AIDE, writes a strict policy, initialises the baseline database,
# and schedules a daily check that reports to Telegram on change.
# ---------------------------------------------------------------------------

AIDE_POLICY_DIR = pathlib.Path("/etc/aide/aide.conf.d")
AIDE_POLICY_FILE = AIDE_POLICY_DIR / "99-vps-hardening"
AIDE_CRON = pathlib.Path("/etc/cron.daily/vps-aide-check")


def install_aide(runner: CommandRunner) -> None:
    if runner.exists("aide"):
        log().info_ui("AIDE already installed.")
        return
    log().step("Installing AIDE")
    env = {"DEBIAN_FRONTEND": "noninteractive"}
    runner.run(["apt-get", "update", "-qq"], check=False, env=env)
    runner.run([
        "apt-get", "install", "-y", "-qq",
        "-o", "Dpkg::Options::=--force-confdef",
        "-o", "Dpkg::Options::=--force-confold",
        "-o", "Dpkg::Lock::Timeout=60",
        "aide", "aide-common",
    ], timeout=1800, env=env)


def write_aide_policy(runner: CommandRunner) -> None:
    if _dry_skip(str(AIDE_POLICY_FILE)): return
    bm = backup()
    AIDE_POLICY_DIR.mkdir(parents=True, exist_ok=True)
    if AIDE_POLICY_FILE.exists():
        bm.backup_file(AIDE_POLICY_FILE)

    atomic_write(AIDE_POLICY_FILE, textwrap.dedent("""\
        # VPS Hardening v4.2 — AIDE policy
        # Full integrity hashes on critical paths; volatile paths excluded.

        /etc/ssh/                       p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/sudoers$                   p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/sudoers.d/                 p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/pam.d/                     p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/systemd/                   p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/crontab                    p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/cron.d/                    p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/cron.daily/                p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/cron.hourly/               p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/cron.weekly/               p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/cron.monthly/              p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/modprobe.d/                p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/sysctl.conf                p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/sysctl.d/                  p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/ufw/                       p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/fail2ban/                  p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/apparmor/                  p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/apparmor.d/                p+i+n+u+g+s+b+acl+xattrs+sha512
        /etc/audit/                     p+i+n+u+g+s+b+acl+xattrs+sha512
        /usr/bin/                       p+i+n+u+g+s+b+acl+xattrs+sha512
        /usr/sbin/                      p+i+n+u+g+s+b+acl+xattrs+sha512
        /usr/local/bin/                 p+i+n+u+g+s+b+acl+xattrs+sha512
        /usr/local/sbin/                p+i+n+u+g+s+b+acl+xattrs+sha512

        # Exclusions (volatile / large)
        !/var/.*
        !/home/.*
        !/root/.*
        !/boot/.*
        !/run/.*
        !/dev/.*
        !/proc/.*
        !/sys/.*
        !/tmp/.*
        !/data/.*
        !/swapfile
    """))
    os.chmod(AIDE_POLICY_FILE, 0o644)
    try:
        shutil.chown(AIDE_POLICY_FILE, user="root", group="root")
    except Exception:
        pass


def init_aide_database(runner: CommandRunner, base: pathlib.Path = pathlib.Path("/var/lib/aide")) -> bool:
    active = [base / "aide.db", base / "aide.db.gz"]
    if any(x.exists() for x in active):
        log().info_ui("Trusted AIDE baseline already exists; preserving it.")
        return True
    if any((base / x).exists() for x in ("aide.db.new", "aide.db.new.gz")):
        log().warn_ui("Pending AIDE database exists; review and activate manually.")
        return False
    res = runner.run(["aideinit", "-y"], timeout=7200, check=False)
    if not res.ok:
        log().warn_ui("AIDE initialization failed; no baseline promoted.")
        return False
    if any(x.is_file() and not x.is_symlink() and x.stat().st_size>0 for x in active):
        log().ok("AIDE initialization created an active database; retain a trusted offline copy.")
        return True
    for dest in active:
        candidate = base / ("aide.db.new.gz" if dest.suffix == ".gz" else "aide.db.new")
        if candidate.is_file() and not candidate.is_symlink() and candidate.stat().st_size and not dest.exists() and not dest.is_symlink():
            backup().backup_file(dest)
            shutil.copy2(candidate, dest)
            st=candidate.stat()
            os.chown(dest,st.st_uid,st.st_gid)
            log().ok("New AIDE baseline activated using distro file ownership; retain a trusted offline copy.")
            return True
    return False


def write_aide_cron(notifier: TelegramNotifier) -> None:
    if _dry_skip(str(AIDE_CRON)): return
    atomic_write(AIDE_CRON, textwrap.dedent("""\
        #!/bin/bash
        # VPS Hardening v4.2 — daily AIDE check
        set -u
        LOG_DIR="/var/log/aide"
        mkdir -p "$LOG_DIR"
        chmod 700 "$LOG_DIR"
        REPORT="$LOG_DIR/aide-check-$(date +%Y%m%d).log"

        if command -v aide.wrapper >/dev/null 2>&1; then
            aide.wrapper --check > "$REPORT" 2>&1
        else
            /usr/bin/aide --check > "$REPORT" 2>&1
        fi
        RC=$?

        if [ "$RC" -ne 0 ]; then
            logger -t vps-aide -p auth.warning "AIDE detected changes (rc=$RC)"
            # Alert is local; review journal or opt-in notifier.
        else
            logger -t vps-aide -p auth.info "AIDE check passed"
        fi

        find "$LOG_DIR" -name "aide-check-*.log" -mtime +30 -delete 2>/dev/null || true
        exit 0
    """))
    os.chmod(AIDE_CRON, 0o755)
    try:
        shutil.chown(AIDE_CRON, user="root", group="root")
    except Exception:
        pass


def verify_cron_job(runner: CommandRunner, path: pathlib.Path) -> list[dict]:
    st = path.stat()
    if path.is_symlink() or not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022 or not st.st_mode & 0o111:
        raise HardeningError("Scheduled script is not a root-owned safe executable")
    runner.run(["bash","-n",str(path)])
    jobs = runner.run(["run-parts","--test",str(path.parent)]).stdout.splitlines()
    if str(path) not in jobs:
        raise HardeningError("run-parts did not select the scheduled script")
    checks=[evidence("Scheduled script","Root-owned executable; bash syntax and run-parts selection verified")]
    active=runner.capture(["systemctl","is-active","cron"]) == "active"
    # /etc/crontab may be customized. Check a real run-parts invocation for the
    # corresponding schedule; can also be run by anacron.
    tab=pathlib.Path("/etc/crontab")
    ana=pathlib.Path("/etc/anacrontab")
    # Standard Debian/Ubuntu daily/weekly schedules via cron or active anacron.
    def invokes(f):
        return f.is_file() and any("run-parts" in line and str(path.parent) in line for line in f.read_text().splitlines() if not line.lstrip().startswith("#"))
    direct=invokes(tab) and not (pathlib.Path("/usr/sbin/anacron").exists() and str(path.parent) in tab.read_text() and "test -x /usr/sbin/anacron" in tab.read_text())
    via_anacron=invokes(ana) and runner.capture(["systemctl","is-active","anacron.timer"])=="active"
    scheduled=(active and direct) or via_anacron
    checks.append(evidence("Cron dispatch","Active cron and standard run-parts schedule observed; job has not necessarily run" if scheduled else "Scheduler/schedule not verified","VERIFIED" if scheduled else "REVIEW"))
    return checks


def setup_aide(runner: CommandRunner, opts: RunOptions, info: SystemInfo,
               notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("Module 14 — AIDE file integrity monitoring")

    if not prompt_yes_no("Set up AIDE file integrity monitoring?", default=True):
        log().info_ui("AIDE skipped.")
        return outcome("skipped / AIDE declined","SKIPPED")

    install_aide(runner)
    if any(pathlib.Path(x).exists() for x in ("/var/lib/aide/aide.db", "/var/lib/aide/aide.db.gz")):
        log().info_ui("Existing AIDE policy/baseline preserved; review manually before changing.")
        present=any(x.is_file() and x.stat().st_size>0 for x in (pathlib.Path("/var/lib/aide/aide.db"),pathlib.Path("/var/lib/aide/aide.db.gz")))
        return outcome("existing AIDE baseline retained", "PRESERVED" if present else "REVIEW",
                       evidence("Baseline","Non-empty existing database kept; integrity not rescanned" if present else "Existing database empty/unverified","VERIFIED" if present else "REVIEW"))
    write_aide_policy(runner)

    print()
    print(c("  AIDE will hash all files matching the policy. This takes 2–15 minutes.", Colour.CYAN))
    print()

    if prompt_yes_no("Initialise AIDE database now?", default=True):
        if not init_aide_database(runner):
            raise HardeningError("AIDE did not create a trusted baseline")
    else:
        return outcome("AIDE policy written; baseline initialization declined; no new scan scheduled","REVIEW",
                       evidence("Baseline","Initialize on a trusted clean host before scheduling","REVIEW"))

    if not any(x.is_file() and x.stat().st_size > 0 for x in (pathlib.Path("/var/lib/aide/aide.db"),pathlib.Path("/var/lib/aide/aide.db.gz"))):
        raise HardeningError("Active AIDE database missing or empty")
    write_aide_cron(notifier)
    checks=verify_cron_job(runner,AIDE_CRON)

    notifier.send(
        "<b>AIDE configured</b>\n"
        "Policy: <code>/etc/aide/aide.conf.d/99-vps-hardening</code>\n"
        "Daily check: <code>/etc/cron.daily/vps-aide-check</code>"
    )
    return outcome("AIDE baseline present and daily job verified" if all(c["status"]=="VERIFIED" for c in checks) else "AIDE baseline present; scheduling review",
                   "VERIFIED" if all(c["status"]=="VERIFIED" for c in checks) else "REVIEW",
                   evidence("AIDE baseline","Non-empty initialized database exists"),*checks)


# ---------------------------------------------------------------------------
# rkhunter + chkrootkit
# ---------------------------------------------------------------------------
#
# Complementary rootkit scanners. AIDE detects changes; these detect known-bad
# patterns. Weekly scans with Telegram alerting.
# ---------------------------------------------------------------------------

RKHUNTER_CONF = pathlib.Path("/etc/rkhunter.conf")
RKHUNTER_CRON = pathlib.Path("/etc/cron.weekly/vps-rootkit-scan")


def install_rootkit_scanners(runner: CommandRunner) -> None:
    pkgs = []
    if not runner.exists("rkhunter"):
        pkgs.append("rkhunter")
    if not runner.exists("chkrootkit"):
        pkgs.append("chkrootkit")
    if not pkgs:
        log().info_ui("rkhunter and chkrootkit already installed.")
        return
    log().step(f"Installing: {' '.join(pkgs)}")
    runner.run(["apt-get", "update", "-qq"], check=False)
    runner.run([
        "apt-get", "install", "-y", "-qq",
        "-o", "Dpkg::Options::=--force-confdef",
        "-o", "Dpkg::Options::=--force-confold",
        *pkgs,
    ])


def configure_rkhunter(runner: CommandRunner) -> None:
    if _dry_skip("/etc/rkhunter.conf + baseline"): return
    bm = backup()
    if RKHUNTER_CONF.exists():
        bm.backup_file(RKHUNTER_CONF)
        txt = RKHUNTER_CONF.read_text(errors="replace")
        # Common false-positive suppressors for VPS environments
        fixes = {
            "UPDATE_MIRRORS": "1",
            "MIRRORS_MODE": "0",
            "WEB_CMD": '""',
            "ALLOW_SSH_ROOT_USER": "no",
            "ALLOW_SSH_PROT_V1": "0",
            "ALLOW_SYSLOG_REMOTE_LOGGING": "0",
            "ALLOW_SYSTEM_ACCOUNTS": "1",
            "SCRIPTWHITELIST": "/usr/bin/egrep /usr/bin/fgrep /usr/bin/ldd /bin/egrep /bin/fgrep",
            "ALLOW_DEV_LOGIN": "0",
        }
        for key, val in fixes.items():
            pattern = rf"^{key}=.*$"
            if re.search(pattern, txt, flags=re.MULTILINE):
                txt = re.sub(pattern, f"{key}={val}", txt, flags=re.MULTILINE)
            else:
                txt += f"\n{key}={val}\n"
        atomic_write(RKHUNTER_CONF, txt)
        os.chmod(RKHUNTER_CONF, 0o644)
        try:
            shutil.chown(RKHUNTER_CONF, user="root", group="root")
        except Exception:
            pass

    log().step("Updating rkhunter signatures")
    runner.run(["rkhunter", "--update", "--nocolors"], check=False, timeout=300)

    log().info_ui("Trusted rkhunter baseline refresh is manual; no automatic --propupd.")
    log().warn_ui("Baseline refresh requires manual review of a known-clean host; not performed automatically.")


def write_rootkit_cron() -> None:
    if _dry_skip(str(RKHUNTER_CRON)): return
    atomic_write(RKHUNTER_CRON, textwrap.dedent("""\
        #!/bin/bash
        # VPS Hardening v4.2 — weekly rootkit scan
        set -u
        LOG_DIR="/var/log/vps-rootkit"
        mkdir -p "$LOG_DIR"
        chmod 700 "$LOG_DIR"

        RK_REPORT="$LOG_DIR/rkhunter-$(date +%Y%m%d).log"
        CK_REPORT="$LOG_DIR/chkrootkit-$(date +%Y%m%d).log"

        # rkhunter
        if command -v rkhunter >/dev/null 2>&1; then
            rkhunter --check --sk --nocolors > "$RK_REPORT" 2>&1
            RK_RC=$?
        else
            RK_RC=1
        fi

        # chkrootkit
        if command -v chkrootkit >/dev/null 2>&1; then
            chkrootkit > "$CK_REPORT" 2>&1
            CK_RC=$?
            CK_HITS=$(grep -c "INFECTED" "$CK_REPORT" 2>/dev/null || true)
        else
            CK_RC=1
            CK_HITS=0
        fi

        # Alert on findings or failed execution.
        if [ "$RK_RC" -ne 0 ] || [ "$CK_RC" -ne 0 ] || [ "${CK_HITS:-0}" -gt 0 ]; then
            logger -t vps-rootkit -p auth.warning "Rootkit scan found issues"
            # Alert is local; review journal or opt-in notifier.
        else
            logger -t vps-rootkit -p auth.info "Rootkit scan completed without matched indicators; review report"
        fi

        # Retain 12 weeks
        find "$LOG_DIR" -type f -mtime +84 -delete 2>/dev/null || true
        exit 0
    """))
    os.chmod(RKHUNTER_CRON, 0o755)
    try:
        shutil.chown(RKHUNTER_CRON, user="root", group="root")
    except Exception:
        pass


def setup_rootkit_scanners(runner: CommandRunner, opts: RunOptions,
                           info: SystemInfo, notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("Module 15 — rkhunter + chkrootkit")

    if not prompt_yes_no("Set up rootkit scanners (weekly)?", default=True):
        log().info_ui("Rootkit scanners skipped.")
        return outcome("skipped / rootkit scanners declined","SKIPPED")

    install_rootkit_scanners(runner)
    if not all(runner.exists(x) for x in ("rkhunter","chkrootkit")):
        raise HardeningError("Rootkit scanner binaries not verified")
    # Preserve existing rkhunter configuration and trusted baseline.
    config_check=runner.run(["rkhunter","--config-check"],check=False)
    if not config_check.ok:
        diagnostic=config_check.stdout+"\n"+config_check.stderr
        if ('Invalid WEB_CMD configuration option: Relative pathname: "/bin/false"' in diagnostic
                and RKHUNTER_CONF.is_file() and not RKHUNTER_CONF.is_symlink()):
            verify_root_config(RKHUNTER_CONF)
            original=RKHUNTER_CONF.read_text()
            corrected,count=re.subn(r'(?m)^WEB_CMD="/bin/false"[ \t]*$',"WEB_CMD=/bin/false",original)
            if count==1:
                atomic_write(RKHUNTER_CONF,corrected)
                retry=runner.run(["rkhunter","--config-check"],check=False)
                if retry.ok:
                    config_check=retry
                    log().ok("Corrected known WEB_CMD quoting issue; web update restriction retained.")
                else:
                    atomic_write(RKHUNTER_CONF,original)
                    config_check=retry
    if not config_check.ok:
        # Keep raw diagnostics private; package configuration can contain
        # proxy details. Do not change update security or refresh trust baseline.
        report=backup().session_dir/"rkhunter-config-check.txt"
        with report.open("w") as stream:
            stream.write((config_check.stdout+"\n"+config_check.stderr)[:65536])
        report.chmod(0o600)
        log().warn_ui(f"rkhunter configuration check returned {config_check.returncode}; weekly managed cron not installed. Private diagnostic: {report}")
        log().info_ui("Run sudo rkhunter --config-check locally; review invalid package options. Do not share credentials or disable safety settings.")
        return outcome("failed rkhunter configuration check / scanner scheduling not changed","FAILED",
                       evidence("Scanner tools","Both executables found"),
                       evidence("rkhunter config check",f"Exit {config_check.returncode}; review private diagnostic","FAILED"))
    write_rootkit_cron()
    checks=verify_cron_job(runner,RKHUNTER_CRON)
    return outcome("Rootkit scanners installed; weekly job inspected; findings not assessed",
                   "VERIFIED" if all(c["status"]=="VERIFIED" for c in checks) else "REVIEW",
                   evidence("Scanner tools","Both executables found; rkhunter config check succeeded"),*checks)


# ---------------------------------------------------------------------------
# auditd
# ---------------------------------------------------------------------------
#
# Kernel-level auditing. Writes CIS-aligned rules, configures daemon logging,
# enables the service. The `-e 2` rule at the end makes the ruleset immutable
# until reboot — that is intentional and matches CIS.
# ---------------------------------------------------------------------------

AUDIT_RULES_FILE = pathlib.Path("/etc/audit/rules.d/99-vps-hardening.rules")
AUDIT_DAEMON_CONF = pathlib.Path("/etc/audit/auditd.conf")


def install_auditd(runner: CommandRunner) -> None:
    if runner.exists("auditctl"):
        log().info_ui("auditd already installed.")
        return
    log().step("Installing auditd + audispd-plugins")
    runner.run(["apt-get", "update", "-qq"], check=False)
    runner.run([
        "apt-get", "install", "-y", "-qq",
        "-o", "Dpkg::Options::=--force-confdef",
        "-o", "Dpkg::Options::=--force-confold",
        "auditd", "audispd-plugins",
    ])


def audit_watch_targets() -> dict:
    targets={
        "/etc/passwd":"vps_identity","/etc/group":"vps_identity",
        "/etc/shadow":"vps_identity","/etc/gshadow":"vps_identity",
        "/etc/sudoers":"vps_sudo","/etc/sudoers.d":"vps_sudo",
        "/etc/ssh/sshd_config":"vps_ssh","/etc/ssh/sshd_config.d":"vps_ssh",
        "/etc/crontab":"vps_cron","/etc/cron.d":"vps_cron",
        "/etc/sysctl.conf":"vps_kernel","/etc/sysctl.d":"vps_kernel",
        "/etc/modprobe.d":"vps_kernel","/etc/hosts":"vps_network"
    }
    return {path:key for path,key in targets.items() if pathlib.Path(path).exists()}


def write_audit_rules(runner: CommandRunner) -> dict:
    targets=audit_watch_targets()
    if not targets: raise HardeningError("No audit watch targets available")
    # No delete-all, immutable flag, absent paths or architecture-specific syscalls.
    policy="# VPS Hardening — portable watch rules\n"+"".join(f"-w {path} -p wa -k {key}\n" for path,key in targets.items())
    atomic_write(AUDIT_RULES_FILE,policy,0o640)
    return targets


def verified_audit_watches(loaded: str, targets: dict) -> set:
    actual=set()
    for line in loaded.splitlines():
        try: tokens=shlex.split(line)
        except ValueError: continue
        if not tokens or tokens[0]!="-w" or len(tokens)<2: continue
        try:
            path=tokens[1].rstrip("/")
            perms=tokens[tokens.index("-p")+1]
            key=tokens[tokens.index("-k")+1]
        except (ValueError,IndexError): continue
        if targets.get(path)==key and {"w","a"} <= set(perms): actual.add(path)
    return actual


def write_auditd_conf(runner: CommandRunner) -> None:
    if _dry_skip(str(AUDIT_DAEMON_CONF)): return
    bm = backup()
    if AUDIT_DAEMON_CONF.exists():
        bm.backup_file(AUDIT_DAEMON_CONF)

    atomic_write(AUDIT_DAEMON_CONF, textwrap.dedent("""\
        # VPS Hardening v4.2 — auditd configuration
        local_events = yes
        write_logs = yes
        log_file = /var/log/audit/audit.log
        log_group = adm
        log_format = ENRICHED
        flush = INCREMENTAL_ASYNC
        freq = 50
        max_log_file = 50
        num_logs = 10
        priority_boost = 4
        name_format = HOSTNAME
        max_log_file_action = ROTATE
        space_left = 75
        space_left_action = SYSLOG
        verify_email = no
        admin_space_left = 50
        admin_space_left_action = SUSPEND
        disk_full_action = SUSPEND
        disk_error_action = SUSPEND
        use_libwrap = yes
        tcp_listen_queue = 5
        tcp_max_per_addr = 1
        tcp_client_max_idle = 0
        enable_krb5 = no
        distribute_network = no
        q_depth = 1200
        overflow_action = SYSLOG
        max_restarts = 10
        plugin_dir = /etc/audit/plugins.d
    """))
    os.chmod(AUDIT_DAEMON_CONF, 0o640)
    try:
        shutil.chown(AUDIT_DAEMON_CONF, user="root", group="root")
    except Exception:
        pass


def setup_auditd(runner: CommandRunner, opts: RunOptions,
                 info: SystemInfo, notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("Auditd kernel auditing")
    if not prompt_yes_no("Set up auditd (kernel-level auditing)?", default=True):
        return outcome("skipped / declined","SKIPPED")
    active_before=runner.capture(["systemctl","is-active","auditd"])=="active"
    # Do not alter administrator managed audit rules or existing service.
    existing=AUDIT_RULES_FILE.exists() or (pathlib.Path("/etc/audit/rules.d").is_dir() and any(
        f.name not in ("audit.rules",) for f in pathlib.Path("/etc/audit/rules.d").glob("*.rules")))
    targets={}
    if not existing:
        install_auditd(runner)
        current=runner.run(["auditctl","-s"],check=False)
        if not current.ok or re.search(r"(?m)^enabled\s+2$",current.stdout):
            return outcome("audit kernel unavailable or immutable; no rules changed","REVIEW")
        # Refuse installing our policy if existing nonempty rules are active.
        loaded=runner.run(["auditctl","-l"],check=False)
        if not loaded.ok: return outcome("audit rule inspection unavailable","REVIEW")
        if loaded.stdout.strip() not in ("","No rules"):
            existing=True
        else:
            if not runner.exists("augenrules"):
                raise HardeningError("augenrules is unavailable")
            # Register first so the backup restores rule files before invoking reload.
            backup().register_undo("reload restored audit rules",lambda:runner.run(["augenrules","--load"]))
            targets=write_audit_rules(runner)
            runner.run(["augenrules","--load"])
            runner.run(["systemctl","enable","--now","auditd"])
    status=runner.run(["auditctl","-s"],check=False) if runner.exists("auditctl") else CommandResult([],127)
    loaded=runner.run(["auditctl","-l"],check=False) if runner.exists("auditctl") else CommandResult([],127)
    svc=runner.capture(["systemctl","is-active","auditd"])
    fields=dict(line.split(None,1) for line in status.stdout.splitlines() if len(line.split(None,1))==2) if status.ok else {}
    rules=[line for line in loaded.stdout.splitlines() if line.strip().startswith(("-w ","-a ","-A "))]
    valid=svc=="active" and fields.get("enabled") in ("1","2") and fields.get("lost")=="0" and bool(rules) and loaded.ok
    if targets and (not valid or verified_audit_watches(loaded.stdout,targets)!=set(targets)):
        raise HardeningError("Auditd runtime status or one or more managed watches not verified")
    enabled=runner.capture(["systemctl","is-enabled","auditd"])=="enabled"
    checks=[evidence("Auditd boot persistence","Unit enabled" if enabled else "Enablement not verified","VERIFIED" if enabled else "REVIEW"),
            evidence("Auditd kernel and service",f"Service {svc or 'unknown'}; enabled={fields.get('enabled','unknown')}; lost={fields.get('lost','unknown')}", "VERIFIED" if valid else "REVIEW"),
            evidence("Audit rules", f"{len(rules)} rules observed" if valid else "Active non-empty rules not verified","VERIFIED" if valid else "REVIEW")]
    if targets:
        checks.append(evidence("Managed watches",f"All {len(targets)} intended watches loaded"))
    return outcome("existing auditd configuration preserved" if existing else "auditd and managed watches verified",
                   ("PRESERVED" if existing else "VERIFIED") if valid and enabled else "REVIEW",*checks)


# ---------------------------------------------------------------------------
# Remote syslog forwarding
# ---------------------------------------------------------------------------
#
# Writes a *disabled* forwarding drop-in with a clear placeholder so you can
# enable it later by editing a single file. Logs are not forwarded by default
# to avoid leaking system activity to a destination you have not chosen.
# ---------------------------------------------------------------------------

RSYSLOG_DROPIN = pathlib.Path("/etc/rsyslog.d/50-vps-remote.conf")


def write_remote_syslog_stub(runner: CommandRunner) -> None:
    if _dry_skip(str(RSYSLOG_DROPIN)): return
    bm = backup()
    if RSYSLOG_DROPIN.exists():
        bm.backup_file(RSYSLOG_DROPIN)

    atomic_write(RSYSLOG_DROPIN, textwrap.dedent("""\
        # VPS Hardening v4.2 — remote syslog forwarding (DISABLED by default)
        #
        # To enable forwarding to a remote syslog server:
        #   1. Replace REMOTE_HOST below with your server's hostname or IP.
        #   2. Uncomment the *.* line.
        #   3. sudo systemctl restart rsyslog
        #
        # Protocol notes:
        #   @@host:port  → TCP (recommended)
        #   @host:port   → UDP (may drop packets under load)
        #
        # For TLS forwarding you also need rsyslog-gnutls and a CA/cert config:
        #   apt install -y rsyslog-gnutls
        #   See: /etc/rsyslog.d/10-tls.conf

        # Remote host placeholder (replace before enabling):
        # set $.remotehost = "REMOTE_HOST"

        # *.* @@REMOTE_HOST:514
    """))
    os.chmod(RSYSLOG_DROPIN, 0o640)
    try:
        shutil.chown(RSYSLOG_DROPIN, user="root", group="adm")
    except Exception:
        pass


def setup_remote_syslog(runner: CommandRunner, opts: RunOptions, info: SystemInfo, notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("Remote syslog — guidance only")
    if not runner.exists("rsyslogd"):
        return outcome("rsyslog not installed; forwarding not configured","MANUAL")
    if RSYSLOG_DROPIN.exists():
        return outcome("existing forwarding policy retained; delivery not verified","MANUAL")
    write_remote_syslog_stub(runner)
    runner.run(["rsyslogd","-N1"])
    return outcome("disabled example created and syntax checked; forwarding not activated","MANUAL",
                   evidence("rsyslog configuration","Syntax valid"),evidence("Remote delivery","Not enabled; verify trusted TLS receiver separately","MANUAL"))

# ---------------------------------------------------------------------------
# Automatic security updates
# ---------------------------------------------------------------------------
#
# Installs unattended-upgrades, configures it for security-only updates,
# disables automatic reboot by default (critical with LUKS or a single
# WireGuard path), and wires Telegram notifications into the upgrade process.
# ---------------------------------------------------------------------------

AUTO_UPGRADES = pathlib.Path("/etc/apt/apt.conf.d/20auto-upgrades")
UNATTENDED_CONF = pathlib.Path("/etc/apt/apt.conf.d/51-unattended-vps")


def install_unattended_upgrades(runner: CommandRunner) -> None:
    pkgs = []
    if not _dpkg_installed(runner, "unattended-upgrades"):
        pkgs.append("unattended-upgrades")
    if not _dpkg_installed(runner, "apt-listchanges"):
        pkgs.append("apt-listchanges")
    if not pkgs:
        return
    log().step(f"Installing: {' '.join(pkgs)}")
    runner.run(["apt-get", "update", "-qq"], check=False)
    runner.run([
        "apt-get", "install", "-y", "-qq",
        "-o", "Dpkg::Options::=--force-confdef",
        "-o", "Dpkg::Options::=--force-confold",
        *pkgs,
    ])


def write_auto_upgrades(runner: CommandRunner, *, auto_reboot: bool,
                        reboot_time: str) -> None:
    os_id, _, codename, _ = detect_os()
    if not re.fullmatch(r"[a-z0-9-]+", codename):
        raise HardeningError("Unknown distribution codename")
    # Ubuntu uses Origin/Archive; Debian security repositories use Debian-Security label.
    if os_id == "debian":
        pattern = '    "origin=Debian,codename=${distro_codename},label=Debian-Security";\n    "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";'
    elif os_id == "ubuntu":
        pattern = '    "origin=Ubuntu,archive=${distro_codename}-security";\n    "origin=UbuntuESMApps,archive=${distro_codename}-apps-security";\n    "origin=UbuntuESM,archive=${distro_codename}-infra-security";'
    else:
        raise HardeningError("Unsupported automatic update distribution")
    atomic_write(pathlib.Path("/etc/apt/apt.conf.d/52-vps-hardening-periodic"),
        'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n', 0o644)
    # Use a new owned drop-in instead of replacing distro 20auto-upgrades.
    policy = (
        '// VPS Hardening v4.2 — security origins only; no automatic removal or reboot\n'
        '#clear Unattended-Upgrade::Allowed-Origins;\n#clear Unattended-Upgrade::Origins-Pattern;\n'
        'Unattended-Upgrade::Origins-Pattern {\n' + pattern + '\n};\n'
        'Unattended-Upgrade::Automatic-Reboot "false";\n'
        'Unattended-Upgrade::Remove-Unused-Kernel-Packages "false";\n'
        'Unattended-Upgrade::Remove-Unused-Dependencies "false";\n'
        'Unattended-Upgrade::Remove-New-Unused-Dependencies "false";\n'
        'Unattended-Upgrade::MinimalSteps "true";\n'
    )
    atomic_write(pathlib.Path("/etc/apt/apt.conf.d/98-vps-hardening-security"), policy, 0o644)


def verify_apt_policy(dump: str, os_id: str) -> list[dict]:
    def entries(key):
        return re.findall(r'^'+re.escape(key)+r'(?:::) ?"(.*)";$',dump,re.M)
    # apt-config dump emits a parent entry (empty) plus list child entries.
    def scalar(key):
        values = re.findall(r'^'+re.escape(key)+r' "(.*)";$',dump,re.M)
        return values[-1] if values else None
    expected={
        "ubuntu":{"origin=Ubuntu,archive=${distro_codename}-security","origin=UbuntuESMApps,archive=${distro_codename}-apps-security","origin=UbuntuESM,archive=${distro_codename}-infra-security"},
        "debian":{"origin=Debian,codename=${distro_codename},label=Debian-Security","origin=Debian,codename=${distro_codename}-security,label=Debian-Security"}
    }.get(os_id)
    patterns=set(entries("Unattended-Upgrade::Origins-Pattern"))
    legacy=entries("Unattended-Upgrade::Allowed-Origins")
    if expected is None or patterns != expected or legacy:
        raise HardeningError("Effective unattended-upgrade security origins differ from intended policy")
    for key,val in {
        "APT::Periodic::Update-Package-Lists":"1", "APT::Periodic::Unattended-Upgrade":"1",
        "Unattended-Upgrade::Automatic-Reboot":"false",
        "Unattended-Upgrade::Remove-Unused-Kernel-Packages":"false",
        "Unattended-Upgrade::Remove-Unused-Dependencies":"false",
        "Unattended-Upgrade::Remove-New-Unused-Dependencies":"false"}.items():
        if scalar(key) != val: raise HardeningError("Effective APT setting not verified: "+key)
    return [evidence("APT effective configuration","Security-only origin patterns, daily schedules, no auto-reboot/removal verified")]


def setup_auto_updates(runner: CommandRunner, opts: RunOptions,
                       info: SystemInfo, notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("Automatic security updates")
    if not prompt_yes_no("Enable security-only unattended upgrades (automatic reboot disabled)?", default=True):
        return ModuleOutcome("skipped / updates setup declined")
    install_unattended_upgrades(runner)
    write_auto_upgrades(runner, auto_reboot=False, reboot_time="")
    dump=runner.run(["apt-config", "dump"]).stdout
    checks=verify_apt_policy(dump, info.os_id)
    for unit in ("apt-daily.timer", "apt-daily-upgrade.timer"):
        runner.run(["systemctl", "enable", "--now", unit])
        if runner.capture(["systemctl", "is-active", unit]) != "active" or runner.capture(["systemctl","is-enabled",unit]) != "enabled":
            raise HardeningError(f"{unit} was not active and enabled")
        checks.append(evidence(unit,"Active and enabled"))
    return outcome("security-only APT policy and timers verified; no automatic reboot","VERIFIED",*checks)


  # ---------------------------------------------------------------------------
# Lynis
# ---------------------------------------------------------------------------

LYNIS_CRON = pathlib.Path("/etc/cron.weekly/vps-lynis-audit")


def install_lynis(runner: CommandRunner) -> None:
    if runner.exists("lynis"):
        log().info_ui("Lynis already installed.")
        return
    log().step("Installing Lynis")
    runner.run(["apt-get", "update", "-qq"], check=False)
    runner.run([
        "apt-get", "install", "-y", "-qq",
        "-o", "Dpkg::Options::=--force-confdef",
        "-o", "Dpkg::Options::=--force-confold",
        "lynis",
    ])


def write_lynis_cron() -> None:
    if _dry_skip(str(LYNIS_CRON)): return
    atomic_write(LYNIS_CRON, textwrap.dedent("""\
        #!/bin/bash
        # VPS Hardening v4.2 — weekly Lynis audit
        set -u
        LOG_DIR="/var/log/lynis"
        mkdir -p "$LOG_DIR"
        chmod 700 "$LOG_DIR"

        DATE=$(date +%Y%m%d)
        REPORT="$LOG_DIR/lynis-${DATE}.txt"
        /usr/bin/lynis audit system --cronjob --no-colors > "$REPORT" 2>&1
        RC=$?
        if [ "$RC" -ne 0 ]; then
            logger -t vps-lynis -p auth.warning "Lynis audit exited $RC; inspect report"
            exit "$RC"
        fi

        INDEX=$(grep -i "Hardening index" "$REPORT" | grep -oE '[0-9]+' | head -1)
        WARNINGS=$(grep -i "Warnings" "$REPORT" | grep -oE '[0-9]+' | head -1)

        logger -t vps-lynis -p auth.info "Lynis audit: index=${INDEX:-?} warnings=${WARNINGS:-?}"

        THRESHOLD=65
        if [ -n "${INDEX:-}" ] && [ "$INDEX" -lt "$THRESHOLD" ]; then
            logger -t vps-lynis -p auth.warning "Lynis index below threshold; inspect report"
        fi

        find "$LOG_DIR" -name "lynis-*.txt" -mtime +84 -delete 2>/dev/null || true
        exit 0
    """))
    os.chmod(LYNIS_CRON, 0o755)
    try:
        shutil.chown(LYNIS_CRON, user="root", group="root")
    except Exception:
        pass


def setup_lynis(runner: CommandRunner, opts: RunOptions,
                info: SystemInfo, notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("Module 19 — Lynis security auditing")
    install_lynis(runner)
    if not runner.exists("lynis"):
        raise HardeningError("Lynis executable not found")
    write_lynis_cron()
    checks=verify_cron_job(runner,LYNIS_CRON)
    schedule_ok=all(c["status"]=="VERIFIED" for c in checks)

    if prompt_yes_no("Run a Lynis audit now? (2-5 minutes)", default=False):
        log().step("Running Lynis audit")
        res = runner.run(["lynis", "audit", "system", "--quick", "--no-colors"],
                         check=False, timeout=900)
        out = res.stdout or ""
        idx = re.search(r"Hardening index\s*:\s*(\d+)", out)
        if res.ok and idx:
            log().ok(f"Lynis hardening index: {idx.group(1)}/100")
            notifier.send(
                f"<b>Lynis audit complete</b>\n"
                f"Hardening index: <code>{idx.group(1)}/100</code>"
            )
            return outcome("Lynis scan completed; findings require review","VERIFIED" if schedule_ok else "REVIEW",*checks,evidence("Scan",f"Exit success; index {idx.group(1)}/100 (not compliance certification)"))
        return outcome("Lynis scan result not verified","REVIEW",*checks,evidence("Scan","Exit or index not verified","REVIEW"))
    return outcome("Lynis scheduled job inspected; scan not run","VERIFIED" if schedule_ok else "REVIEW",*checks)

  # ---------------------------------------------------------------------------
# GeoIP blocking
# ---------------------------------------------------------------------------
#
# Optional. Uses xtables-addons + ipset. This is noise reduction, not a
# security boundary. Skipped by default.

GEOIP_DIR = pathlib.Path("/usr/share/xt_geoip")


def setup_geoip(runner: CommandRunner, opts: RunOptions,
                info: SystemInfo, ssh_port: str,
                notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("GeoIP policy — manual review")
    print("Geolocation is not an authentication control. Use provider/host source CIDRs and independently verify access. No firewall rule or downloader is executed.")
    return outcome("manual / GeoIP not activated","MANUAL")


  # ---------------------------------------------------------------------------
# SOPS + age secrets management
# ---------------------------------------------------------------------------

SOPS_BIN = pathlib.Path("/usr/local/bin/sops")
AGE_KEY_DIR = pathlib.Path("/root/.config/sops/age")
AGE_KEY_FILE = AGE_KEY_DIR / "keys.txt"


def install_age(runner: CommandRunner) -> None:
    if runner.exists("age-keygen"):
        return
    log().step("Installing age")
    runner.run(["apt-get", "update", "-qq"], check=False)
    runner.run(["apt-get", "install", "-y", "-qq", "age"], check=False)


def install_sops(runner: CommandRunner) -> None:
    if runner.exists("sops"):
        return
    log().info_ui("Install SOPS using a verified distro package or a pinned, signed upstream release.")
    if runner.run(["apt-cache", "show", "sops"], check=False).ok:
        runner.run(["apt-get", "install", "-y", "sops"])
    else:
        raise HardeningError("No trusted SOPS package found. Install and verify upstream manually.")


def setup_secrets(runner: CommandRunner, opts: RunOptions,
                  info: SystemInfo, notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("Module 21 — Secrets management (SOPS + age)")

    if not prompt_yes_no("Install SOPS + age for encrypted secrets?", default=False):
        log().info_ui("Secrets management skipped.")
        return outcome("skipped / secrets setup declined","SKIPPED")

    if not runner.exists("sops") and not runner.run(["apt-cache","show","sops"],check=False).ok:
        return outcome("optional SOPS package unavailable in configured repositories / skipped","SKIPPED",
                       evidence("SOPS","Use a verified distro package or signed upstream release; no unverified download or key generation","MANUAL"))
    install_age(runner)
    install_sops(runner)

    if not all(runner.exists(x) for x in ("age-keygen","sops")):
        raise HardeningError("SOPS/age executables not verified")
    runner.run(["sops","--version"])
    if AGE_KEY_DIR.is_symlink() or AGE_KEY_FILE.is_symlink():
        raise HardeningError("Unsafe age key directory/file")
    AGE_KEY_DIR.mkdir(parents=True, mode=0o700, exist_ok=True)
    if AGE_KEY_DIR.stat().st_uid != 0 or AGE_KEY_DIR.stat().st_mode & 0o077:
        raise HardeningError("Age key directory must be root-owned and private")
    existing=AGE_KEY_FILE.exists()
    if not existing:
        runner.run(["age-keygen","-o",str(AGE_KEY_FILE)])
    st=AGE_KEY_FILE.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode)!=0o600:
        raise HardeningError("Age key file must be root-owned, regular and mode 0600")
    pub=runner.run(["age-keygen","-y",str(AGE_KEY_FILE)]).stdout.strip()
    if not re.fullmatch(r"age1[0-9a-z]+",pub):
        raise HardeningError("Age public key derivation failed")
    return outcome("existing age key verified and retained" if existing else "SOPS and age key verified",
                   "PRESERVED" if existing else "VERIFIED",
                   evidence("Tools","SOPS version command succeeded; age-keygen available"),
                   evidence("Age key","Public key derivation succeeded; private key is root-owned mode 0600"))



  # ---------------------------------------------------------------------------
# Docker / Podman hardening
# ---------------------------------------------------------------------------

DOCKER_DAEMON_JSON = pathlib.Path("/etc/docker/daemon.json")


def harden_docker(runner: CommandRunner, opts: RunOptions, info: SystemInfo, notifier: TelegramNotifier) -> ModuleOutcome:
    if not info.has_docker or opts.skip_docker:
        log().info_ui("Docker absent or skipped")
        return outcome("skipped / Docker absent or disabled","SKIPPED")
    log().section("Docker — workload-aware configuration")
    log().warn_ui("Published Docker ports can bypass UFW; audit published bindings and use backend-specific policy.")
    print(runner.capture(["docker", "ps", "--format", "{{.Names}}  {{.Ports}}"]))
    if not prompt_yes_no("Add bounded default JSON log rotation if not already configured?", default=False):
        return outcome("skipped / Docker change declined","SKIPPED")
    path = DOCKER_DAEMON_JSON
    config = json.loads(path.read_text()) if path.exists() else {}
    if not isinstance(config, dict):
        raise HardeningError("Docker daemon configuration is not an object")
    if config.get("log-driver", "json-file") != "json-file":
        return outcome("non-json logging driver retained; policy review","PRESERVED",evidence("Existing logging driver","Non-json configuration observed; not overwritten"))
    old = json.dumps(config, sort_keys=True)
    options = config.setdefault("log-opts", {})
    if not isinstance(options, dict):
        raise HardeningError("Docker log-opts is not an object")
    options.setdefault("max-size", "10m")
    options.setdefault("max-file", "3")
    if json.dumps(config, sort_keys=True) == old:
        runner.run(["dockerd","--validate","--config-file",str(path)])
        return outcome("existing Docker logging configuration validated and retained","PRESERVED",
                       evidence("Docker config","Syntax validated; current containers not modified"))
    if not prompt_yes_no("Docker restart can interrupt workloads. Proceed during a maintenance window?", default=False):
        return outcome("skipped / Docker maintenance declined","SKIPPED")
    backup().register_undo("restart Docker after configuration restoration", lambda: runner.run(["systemctl", "restart", "docker"]))
    atomic_write(path, json.dumps(config, indent=2) + "\n", 0o600)
    runner.run(["dockerd", "--validate", "--config-file", str(path)])
    runner.run(["systemctl", "restart", "docker"])
    runner.run(["docker", "info"])
    saved=json.loads(path.read_text())
    if any(saved.get("log-opts",{}).get(k)!=v for k,v in options.items()):
        raise HardeningError("Docker persisted logging options not verified")
    return outcome("Docker logging defaults persisted and engine responds","VERIFIED",
                   evidence("Docker configuration","dockerd --validate succeeded; saved log opts match"),
                   evidence("Docker runtime","docker info succeeded"),
                   evidence("Existing containers","New defaults do not modify existing containers; workload verification required","MANUAL"))

  # ---------------------------------------------------------------------------
# OpenSCAP (optional)
# ---------------------------------------------------------------------------

def setup_openscap(runner: CommandRunner, opts: RunOptions,
                   info: SystemInfo, notifier: TelegramNotifier) -> ModuleOutcome:
    log().section("Module 23 — OpenSCAP CIS scan (optional)")

    if not prompt_yes_no("Install OpenSCAP and run a CIS scan?", default=False):
        return ModuleOutcome("skipped / scan declined")

    # Package names differ by distro
    pkg = None
    if info.os_id == "ubuntu":
        pkg = "ssg-ubuntu"
    elif info.os_id == "debian":
        pkg = "ssg-debian"

    if not pkg:
        log().warn_ui("No SCAP security guide available for this distro.")
        return ModuleOutcome("review / no supported SCAP package")

    runner.run(["apt-get", "update", "-qq"], check=False)
    runner.run([
        "apt-get", "install", "-y", "-qq",
        "libopenscap8", pkg,
    ], check=False)

    # Locate the datastream
    candidates = list(pathlib.Path("/usr/share/xml/scap/ssg/content").glob("*.xml"))
    if not candidates:
        log().warn_ui("SCAP datastream not found after install.")
        return ModuleOutcome("review / datastream unavailable")

    ds = candidates[0]
    scan_dir = pathlib.Path(tempfile.mkdtemp(prefix="vps-oscap-",dir="/var/log"))
    report = scan_dir / "report.html"
    results = scan_dir / "results.xml"

    log().step("Running CIS profile scan (this may take several minutes)")
    scan = runner.run([
        "oscap", "xccdf", "eval",
        "--profile", "xccdf_org.ssgproject.content_profile_cis",
        "--results", str(results),
        "--report", str(report),
        str(ds),
    ], check=False, timeout=1800)

    if scan.returncode not in (0,2) or not report.is_file() or not results.is_file() or report.stat().st_size==0 or results.stat().st_size==0:
        return ModuleOutcome("review / SCAP scan or output unavailable")
    log().info_ui(f"OpenSCAP report written: {report}; inspect findings, not certification.")
    notifier.send(
        f"<b>OpenSCAP CIS scan complete</b>\n"
        f"Report: <code>{report}</code>"
    )
    return outcome("SCAP scan completed; findings require review","VERIFIED",
                   evidence("SCAP report","Scanner returned 0 or findings exit 2; nonempty HTML/XML reports observed"))

  # ---------------------------------------------------------------------------
# v4.2 execution engine — plan/audit is intentionally disconnected from apply.
# ---------------------------------------------------------------------------
_NETWORK_GUARD = None
EXIT_FINDINGS = 4
EXIT_PARTIAL = 5

# ---------------------------------------------------------------------------
# Selected controls adopted from the working Bash 2.0/3.1 enhanced editions.
# All are opt-in and bounded to existing configuration; no boot/PAM/cloud rewrite.
# ---------------------------------------------------------------------------
FSTAB_PATH = pathlib.Path("/etc/fstab")
PROTOCOL_POLICY = pathlib.Path("/etc/modprobe.d/99-vps-hardening-protocols.conf")
LEGACY_PROTOCOLS = ("dccp","sctp","rds","tipc")
MOUNT_PROTECT = {"nodev","nosuid","noexec"}


def mount_record(runner: CommandRunner, target: str) -> Optional[tuple[str,set[str]]]:
    result=runner.run(["findmnt","-n","-r","-M",target,"-o","TARGET,FSTYPE,OPTIONS"],check=False)
    rows=result.stdout.strip().splitlines()
    if not result.ok or len(rows)!=1: return None
    fields=rows[0].split()
    if len(fields)!=3 or fields[0]!=target: return None
    return fields[1],set(fields[2].split(","))


def protected_fstab(text: str, target: str) -> Optional[str]:
    """Only modify one existing plain tmpfs entry. Do not create mounts or replace sources."""
    indices=[]
    lines=text.splitlines(keepends=True)
    for i,line in enumerate(lines):
        parts=line.split("#",1)[0].split()
        if len(parts)>=2 and parts[1]==target:
            indices.append((i,parts))
    if len(indices)!=1: return None
    i,parts=indices[0]
    if len(parts)!=6 or parts[2]!="tmpfs" or parts[0] not in ("tmpfs","none"): return None
    options=parts[3].split(",")
    options=[x for x in options if x not in ("dev","suid","exec","nodev","nosuid","noexec")]
    parts[3]=",".join(options+sorted(MOUNT_PROTECT))
    # Preserve an existing inline comment; rest of the fstab is unchanged.
    comment=lines[i].partition("#")[2].rstrip("\n")
    lines[i]="\t".join(parts)+(" #"+comment if comment else "")+"\n"
    return "".join(lines)


def protect_mount(runner: CommandRunner,target: str) -> list[dict]:
    current=mount_record(runner,target)
    if not current or current[0]!="tmpfs":
        return [evidence(target,"No separate existing tmpfs mount; no mount created","REVIEW")]
    old=current[1]
    if not prompt_yes_no(f"Protect existing {target} tmpfs with nodev,nosuid,noexec? This can break programs that execute temporary files.",default=False):
        return [evidence(target,"Operator declined","SKIPPED")]
    # Read only the exact target and preserve existing source and parameters.
    persisted=False
    if not MOUNT_PROTECT<=old:
        backup().register_undo("restore prior mount flags for "+target,
             lambda:runner.run(["mount","-o","remount,"+",".join(sorted(old)),target]))
    if FSTAB_PATH.is_file() and not FSTAB_PATH.is_symlink():
        old_fstab=FSTAB_PATH.read_text()
        config=protected_fstab(old_fstab,target)
        if config is not None:
            atomic_write(FSTAB_PATH,config)
            runner.run(["findmnt","--verify","--tab-file",str(FSTAB_PATH)])
            # Read the exact entry back and verify all three options, not just write success.
            check=protected_fstab(FSTAB_PATH.read_text(),target)
            if check is None or check!=FSTAB_PATH.read_text():
                raise HardeningError("Mount persistence verification failed")
            persisted=True
    if not MOUNT_PROTECT<=old:
        desired=(old-{"dev","suid","exec"})|MOUNT_PROTECT
        runner.run(["mount","-o","remount,"+",".join(sorted(desired)),target])
    after=mount_record(runner,target)
    if not after or after[0]!="tmpfs" or not MOUNT_PROTECT<=after[1]:
        raise HardeningError("Live mount protection was not verified for "+target)
    return [evidence(target,"Live tmpfs flags: nodev,nosuid,noexec verified"),
            evidence(target+" persistence","Existing fstab entry validated; recheck after reboot" if persisted else "No simple existing fstab entry; live protection only, review systemd mount definition","VERIFIED" if persisted else "REVIEW")]


def mount_outcome(checks: list[dict]) -> ModuleOutcome:
    if all(x["status"]=="SKIPPED" for x in checks):
        return outcome("skipped / mount changes declined","SKIPPED",*checks)
    ok=all(x["status"]=="VERIFIED" for x in checks)
    return outcome("mount flags and existing persistence verified" if ok else "mount protection evaluated; review unavailable or nonpersistent targets",
                   "VERIFIED" if ok else "REVIEW",*checks)


def setup_shared_memory(runner,opts,info,notifier):
    return mount_outcome(protect_mount(runner,"/dev/shm"))


def setup_temporary_mounts(runner,opts,info,notifier):
    # Never mount over existing /tmp data or turn /var/tmp into an ephemeral filesystem.
    return mount_outcome([check for target in ("/tmp","/var/tmp") for check in protect_mount(runner,target)])


def protocol_dry_run_blocks(output: str) -> bool:
    return any(re.fullmatch(r"\s*install\s+(?:/usr)?/bin/false\s*",line) for line in output.splitlines())


def setup_unused_protocols(runner,opts,info,notifier):
    if not all(runner.exists(x) for x in ("modprobe","modinfo","lsmod")):
        return outcome("kernel module inspection unavailable","REVIEW")
    print("  Optional unused protocols: DCCP, SCTP, RDS, TIPC. Do not disable protocols required by your workloads.")
    if not prompt_yes_no("Review and block only currently unloaded, explicitly selected optional protocol modules?",default=False):
        return outcome("skipped / protocol changes declined","SKIPPED")
    if PROTOCOL_POLICY.is_symlink():
        raise HardeningError("Unsafe protocol policy file")
    marker="# VPS Hardening — unused optional protocols"
    existing=PROTOCOL_POLICY.read_text() if PROTOCOL_POLICY.is_file() else ""
    # Only update a file previously managed by this implementation. Preserve
    # separately configured policy and every previously selected restriction.
    if existing and not existing.startswith(marker+"\n"):
        return outcome("existing protocol policy not owned by tool; untouched","REVIEW")
    prior=set(re.findall(r"(?m)^install (dccp|sctp|rds|tipc) /bin/false$",existing))
    loaded_result=runner.run(["lsmod"])
    loaded={line.split()[0] for line in loaded_result.stdout.splitlines() if line.split()}
    checks=[]
    selected=set(prior)
    for mod in LEGACY_PROTOCOLS:
        if mod in loaded or pathlib.Path("/sys/module",mod).exists():
            checks.append(evidence(mod,"Loaded/built-in or in use; not unloaded","REVIEW"))
            continue
        if mod in prior or prompt_yes_no(f"Block future modprobe loading of {mod} if available?",default=False):
            res=runner.run(["modinfo","-F","filename",mod],check=False)
            if not res.ok or not res.stdout.strip() or "(builtin)" in res.stdout:
                checks.append(evidence(mod,"Module availability/build-in status not verified; no new policy","REVIEW"))
                continue
            selected.add(mod)
        else:
            checks.append(evidence(mod,"Not selected","SKIPPED"))
    if not selected:
        return outcome("no protocol policy changes","REVIEW" if any(x["status"]=="REVIEW" for x in checks) else "SKIPPED",*checks)
    config=marker+"\n"+"".join(f"install {mod} /bin/false\nblacklist {mod}\n" for mod in sorted(selected))
    atomic_write(PROTOCOL_POLICY,config,0o644)
    after_loaded={line.split()[0] for line in runner.run(["lsmod"]).stdout.splitlines() if line.split()}
    for mod in sorted(selected):
        result=runner.run(["modprobe","-n","-v",mod],check=False)
        if mod in after_loaded or pathlib.Path("/sys/module",mod).exists() or not result.ok or not protocol_dry_run_blocks(result.stdout):
            # If the old restriction is now loaded, preserve old configuration,
            # but never imply an effective block.
            if mod not in prior:
                raise HardeningError("Effective modprobe policy verification failed for "+mod)
            checks.append(evidence(mod,"Existing policy retained but effective restriction unverified","REVIEW"))
            continue
        checks.append(evidence(mod,"Not loaded; dry-run modprobe resolves to /bin/false; persistent policy written"))
    return outcome("selected module restrictions verified" if not any(x["status"]=="REVIEW" for x in checks) else "module restrictions verified where supported; review remaining",
                   "REVIEW" if any(x["status"]=="REVIEW" for x in checks) else "VERIFIED",*checks)


def current_local_admin(runner):
    user=os.environ.get("SUDO_USER","")
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,30}",user): return None
    acct=local_account(user)
    if not acct or acct.pw_uid<1000 or "sudo" not in runner.run(["id","-nG",user]).stdout.split(): return None
    return acct


def setup_core_limits(runner,opts,info,notifier):
    acct=current_local_admin(runner)
    if not acct:
        return outcome("run as an existing local non-root sudo user to set per-user limits","REVIEW")
    if not prompt_yes_no("Disable core dumps for your local admin's future PAM login sessions only?",default=False):
        return outcome("skipped / per-user core limits declined","SKIPPED")
    user=acct.pw_name
    path=pathlib.Path("/etc/security/limits.d")/("99-vps-hardening-"+user+".conf")
    config=f"# VPS Hardening — per-user core limits\n{user} soft core 0\n{user} hard core 0\n"
    if path.is_symlink() or (path.exists() and not path.read_text().startswith("# VPS Hardening — per-user core limits\n")):
        raise HardeningError("Existing unmanaged limits policy retained")
    atomic_write(path,config,0o644)
    if path.read_text()!=config: raise HardeningError("Limits drop-in readback failed")
    # Verify actual PAM login limits in a separate local session, not the root
    # script's own shell. The fixed command runs as the target account.
    test=runner.run(["runuser","--login","--shell","/bin/sh","--command","ulimit -Sc; ulimit -Hc",user],check=False)
    checks=[evidence("Per-user limits","Configuration read back; no global PAM change")]
    if test.ok and test.stdout.strip().splitlines()[-2:]==["0","0"]:
        checks.append(evidence("Test login shell","Soft and hard core limits both 0"))
    else:
        checks.append(evidence("Test login shell","Effective limits not verified","REVIEW"))
        return outcome("core limits configured; PAM login check failed","REVIEW",*checks)
    print("  Open a fresh SSH session as the same account; run: ulimit -Sc; ulimit -Hc")
    confirmed=prompt_yes_no("Did both SSH session limits print 0?",default=False)
    checks.append(evidence("SSH session limits","Operator reported both 0" if confirmed else "Not confirmed","OPERATOR" if confirmed else "REVIEW"))
    return outcome("per-user core dump limits verified" if confirmed else "local login verified; SSH session pending","VERIFIED" if confirmed else "REVIEW",*checks)


def setup_sudo_policy(runner,opts,info,notifier):
    acct=current_local_admin(runner)
    if not acct:
        return outcome("run from an existing local non-root sudo account","REVIEW")
    if not prompt_yes_no("Disable sudo password timestamp caching for your current local administrator only? Existing NOPASSWD rules remain untouched.",default=False):
        return outcome("skipped / sudo caching policy declined","SKIPPED")
    user=acct.pw_name
    path=pathlib.Path("/etc/sudoers.d")/("99-vps-hardening-"+user)
    cfg=f"# VPS Hardening — per-user sudo timeout\nDefaults:{user} timestamp_timeout=0\n"
    if path.is_symlink() or (path.exists() and not path.read_text().startswith("# VPS Hardening — per-user sudo timeout\n")):
        raise HardeningError("Existing unmanaged sudo policy retained")
    runner.run(["visudo","-c"])
    atomic_write(path,cfg,0o440)
    runner.run(["visudo","-c"])
    listed=runner.run(["sudo","-l","-U",user]).stdout
    timeouts=re.findall(r"\btimestamp_timeout\s*=\s*(-?\d+(?:\.\d+)?)",listed)
    if not timeouts or float(timeouts[-1]) != 0.0:
        raise HardeningError("Effective sudo timestamp_timeout=0 not observed")
    print("  In a new SSH session: sudo -k; sudo -v; sudo -v. Check both validations require your password.")
    confirmed=prompt_yes_no("Did the independent password prompts work both times?",default=False)
    checks=[evidence("Sudo configuration","visudo validation and matching timestamp_timeout=0 observed"),
            evidence("Password challenge","Operator confirmed two prompts" if confirmed else "Unconfirmed; NOPASSWD/PAM policy may differ","OPERATOR" if confirmed else "REVIEW")]
    return outcome("per-user sudo timestamp policy verified" if confirmed else "sudo timestamp configured; password enforcement review","VERIFIED" if confirmed else "REVIEW",*checks)


def setup_legacy_review(runner,opts,info,notifier):
    print("  Advanced controls from the Bash editions: review unused services, scheduled-task permissions, resolver/TLS, kernel lockdown, Tailscale, account/password policy and log forwarding.")
    print("  Safe inspection only. Do not purge services, change system resolver, disable kernel module loading, or alter global PAM without workload-specific tests.")
    checks=[]
    for unit in ("avahi-daemon","cups","bluetooth","cron","systemd-resolved","tailscaled"):
        state=runner.capture(["systemctl","is-active",unit])
        checks.append(evidence(unit,state or "unavailable","REVIEW"))
    lockdown=pathlib.Path("/sys/kernel/security/lockdown")
    try:
        mode=re.search(r"\[([a-z]+)\]",lockdown.read_text())
        checks.append(evidence("Kernel lockdown","Observed "+mode.group(1) if mode else "Mode unknown","REVIEW"))
    except OSError:
        checks.append(evidence("Kernel lockdown","Unavailable","REVIEW"))
    for name in ("/etc/cron.allow","/etc/at.allow"):
        path=pathlib.Path(name)
        checks.append(evidence(name,"Allow list exists; review users and automation dependencies" if path.is_file() else "No allow list observed","REVIEW"))
    if runner.exists("resolvectl"):
        resolver=runner.run(["resolvectl","status"],check=False)
        checks.append(evidence("DNS over TLS","resolver reports +DNSOverTLS somewhere; check per-link policy and real TLS resolution" if resolver.ok and "+DNSOverTLS" in resolver.stdout else "TLS resolution not verified","REVIEW"))
    if runner.exists("tailscale"):
        res=runner.run(["tailscale","status","--json"],check=False)
        try: running=res.ok and json.loads(res.stdout).get("BackendState")=="Running"
        except (ValueError,AttributeError): running=False
        checks.append(evidence("Tailscale","Backend reports Running; independent peer traffic still needs checking" if running else "No running backend verified","REVIEW"))
    return outcome("manual / advanced service, DNS and access review; no changes","MANUAL",*checks)


MODULES = {
    "ssh": "Validate and harden effective SSH settings; verify independent login",
    "firewall": "Inspect and configure supported OCI iptables / UFW; preserve other rules",
    "ssh-cleanup": "Explicitly retire an old SSH port and verify host firewall, fresh login and external test",
    "personalize": "Create a personal sudo admin or safely remove the default Ubuntu account in one guided run",
    "sysctl": "Apply portable kernel settings (no cloud routing changes)",
    "shared-memory": "Optional existing /dev/shm tmpfs protection with live verification",
    "temporary-mounts": "Optional existing /tmp and /var/tmp tmpfs protection; never create mounts",
    "unused-protocols": "Optional restrictions of selected unloaded protocol modules",
    "core-limits": "Optional per-user core-dump limits and login verification",
    "sudo-policy": "Optional per-user sudo timestamp timeout and password-prompt verification",
    "legacy-review": "Guidance only: advanced service, DNS, lockdown and Tailscale inspection",
    "fail2ban": "Install and validate SSH intrusion prevention",
    "updates": "Enable unattended security updates; no automatic reboot by default",
    "apparmor": "Check available AppArmor and preserve existing enforcement",
    "telegram": "Optional notifications and sandboxed read-only bot",
    "crowdsec": "Optional intrusion detection; trusted package sources only",
    "livepatch": "Guidance only: Ubuntu Livepatch via official Pro client",
    "wireguard": "Experimental IPv4 VPN: scoped firewall repair and peer management",
    "fwknop": "Guidance only: SPA deferred pending future VM validation",
    "totp": "Optional per-local-admin SSH key + TOTP enrollment and guarded activation",
    "luks": "Experimental: create only a new file-backed lab LUKS volume",
    "auditd": "Optional kernel auditing; preserve existing rules",
    "rootkit": "Optional weekly rootkit checks; do not refresh trusted baseline",
    "remote-syslog": "Create forwarding example; no log transmission",
    "lynis": "Optional scheduled security audit",
    "geoip": "Guidance only: review geographic firewall access; no rules activated",
    "secrets": "Optional SOPS/age; trusted packages only",
    "docker": "Preserve daemon config, audit bindings and optional log rotation",
    "openscap": "Optional compliance scan (not certification)",
    "health": "Daily read-only VPS health and security summary to a verified private Telegram chat",
    "aide": "Optional integrity baseline, initialized after all other modules",
}
PROFILES = {
    "minimal": ("ssh", "firewall", "sysctl", "updates"),
    "balanced": ("ssh", "firewall", "sysctl", "fail2ban", "updates", "apparmor"),
    "maximum": ("ssh", "firewall", "sysctl", "fail2ban", "updates", "apparmor", "auditd", "lynis", "aide"),
    "docker": ("ssh", "firewall", "sysctl", "updates", "apparmor", "docker"),
    "custom": (),
}
EXPERIMENTAL = {"wireguard", "fwknop", "totp", "luks", "shared-memory", "temporary-mounts", "unused-protocols", "core-limits", "sudo-policy"}
CORE = {"ssh", "firewall", "sysctl", "updates", "fail2ban"}
SKIP_FLAGS = {"luks", "wireguard", "docker", "telegram", "geoip"}

def selected_modules(opts: RunOptions) -> list[str]:
    requested = (opts.modules.split(",") if opts.modules is not None else PROFILES[opts.profile])
    chosen = {item.strip().lower() for item in requested if item.strip()}
    invalid = chosen - MODULES.keys()
    if invalid:
        raise HardeningError("Unknown module(s): " + ", ".join(sorted(invalid)))
    chosen -= {name for name in SKIP_FLAGS if getattr(opts, "skip_" + name)}
    if opts.skip_telegram: chosen.discard("health")
    if {"crowdsec", "fail2ban"} <= chosen:
        raise HardeningError("Select Fail2ban OR CrowdSec, not both")
    # Order is fixed; AIDE baseline last; network applied as a single checkpoint.
    return [name for name in MODULES if name in chosen]


# Beginner guidance is separate from module execution; selection does not install,
# write, restart or enable anything. Each existing module's safety checks remain.
BEGINNER_MODULES = {
    "ssh": "Protect remote login. Keep your current port unless necessary; confirm a second key-based sudo login before disabling passwords or root access.",
    "firewall": "Inspect existing rules or add TCP/UDP allows for selected sources. Preserve OCI rules; cloud firewall and host firewall are separate.",
    "ssh-cleanup": "Close a previous SSH port with explicit confirmation, a verified alternative login and timed recovery. Inspect both IP families and separately test outside the VPS.",
    "personalize": "Create a personal local sudo user; reuse a validated selected existing public key (or keep an existing account's keys) and set a strong sudo password. Keep remote password login disabled. Once the personal account has verified MFA, run option 5 to remove Ubuntu in one guarded workflow. Advanced staged options remain available; never remove your current account.",
    "sysctl": "Apply conservative Linux kernel protection settings; no provider routing changes.",
    "shared-memory": "Protect an existing /dev/shm tmpfs with nodev, nosuid and noexec. Some programs require execution there. Verify live flags and existing fstab only.",
    "temporary-mounts": "Protect only existing separate tmpfs /tmp or /var/tmp; never create a mount or hide files. Application compatibility must be checked.",
    "unused-protocols": "Select unused optional protocol modules to block future modprobe loading. Never forcibly unload active modules; check cluster/workload requirements.",
    "core-limits": "Disable core dumps only for the current local sudo user's future PAM sessions; verify a real login. No global PAM edits.",
    "sudo-policy": "Disable sudo timestamp caching only for current local sudo user; validate sudoers and independently verify password prompts. NOPASSWD policy is not silently changed.",
    "legacy-review": "Manual checks for advanced Bash modules: unused services, cron access, DNS/TLS, kernel lockdown, Tailscale and global login policy. No broad automatic changes.",
    "fail2ban": "Temporarily block repeated failed SSH logins. Prefer it for a small VPS; do not combine with CrowdSec in this tool.",
    "updates": "Install and schedule security updates, without automatic reboot. Review pending updates and maintenance windows.",
    "apparmor": "Inspect Linux application confinement and preserve existing profiles. No blanket enforcement of new profiles.",
    "telegram": "Optional alerts to a Telegram account. Requires a bot token/chat ID; keep them private and never paste them into public logs.",
    "crowdsec": "Alternative intrusion prevention using trusted packages. Choose instead of Fail2ban; existing engines must be reviewed separately.",
    "livepatch": "Ubuntu live kernel patching information only. Requires a suitable Ubuntu Pro subscription; no subscription is attached by this script.",
    "wireguard": "Experimental IPv4 VPN on supported raw iptables-persistent hosts. Repair port/forwarding/NAT and manage device public keys; use a separate lab snapshot.",
    "fwknop": "Single-packet authorization information only; automatic access restrictions are disabled in this release.",
    "totp": "Enroll one local administrator in authenticator-based SSH MFA; require key plus code, verified unaffected recovery administrator and timed rollback. Lab validation required.",
    "luks": "Experimental encryption of a NEW lab file image only, never existing disks. Save recovery keys separately; losing them may lose access to data.",
    "auditd": "Record security-related system activity. Logs consume disk space; review existing rules and retention.",
    "rootkit": "Optional rootkit detection tools. False positives are possible; do not treat a scanner result as proof of a clean system.",
    "remote-syslog": "Example configuration for sending logs to an external server; no transmission is activated. Requires a trusted receiver and TLS review.",
    "lynis": "Audit host configuration and schedule checks. Results are recommendations, not a compliance certificate.",
    "geoip": "Guidance only: geographic blocking can affect legitimate users; prefer restricted administrative source CIDRs. No firewall rules or download generated.",
    "secrets": "Optional SOPS/age tools for protecting configuration secrets. Review trusted package availability and key backups.",
    "docker": "Review running containers and optional log rotation. Only useful with Docker installed; restarting Docker can interrupt workloads.",
    "openscap": "Optional compliance-oriented scan. Can take time and memory; a scan does not certify compliance.",
    "health": "Send a brief daily resource and security report to your existing private Telegram bot, at a time you choose. No scans or configuration changes during reports.",
    "aide": "Create or preserve a file integrity baseline after other modules. Initialize only on a known-clean host; can take significant time and storage.",
}
GUIDANCE_ONLY = {"livepatch", "fwknop", "remote-syslog", "geoip", "legacy-review"}


def print_beginner_guide(info: Optional[SystemInfo] = None) -> None:
    print("\nBEGINNER GUIDE — Read before applying any hardening")
    print("  1. This tool modifies Linux security settings; it is not an antivirus or compliance certificate.")
    print("  2. Use a disposable lab VPS first. Create a restorable snapshot and verify the provider console.")
    print("  3. Keep your first SSH session open. Test a second independent SSH login using a non-root sudo user and your existing key.")
    print("  4. A cloud firewall controls traffic outside the VPS; the host firewall controls traffic inside it. Both must allow required services.")
    print("  5. Keep your current SSH port unless you have a specific reason to change it. Do not remove existing cloud access rules until the new path works.")
    print("  6. Choose Balanced for a small VPS or guided selection to review each feature. Optional scanners may consume disk, CPU and RAM.")
    print("  7. A default-no prompt protects you from accidental changes. Selecting a module is a plan, not permission to bypass later confirmations.")
    print("  8. Each selected module prints VERIFIED, PRESERVED, REVIEW, SKIPPED, MANUAL or FAILED plus observed checks. OPERATOR identifies your independent confirmation. VERIFIED is scoped to those checks, not compliance. An exit code 4 means corrective review required.")
    print("  9. Check saved state with: sudo python3 v4.2-harden.py --status")
    print("  10. Read-only inspection: python3 v4.2-harden.py --dry-run; sudo python3 v4.2-harden.py --audit-only")
    print("  11. Personalize via --modules personalize: create a new local sudo administrator using a selected existing eligible public key or a supplied public key and local password, verify a second login, complete TOTP, then use --retire-default-account from the personal administrator. Never retire your current account.")
    print("  12. The previous SSH port must stop listening before a migration commits. Menu 9 offers guarded port retirement and firewall editing; verify a fresh login and both ports from another computer. Cloud edits remain manual.")
    print("  13. After MFA, run --retire-default-account from the personal admin; one guided run retains existing MFA and removes Ubuntu after verification.")
    print("  14. Set up a private Telegram bot, then --modules health; use --health-report for a read-only preview.")
    print("  Package installs, external cloud changes and workload state are not fully reversible by the script's config backups.")
    if info is not None:
        print_cloud_guidance(info)
    print()


def selection_prompt(question: str, choices: Sequence[str], default: str) -> str:
    """Unlike general input helpers, EOF must never choose an apply option."""
    while True:
        try:
            value = input(f"  {question} [{default}]: ").strip().lower() or default
        except EOFError as exc:
            raise HardeningError("Input closed; no hardening plan was applied.") from exc
        if value in choices:
            return value
        print("  Choose one of: " + ", ".join(choices))


def guided_modules(opts: RunOptions, info: SystemInfo, *, recommended: bool = True) -> list[str]:
    """Offer all modules, with one mutually exclusive intrusion-engine choice."""
    print("\nFULL GUIDED MODULE SELECTION" if recommended else "\nCUSTOM MODULE SELECTION")
    print("  Press Enter for the displayed default; y = include, n = skip.")
    print("  This only builds a plan. You can cancel before any apply step. For existing hardened servers, skip controls you do not want to repeat.")
    selected = []
    baseline = set(PROFILES["balanced"]) if recommended else set()
    for name in MODULES:
        if name == "crowdsec":
            continue  # offered together with Fail2ban in one exclusive choice
        if name == "fail2ban":
            print("\n  Intrusion prevention (choose just one):")
            print("    1 — Fail2ban: " + BEGINNER_MODULES["fail2ban"])
            print("    2 — CrowdSec: " + BEGINNER_MODULES["crowdsec"])
            print("    0 — Skip / keep existing configuration. This selector never uninstalls an existing engine.")
            engine = selection_prompt("Choice", ("0", "1", "2"), "1" if recommended else "0")
            if engine != "0":
                selected.append("fail2ban" if engine == "1" else "crowdsec")
            continue
        label = "GUIDANCE ONLY" if name in GUIDANCE_ONLY else "EXPERIMENTAL — LAB ONLY" if name in EXPERIMENTAL else "RECOMMENDED BASELINE" if name in baseline else "OPTIONAL"
        print(c(f"\n  {name.upper()}", Colour.BOLD) + f"  [{label}]")
        print("    " + (BEGINNER_MODULES[name] if opts.verbose else MODULES[name]))
        if (name in SKIP_FLAGS and getattr(opts, "skip_" + name)) or (name=="health" and opts.skip_telegram):
            print("    Skipped by your CLI option.")
            continue
        if name == "docker" and not info.has_docker:
            print("    Docker was not detected; this module would not install it.")
        if name == "firewall" and info.is_oracle:
            print("    OCI detected: retain provider-supplied iptables; check the VNIC NSG and subnet security list separately.")
        if prompt_yes_no(f"Include {name} in this run?", default=name in baseline):
            selected.append(name)
    opts.modules = ",".join(selected)
    opts.profile = "custom"
    return selected_modules(opts)


def interactive_plan(opts: RunOptions) -> bool:
    """Return False for a clean cancellation. No logger, lock or writes here."""
    global _DRY_RUN
    previous = _DRY_RUN
    try:
        _DRY_RUN = True
        info = select_provider(gather_system_info(ReadOnlyRunner()), opts)
    finally:
        _DRY_RUN = previous
    security_banner()
    print(f"  {provider_guide(info)[0]}  ·  {info.os_pretty_name}  ·  {info.arch}")
    mfa="managed policy" if managed_mfa_user(include_default=True) else "not verified"
    daily="not configured"
    if HEALTH_TIMER.is_file():
        read=ReadOnlyRunner()
        daily="scheduled" if read.capture(["systemctl","is-active",HEALTH_TIMER_NAME])=="active" and read.capture(["systemctl","is-enabled",HEALTH_TIMER_NAME])=="enabled" else "review timer"
    print("  SSH MFA: "+mfa+"   |   Daily health: "+daily)
    retirement_menu_task(info)
    if opts.guided:
        return bool(guided_modules(opts, info))
    while True:
        print(c("\n  HARDEN",Colour.CYAN))
        print("  [1] Guided setup      [2] Minimal         [3] Balanced")
        print("  [4] Maximum           [5] Docker          [6] Custom")
        print(c("\n  SECURE ACCESS",Colour.CYAN))
        print("  [9] SSH / Firewall    [12] SSH + TOTP      [13] Retire Ubuntu")
        print("  [16] Rotate TOTP       [17] Local accounts    [18] WireGuard VPN")
        print(c("\n  MONITOR",Colour.CYAN))
        print("  [10] Telegram bot     [14] Daily report    [15] Health now")
        print(c("\n  INSPECT",Colour.CYAN))
        print("  [7] Security audit    [8] Beginner guide   [11] Last run")
        print("  [0] Exit")
        choice = selection_prompt("Choose an action", tuple(str(n) for n in range(19)), "0")
        if choice=="18":
            opts.modules="wireguard";opts.profile="custom"
            return True
        if choice=="16":
            opts.modules="totp";opts.profile="custom";opts.rotate_totp=True
            return True
        if choice=="17":
            opts.modules="personalize";opts.profile="custom"
            return True
        if choice=="13":
            opts.modules="personalize";opts.profile="custom";opts.retirement_wizard=True
            return True
        if choice=="14":
            opts.modules="health";opts.profile="custom"
            return True
        if choice=="15":
            opts.health_report=True
            return True
        if choice == "9":
            print("\n  [1] Close previous SSH port (e.g. 22)")
            print("  [2] Configure host firewall")
            print("  [3] Both")
            print("  [0] Back")
            action=selection_prompt("Network maintenance",("0","1","2","3"),"0")
            if action=="0": continue
            opts.modules={"1":"ssh-cleanup","2":"firewall","3":"firewall,ssh-cleanup"}[action]
            opts.profile="custom"
            return True
        if choice == "10":
            opts.modules="telegram";opts.profile="custom"
            return True
        if choice == "12":
            opts.modules="totp";opts.profile="custom"
            return True
        if choice == "11":
            opts.status=True
            return True
        if choice == "0":
            return False
        if choice == "8":
            print_beginner_guide(info)
            continue
        if choice == "7":
            opts.audit_only = True
            return True
        if choice in ("1", "6"):
            return bool(guided_modules(opts, info, recommended=choice == "1"))
        opts.profile = {"2":"minimal", "3":"balanced", "4":"maximum", "5":"docker"}[choice]
        return True


class ReadOnlyRunner(CommandRunner):
    """Allow-listed inspection commands; never returns simulated successful changes."""
    def run(self, argv: Sequence[str], **kwargs) -> CommandResult:
        args = [str(x) for x in argv]
        allowed = (
            args == ["systemd-detect-virt"]
            or args == ["sshd", "-T"]
            or args[:2] in (["systemctl", "is-active"], ["systemctl", "is-enabled"])
            or args == ["ufw", "status"] or args == ["ufw", "status", "verbose"]
            or args in (["iptables", "-S", "INPUT"], ["ip6tables", "-S", "INPUT"])
            or args in (["iptables","-w","5","-S","INPUT"],["iptables","-w","5","-S","FORWARD"],["iptables","-w","5","-t","nat","-S","POSTROUTING"],["wg","show","all","listen-port"],["ip","-j","-4","route","show","default"])
            or (len(args)==7 and args[:6]==["ip","-j","-4","addr","show","dev"] and wg_name(args[6]))
            or args == ["nft", "list", "ruleset"]
            or args[:2] == ["sysctl", "-n"]
            or args == ["ss", "-H", "-ltn"]
            or args == ["lsmod"]
            or args == ["apt-config","dump"]
            or (len(args)==7 and args[:4]==["findmnt","-n","-r","-M"] and args[4] in ("/dev/shm","/tmp","/var/tmp") and args[5:]==["-o","TARGET,FSTYPE,OPTIONS"])
            or args in (["aa-status"], ["fail2ban-client","status","sshd"], ["auditctl","-s"], ["wg","show","interfaces"])
            or args == ["docker", "ps", "--format", "{{.Names}}  {{.Ports}}"]
            or args == ["dpkg-query", "-W", "-f=${Status}", "unattended-upgrades"]
        )
        if not allowed:
            raise HardeningError("Read-only mode rejected a non-inspection command")
        if not self.exists(args[0]):
            return CommandResult(args, 127)
        try:
            return super().run(args, **kwargs)
        except HardeningError:
            # Unknown and permission denied must not be reported as a pass.
            return CommandResult(args, 1)


def audit_posture(runner: CommandRunner, info: SystemInfo) -> list[dict]:
    checks = []
    def add(control, status, detail):
        checks.append({"control": control, "status": status, "detail": detail})
    cfg = runner.capture(["sshd", "-T"]) if runner.exists("sshd") else ""
    values = dict(line.split(None, 1) for line in cfg.splitlines() if len(line.split(None, 1)) == 2)
    for field, accepted, name in (
        ("passwordauthentication", {"no"}, "SSH password authentication"),
        ("permitrootlogin", {"no"}, "SSH direct root login (expected no)"),
        ("kbdinteractiveauthentication", {"no"}, "SSH global keyboard-interactive (expected no; per-user MFA may require yes)"),
        ("pubkeyauthentication", {"yes"}, "SSH public-key authentication"),
        ("permitemptypasswords", {"no"}, "SSH empty passwords"),
    ):
        value = values.get(field)
        add(name, "PASS" if value in accepted else "REVIEW" if value else "UNKNOWN", value or "Effective configuration unavailable")
    effective_ports = re.findall(r"^port (\d+)$",cfg,re.M)
    ss_result = runner.run(["ss","-H","-ltn"],check=False) if runner.exists("ss") else CommandResult([],127)
    live = listening_ports(ss_result.stdout) if ss_result.ok else set()
    port_status = "UNKNOWN" if not effective_ports or not ss_result.ok else "REVIEW" if not set(effective_ports)<=live or ("22" in live and "22" not in effective_ports) else "PASS"
    add("SSH configured/listening ports",port_status,"sshd: " + (", ".join(effective_ports) or "unknown") + "; TCP/22 listener: " + ("present" if "22" in live else "absent" if ss_result.ok else "unknown"))
    if effective_ports and "22" not in effective_ports:
        for binary, family in (("iptables","IPv4"),("ip6tables","IPv6")):
            if runner.exists(binary):
                old_rules=runner.run([binary,"-S","INPUT"],check=False)
                if not old_rules.ok:
                    add(f"Legacy TCP/22 {family} allow","UNKNOWN","Rule inspection unavailable")
                elif first_old_port_drop(old_rules.stdout,"22"):
                    add(f"Legacy TCP/22 {family} block","PASS","First INPUT rule drops new TCP/22 connections; upstream and other paths remain separate")
                elif any(simple_tcp_allow(line,"22") for line in old_rules.stdout.splitlines()):
                    add(f"Legacy TCP/22 {family} allow","REVIEW","Exact INPUT allow remains; not proof of external reachability. Review ssh-cleanup.")
    migration=read_ssh_migration()
    if migration:
        old=migration["old_port"];new=migration["new_port"]
        status="UNKNOWN" if not effective_ports or not ss_result.ok else "PASS" if old not in live and old not in effective_ports and new in live and new in effective_ports else "REVIEW"
        add(f"Recorded old TCP/{old} listener",status,"Local configured/listener comparison; external observer: "+str(migration.get("external_observation","not tested"))+" (historical, operator-reported)")
        if status=="PASS" and old!="22":
            for binary in ("iptables","ip6tables"):
                if runner.exists(binary):
                    rules=runner.run([binary,"-S","INPUT"],check=False)
                    if rules.ok and first_old_port_drop(rules.stdout,old):
                        add(f"Legacy TCP/{old} {binary} block","PASS","First INPUT rule drops new connections; external and boot persistence separate")
                    elif not rules.ok or any(simple_tcp_allow(line,old) for line in rules.stdout.splitlines()): add(f"Legacy TCP/{old} {binary} allow","REVIEW","Exact rule present or inspection unavailable; review broader rules too.")
    kind = firewall_kind(runner, info)
    # Raw rules do not prove the desired effective policy or upstream access.
    add("Host firewall", "REVIEW",
        {"ufw":"UFW active; individual rules still require review",
         "iptables":"Raw policy detected (retained); review IPv4/IPv6 and persistence",
         "native-or-custom":"Native/custom rules detected; manual review required",
         "none-detected":"No supported active filter detected, or permission denied"}[kind])
    for key, expected in (("kernel.randomize_va_space","2"),("kernel.dmesg_restrict","1"),
                          ("kernel.kptr_restrict","2"),("net.ipv4.tcp_syncookies","1"),
                          ("fs.protected_hardlinks","1"),("fs.protected_symlinks","1"),
                          ("net.ipv4.conf.all.accept_redirects","0"),("net.ipv4.conf.default.accept_redirects","0"),
                          ("net.ipv4.conf.all.accept_source_route","0"),("net.ipv4.conf.default.accept_source_route","0")):
        got = runner.capture(["sysctl", "-n", key])
        add(key, "PASS" if got == expected else "REVIEW" if got else "UNKNOWN", got or "Unavailable")
    status = runner.capture(["systemctl", "is-active", "fail2ban"])
    crowdsec = runner.capture(["systemctl", "is-active", "crowdsec"])
    if status=="active" and crowdsec=="active":
        add("Intrusion prevention","REVIEW","Both engines active; inspect overlap manually")
    elif status=="active":
        jail=runner.run(["fail2ban-client","status","sshd"],check=False)
        add("Fail2ban SSH jail","PASS" if jail.ok else "REVIEW","Jail responds; actual ban enforcement not demonstrated" if jail.ok else "SSH jail did not respond")
    elif crowdsec=="active":
        bouncer=runner.capture(["systemctl","is-active","crowdsec-firewall-bouncer"])
        add("CrowdSec services","REVIEW","Detection active; firewall bouncer "+(bouncer or "unknown")+"; actual enforcement pending")
    else: add("Intrusion prevention","REVIEW","No active engine verified")
    for timer in ("apt-daily.timer","apt-daily-upgrade.timer"):
        upd=runner.capture(["systemctl","is-enabled",timer])
        active=runner.capture(["systemctl","is-active",timer])
        add(timer,"PASS" if upd=="enabled" and active=="active" else "REVIEW",f"enabled={upd or 'unknown'}; active={active or 'unknown'}")
    if runner.exists("apt-config") and info.os_id in ("ubuntu","debian"):
        dump=runner.run(["apt-config","dump"],check=False)
        try:
            if not dump.ok: raise HardeningError("APT config unavailable")
            verify_apt_policy(dump.stdout,info.os_id)
        except HardeningError:
            add("Unattended upgrades effective policy","REVIEW","Security-only origins/periodic policy/no-reboot not fully verified")
        else:
            add("Unattended upgrades effective policy","PASS","Security-only origins, periodic settings and no auto-reboot/removal observed")
    if runner.exists("aa-status"):
        aa=runner.run(["aa-status"],check=False)
        match=re.search(r"(?m)^\s*(\d+) profiles? (?:are|is) in enforce mode\.",aa.stdout)
        enforce=int(match.group(1)) if match else 0
        add("AppArmor enforcement","PASS" if aa.ok and enforce>0 else "REVIEW",f"{enforce} enforcing profiles observed" if aa.ok and enforce>0 else "Positive enforcement profile count not verified")
    if runner.exists("auditctl"):
        a=runner.run(["auditctl","-s"],check=False)
        parsed=dict(line.split(None,1) for line in a.stdout.splitlines() if len(line.split(None,1))==2) if a.ok else {}
        add("Auditd kernel status","PASS" if parsed.get("enabled") in ("1","2") and parsed.get("lost")=="0" else "REVIEW" if parsed else "UNKNOWN","enabled="+parsed.get("enabled","unknown")+"; lost="+parsed.get("lost","unknown")+"; rule coverage not certified")
    if info.has_wireguard or runner.exists("wg"):
        wg=runner.run(["wg","show","interfaces"],check=False)
        add("WireGuard","REVIEW","Interface(s) present; peer handshake and routing require independent test" if wg.ok and wg.stdout.strip() else "No interface verified")
    if runner.exists("findmnt"):
        for target in ("/dev/shm","/tmp","/var/tmp"):
            row=mount_record(runner,target)
            if row and row[0]=="tmpfs":
                missing=MOUNT_PROTECT-row[1]
                add(target+" tmpfs protection","PASS" if not missing else "REVIEW","All three live flags present" if not missing else "Missing: "+", ".join(sorted(missing))+"; assess workload compatibility")
    add("Provider firewall / IAM", "MANUAL", "Control plane not queried; inspect manually")
    if info.has_docker:
        add("Container port policy", "REVIEW", "Review published ports and Docker backend-specific rules; UFW is insufficient")
    return checks


def emit_report(report: dict, opts: RunOptions) -> None:
    if opts.report_format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    if report.get("mode")=="last apply" and not opts.status and not opts.verbose:
        counts={}
        for item in report.get("results",[]):
            state=item.get("state","REVIEW");counts[state]=counts.get(state,0)+1
        print(c("\n  ══ RUN SUMMARY ═══════════════════════════════════════",Colour.CYAN))
        print("  "+"  |  ".join(f"{state} {count}" for state,count in sorted(counts.items())))
        for item in report.get("results",[]):
            if item.get("state") in ("FAILED","REVIEW","NOT_RUN","MANUAL"):
                print(f"  [{item['state']}] {item['module']}: {item['status']}")
        checks=report.get("checks",[])
        if checks:
            print("  Posture: "+str(sum(x.get("status")=="PASS" for x in checks))+"/"+str(len(checks))+" checks pass (review/unknown/manual not pass)")
        if report.get("note"): print("  "+report["note"])
        print("  Details: sudo python3 v4.2-harden.py --status   (or --verbose during apply)")
        return
    print(f"VPS Hardening {report.get('version',SCRIPT_VERSION)} | {report.get('mode','apply')}")
    if "provider" in report:
        print(f"Provider: {report['provider']} ({report.get('provider_evidence','unknown')})")
    if "os" in report:
        print("OS:", report["os"], "| architecture:", report.get("architecture", "unknown"))
    if "guidance" in report:
        for name, detail in report["guidance"].items():
            print(f"{name}: {detail}")
    if "modules" in report:
        for name in report["modules"]:
            print(f"  {name}: {MODULES.get(name,'')}")
    for check in report.get("checks", []):
        print(f"  [{check['status']}] {check['control']}: {check['detail']}")
    if "note" in report:
        print(report["note"])
    if "ssh_migration" in report:
        m=report["ssh_migration"]
        print(f"  SSH port transition: {m.get('old_port')} -> {m.get('new_port')}; local closure observed: {m.get('local_closed')}; external: {m.get('external_observation')}; cloud: manual review")
    if "results" in report:
        for result in report["results"]:
            print(f"  [{result.get('state','REVIEW')}] {result['module']}: {result['status']} ({result['seconds']:.1f}s)")
            for check in result.get("verification",[]):
                print(f"      [{check['status']}] {check['control']}: {check['detail']}")
            purpose=result.get("purpose") or CONTROL_PURPOSE.get(result["module"])
            if purpose: print("      Why it matters: "+purpose)
        counts={}
        for result in report["results"]:
            key=result.get("state","REVIEW")
            counts[key]=counts.get(key,0)+1
        print("  Module totals: "+", ".join(f"{state}={count}" for state,count in sorted(counts.items())))


def inspect_report(opts: RunOptions, selected: list[str]) -> int:
    global _DRY_RUN
    _DRY_RUN = True
    if opts.status:
        try:
            report = json.loads(STATE_FILE_DEFAULT.read_text())
        except FileNotFoundError:
            print(json.dumps({"mode":"status","note":"No saved apply state"}) if opts.report_format == "json" else "No saved apply state.")
            return EXIT_OK
        except (OSError, ValueError):
            print("Cannot read saved state; root access may be required.", file=sys.stderr)
            return EXIT_PREREQ
        emit_report(report, opts)
        return EXIT_OK
    runner = ReadOnlyRunner()
    info = select_provider(gather_system_info(runner), opts)
    name, console, firewall, storage, docs = provider_guide(info)
    report = {"version": SCRIPT_VERSION, "mode": "audit" if opts.audit_only else "plan",
              "provider": info.provider.value, "provider_evidence": info.provider_evidence,
              "os": info.os_pretty_name, "architecture": info.arch,
              "recognized_os": supported_os(info),
              "guidance": {"provider_name": name, "console": console, "cloud_firewall": firewall,
                           "storage": storage, "documentation": docs}}
    if opts.audit_only:
        report["checks"] = audit_posture(runner, info)
        report["note"] = "Read-only observations, NOT a compliance certification. Unknown is not a pass."
    else:
        report["modules"] = selected
        report["note"] = "Read-only module plan. Interactive choices and exact changes are evaluated at apply time. No writes, package installs, notifications or cloud API calls."
    emit_report(report, opts)
    return EXIT_FINDINGS if opts.audit_only and any(c["status"] in ("REVIEW", "UNKNOWN") for c in report["checks"]) else EXIT_OK


# The independent, root-owned recovery helper deliberately depends only on
# its own manifest/snapshots and Python standard library, not this process.
NETWORK_RECOVERY_SOURCE = r"""
import fcntl, json, os, pathlib, re, shutil, subprocess, sys
os.umask(0o077)
base = pathlib.Path(__file__).resolve().parent
with (base / "recovery.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    if (base / "committed").exists():
        sys.exit(0)
    if (base / "recovery.result.json").exists():
        sys.exit(1 if json.loads((base / "recovery.result.json").read_text()).get("errors") else 0)
    (base / "recovery.started").touch()
    errors = []
    def run(args, data=None, required=True):
        try:
            p = subprocess.run(args, input=data, text=True, timeout=60, capture_output=True)
            if p.returncode and required:
                errors.append({"command":args,"returncode":p.returncode,"stderr":p.stderr.strip()[-700:]})
            return p if p.returncode==0 else None
        except (OSError, subprocess.TimeoutExpired) as exc:
            if required:
                errors.append({"command":args,"error":type(exc).__name__})
            return None
    def runtime_directory():
        path=pathlib.Path("/run/sshd")
        if path.is_symlink() or (path.exists() and not path.is_dir()):
            errors.append({"check":"Unsafe /run/sshd"})
            return False
        return run(["install","-d","-o","root","-g","root","-m","0755","/run/sshd"]) is not None
    manifest = json.loads((base / "manifest.json").read_text())
    state = json.loads((base / "network.json").read_text())
    # Disable newly-enabled UFW before restoring original config and rules.
    if not state.get("auth_only") and state["ufw_present"] and not state["ufw_active"]:
        run(["ufw", "--force", "disable"])
    for name, record in reversed(list(manifest.items())):
        try:
            original = pathlib.Path(name)
            saved = base / "files" / name.lstrip("/")
            if original.is_symlink() or original.is_file():
                original.unlink()
            elif original.is_dir():
                shutil.rmtree(original)
            kind = record["kind"]
            if kind == "missing":
                continue
            original.parent.mkdir(parents=True, exist_ok=True)
            if kind == "symlink":
                original.symlink_to(os.readlink(saved))
            elif kind == "directory":
                shutil.copytree(saved, original, symlinks=True)
            else:
                shutil.copy2(saved, original)
            for rel, (uid, gid, mode) in record["metadata"].items():
                target = original / rel if rel != "." else original
                os.chown(target, uid, gid, follow_symlinks=False)
                if not target.is_symlink():
                    os.chmod(target, mode)
        except Exception:
            errors.append("restore " + name)
    # Restore exactly saved IPv4/IPv6 tables where available. No native nft flush.
    for binary in (() if state.get("auth_only") else ("iptables", "ip6tables")):
        snapshot = base / (binary + ".save")
        if snapshot.exists():
            run([binary + "-restore", "-w", "15"], snapshot.read_text())
    config_changed=(base/"ssh-config.changed").exists()
    activation_started=(base/"ssh-activation.started").exists()
    auth_reloaded=(base/"ssh-auth-reload.started").exists()
    # No unnecessary SSH restart for a firewall-only rollback. New apply
    # never changes enabled states or converts activation modes.
    if config_changed or activation_started or auth_reloaded:
        run(["systemctl","daemon-reload"])
        if auth_reloaded and not activation_started:
            # PAM/sshd auth-only rollback: reload daemon if running; never
            # stop original socket or change its boot mode.
            if runtime_directory() and run(["sshd","-t"]) is not None:
                active_daemon=run(["systemctl","is-active","ssh.service"],required=False)
                if active_daemon is not None and active_daemon.stdout.strip()=="active":
                    run(["systemctl","reload","ssh.service"])
                elif not state["ssh_socket"]:
                    errors.append({"check":"SSH daemon inactive after authentication rollback"})
        if activation_started:
            mode=run(["systemctl","show","-p","KillMode","--value","ssh.service"])
            if mode is None or mode.stdout.strip()!="process":
                errors.append({"check":"SSH unit KillMode not process; refused automatic service stop"})
            elif state["ssh_socket"]:
                # Both original units share listener file descriptors; stop
                # them together, restore runtime directory, start socket first.
                stopped=run(["systemctl","stop","ssh.service","ssh.socket"])
                if stopped is not None and runtime_directory() and run(["sshd","-t"]) is not None:
                    if run(["systemctl","start","ssh.socket"]) is not None and state.get("ssh_service"):
                        run(["systemctl","start","ssh.service"])
            else:
                if runtime_directory() and run(["sshd","-t"]) is not None:
                    run(["systemctl","reload-or-restart","ssh.service"])
    # Never claim restored access merely because systemctl returned zero.
    expected=set(state.get("ssh_ports",[]))
    if expected and runtime_directory():
        syntax=run(["sshd","-t"])
        effective=run(["sshd","-T"]) if syntax is not None else None
        sockets=run(["ss","-H","-ltn"])
        active=run(["systemctl","is-active","ssh.socket" if state["ssh_socket"] else "ssh.service"])
        configured=set(re.findall(r"^port ([0-9]+)$",effective.stdout,re.M)) if effective else set()
        live=set()
        if sockets:
            for row in sockets.stdout.splitlines():
                fields=row.split()
                offset=1 if fields and fields[0]=="LISTEN" else 0
                if len(fields)>=offset+4 and all(x.isdigit() for x in fields[offset:offset+2]):
                    match=re.search(r":([0-9]+)$",fields[offset+2])
                    if match: live.add(match.group(1))
        intended=base/"ssh-intended.json"
        candidate=json.loads(intended.read_text()).get("new_port") if intended.exists() else None
        unexpected_candidate=bool(candidate and candidate not in expected and candidate in live)
        if configured!=expected or not expected<=live or unexpected_candidate or active is None or active.stdout.strip()!="active":
            errors.append({"check":"Original SSH mode/config/listeners not verified",
                           "expected":sorted(expected),"configured":sorted(configured),
                           "expected_live":sorted(expected & live),"unexpected_candidate_listener":unexpected_candidate})
    (base / "recovery.result.json").write_text(json.dumps({"errors": errors}))
    sys.exit(1 if errors else 0)
"""


class NetworkGuard:
    """Timed recovery for the SSH + host-firewall checkpoint, not whole-VM rollback."""
    def __init__(self, runner: CommandRunner, bm: BackupManager, seconds: int = 600, *, auth_only=False):
        self.runner, self.bm, self.seconds = runner, bm, seconds
        self.auth_only=auth_only
        self.unit = "vps-hardening-recovery-" + uuid.uuid4().hex[:10]
        self.path = bm.session_dir
        self.deadline = 0.0

    def arm(self) -> None:
        # Snapshot original config and runtime before any network change.
        paths=[SSH_CONFIG_MAIN,SSH_CONFIG_DROPIN_DIR,SSH_SOCKET_OVERRIDE_DIR]
        if not self.auth_only:
            paths.extend([UFW_DEFAULT_DIR,pathlib.Path("/etc/default/ufw"),pathlib.Path("/etc/iptables/rules.v4"),pathlib.Path("/etc/iptables/rules.v6")])
        for path in paths:
            self.bm.backup_file(path)
        state = {
            "auth_only": self.auth_only,
            "ufw_present": self.runner.exists("ufw"),
            "ufw_active": self.runner.exists("ufw") and "Status: active" in self.runner.capture(["ufw","status"]),
            "ssh_socket": ssh_socket_active(self.runner),
            "ssh_socket_enabled": self.runner.capture(["systemctl","is-enabled","ssh.socket"]) == "enabled",
            "ssh_socket_loaded": self.runner.capture(["systemctl","show","-p","LoadState","--value","ssh.socket"]) == "loaded",
            "ssh_service": self.runner.capture(["systemctl","is-active","ssh.service"]) == "active",
            "ssh_service_enabled": self.runner.capture(["systemctl","is-enabled","ssh.service"]) == "enabled",
        }
        if not state["ssh_socket"] and not state["ssh_service"]:
            raise HardeningError("No recognized active Debian/Ubuntu SSH unit; network checkpoint refused")
        cfg,live=verified_ssh_ports(self.runner)
        if not cfg or not cfg<=live:
            raise HardeningError("Original SSH listeners cannot be verified for recovery")
        state["ssh_ports"]=sorted(cfg)
        (self.path / "network.json").write_text(json.dumps(state))
        for binary in (() if self.auth_only else ("iptables", "ip6tables")):
            if self.runner.exists(binary + "-save"):
                snapshot = self.runner.run([binary + "-save"], check=False)
                if not snapshot.ok:
                    # An unused address family can return empty output; fail closed.
                    raise HardeningError(f"Could not snapshot {binary} runtime rules")
                if "*filter\n" not in snapshot.stdout:
                    # An empty save can omit a previously unused filter table.
                    # Initialize/inspect that table before any rule mutation so
                    # the recovery helper has its original policy and chains.
                    filt=self.runner.run([binary+"-save","-t","filter"],check=False)
                    if filt.ok and "*filter\n" in filt.stdout:
                        snapshot.stdout=snapshot.stdout.rstrip()+"\n"+filt.stdout
                if snapshot.stdout.strip():
                    (self.path / (binary + ".save")).write_text(snapshot.stdout)
        if not self.runner.exists("systemd-run"):
            raise HardeningError("systemd-run required for independent recovery timer")
        helper = self.path / "network-recover.py"
        helper.write_text(NETWORK_RECOVERY_SOURCE)
        helper.chmod(0o700)
        self.runner.run(["systemd-run", f"--unit={self.unit}", f"--on-active={self.seconds}s",
                         "--timer-property=AccuracySec=1s", "/usr/bin/python3", str(helper)])
        if self.runner.capture(["systemctl","is-active",self.unit + ".timer"]) != "active":
            raise HardeningError("Recovery timer not verified active")
        self.deadline = time.monotonic() + self.seconds
        log().warn_ui(f"Independent recovery armed for {self.seconds // 60} minutes. Finish SSH/firewall verification promptly.")
        log().info_ui(f"Recovery helper: {helper}")

    def ensure_active(self) -> None:
        if (self.path / "recovery.started").exists() or time.monotonic() >= self.deadline - 15:
            raise HardeningError("Network recovery window expired; do not continue changing access")

    @contextlib.contextmanager
    def operation(self):
        """Recovery and configuration mutation share a lock. Never hold it for operator input."""
        with (self.path / "recovery.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.ensure_active()
            yield

    def bound_timeout(self, timeout: Optional[int]) -> float:
        remaining = self.deadline - time.monotonic() - 15.0
        if remaining <= 1:
            raise HardeningError("Insufficient time before network recovery; refusing command")
        return min(float(timeout) if timeout is not None else remaining, remaining)

    def confirm(self) -> None:
        self.ensure_active()
        with (self.path / "recovery.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.ensure_active()
            (self.path / "committed").touch()
        self.bm.commit()
        try:
            # Committed marker is already persisted; timer helper won't restore.
            self.runner.run(["systemctl","stop",self.unit + ".timer"], check=False)
        except HardeningError:
            log().warn_ui("Timer stop not verified; committed marker prevents recovery.")
        log().ok("Network checkpoint committed after independent connectivity confirmation.")

    def recover(self) -> bool:
        self.runner.run(["systemctl","stop",self.unit + ".timer"], check=False)
        try:
            result = self.runner.run(["/usr/bin/python3", str(self.path / "network-recover.py")],
                                     timeout=300, check=False)
            receipt = json.loads((self.path / "recovery.result.json").read_text())
            for item in receipt.get("errors",[]):
                if isinstance(item,dict):
                    print("  [RECOVERY REVIEW] "+(" ".join(item.get("command",[])) or str(item.get("check","recovery failure")))+
                          (f" rc={item['returncode']}" if "returncode" in item else ""))
                else:
                    print("  [RECOVERY REVIEW] "+str(item))
            return result.ok and not receipt.get("errors")
        except (OSError, ValueError, HardeningError):
            return False


def _run_network(runner: CommandRunner, opts: RunOptions, info: SystemInfo,
                 chosen: list[str], notifier: TelegramNotifier) -> tuple[str, list[dict]]:
    global BACKUP, _NETWORK_GUARD
    if not runner.exists("sshd"):
        raise HardeningError("OpenSSH server must already be installed and reachable")
    initial_mode=ssh_activation_mode(runner)
    if not sshd_test(runner):
        raise HardeningError("Existing SSH syntax invalid; restore console access before applying")
    initial_config,initial_live=verified_ssh_ports(runner)
    if not initial_config or not initial_config<=initial_live:
        raise HardeningError("Existing configured SSH listeners do not match runtime; inspect before applying")
    verify_managed_ssh_listeners(runner,initial_config,initial_mode)
    ssh_port = current_ssh_port(runner)
    results = []
    # Install UFW only if requested and no existing firewall detected; package
    # changes cannot be reversed by config rollback.
    if "firewall" in chosen and firewall_kind(runner, info) == "none-detected" and not runner.exists("ufw"):
        if not (info.has_docker or info.has_tailscale or info.has_wireguard) and prompt_yes_no("Install UFW package (configuration is a separate step)?", default=False):
            ensure_ufw_installed(runner)
    if not runner.exists("sshd"):
        raise HardeningError("OpenSSH server must already be installed and reachable")
    # Ubuntu/Debian may not create /run/sshd until SSH is started; test before changing.
    bm = init_backup(runner)
    guard = NetworkGuard(runner, bm)
    try:
        guard.arm()
    except BaseException:
        runner.run(["systemctl","stop",guard.unit + ".timer"], check=False)
        BACKUP = None
        raise
    try:
        _NETWORK_GUARD = guard
        migration = None
        cleanup_status = None
        for name in ("ssh", "firewall", "ssh-cleanup"):
            if name not in chosen:
                continue
            started = time.monotonic()
            module_result=None
            if name == "ssh":
                module_result=harden_ssh(runner, opts, info, notifier)
                ssh_port = getattr(opts, "_ssh_port", ssh_port)
            elif name == "firewall":
                module_result=configure_ufw(runner, opts, info, ssh_port, notifier)
            else:
                old = getattr(opts,"_ssh_previous_port",None) or prompt_input("Previous SSH port to close",default=read_ssh_migration().get("old_port","22"),validate=lambda x:x.isdigit() and 1<=int(x)<=65535)
                if not getattr(opts,"_ssh_previous_port",None):
                    cfg,live=verified_ssh_ports(runner)
                    alternative=sorted((cfg & live)-{str(int(old))},key=int)
                    if alternative and (ssh_port==str(int(old)) or len(alternative)>1):
                        ssh_port=selection_prompt("Verified configured/listening SSH port to KEEP",tuple(alternative),alternative[0])
                if not getattr(opts,"_ssh_new_ingress_persisted",True):
                    module_result=outcome("previous port retained: new firewall rule boot persistence unverified","REVIEW",
                                          evidence("SSH retirement","Do not remove old access until new host rule persistence verified","REVIEW"))
                else:
                    module_result,migration = retire_ssh_port(runner,info,ssh_port,old)
            guard.ensure_active()
            item=checked_result(name,module_result,time.monotonic()-started)
            results.append(item)
            # The final success is emitted only after the shared checkpoint commits.
            for check in item["verification"]:
                print(f"    [{check['status']} — checkpoint pending] {check['control']}: {check['detail']}")
        previous = getattr(opts,"_ssh_previous_port",None)
        if previous is not None:
            if migration is None:
                # Offer closure even if the SSH port was just migrated.
                if "ssh-cleanup" not in chosen:
                    if getattr(opts,"_ssh_new_ingress_persisted",True):
                        extra,migration=retire_ssh_port(runner,info,ssh_port,previous)
                    else:
                        extra=outcome("previous port retained: new firewall rule boot persistence unverified","REVIEW",evidence("SSH retirement","Verify persistence before removing old access","REVIEW"))
                    results.append(checked_result("ssh-cleanup",extra,0))
                if migration is None:
                    cfg,live=verified_ssh_ports(runner)
                    migration={"old_port":previous,"new_port":ssh_port,"local_closed":previous not in cfg and previous not in live,"host_cleanup":"retirement declined or unresolved","external_observation":"not tested","cloud":"manual review"}
                    print(f"  [REVIEW] Previous TCP/{previous} retirement not completed; new verified access is retained.")
        if migration is not None:
            cfg,live=verified_ssh_ports(runner)
            if migration["new_port"] not in cfg or migration["new_port"] not in live:
                raise HardeningError("Active SSH endpoint missing before checkpoint commit")
            if migration["local_closed"]:
                require_local_port_closure(runner,migration["old_port"],migration["new_port"])
                print(f"  VERIFIED LOCALLY: TCP/{migration['old_port']} not configured or listening; TCP/{migration['new_port']} configured and listening.")
            else:
                print(f"  REVIEW: TCP/{migration['old_port']} listener unresolved; no claim of local closure.")
            opts._ssh_migration=migration
            print("  External observation: "+migration["external_observation"]+"; provider firewall remains manual.")
        guard.confirm()
    except BaseException:
        _NETWORK_GUARD = None
        if guard.recover():
            log().warn_ui("Network recovery helper completed; independently verify access.")
        else:
            log().err_ui(f"Network recovery may be incomplete; use console and {guard.path}")
        raise
    finally:
        _NETWORK_GUARD = None
        BACKUP = None
    if getattr(opts,"_ssh_migration",None):
        try: record_ssh_migration(opts._ssh_migration)
        except (OSError,HardeningError):
            log().warn_ui("Network changes committed, but could not save migration history; retain console and review state.")
            opts._ssh_migration["history"]="not saved / review"
        # Record cloud/external limitations without pretending the external observation is automated.
        for item in results:
            if item["module"] in ("ssh","ssh-cleanup"):
                skipped=item["state"]=="SKIPPED"
                item["migration"]=dict(opts._ssh_migration)
                item["verification"].append(evidence("Final local port transition",
                    (f"TCP/{opts._ssh_migration['old_port']} absent; TCP/{opts._ssh_migration['new_port']} configured/listening" if opts._ssh_migration["local_closed"] else "Old listener unresolved"),"VERIFIED" if opts._ssh_migration["local_closed"] else "REVIEW"))
                observation=opts._ssh_migration["external_observation"]
                item["verification"].append(evidence("External observation",observation,
                    "OPERATOR" if observation.startswith("old unreachable") else "REVIEW"))
                if not skipped and (not opts._ssh_migration["local_closed"] or not observation.startswith("old unreachable") or opts._ssh_migration.get("history")=="not saved / review"):
                    item["state"]="REVIEW"
                item["verification"].append(evidence("Provider ingress","Cloud-side rules not modified","MANUAL"))
    for item in results: show_module_result(item,detailed=opts.verbose)
    return ssh_port, results


# ---------------------------------------------------------------------------
# SSH MFA: selected local administrator only, key + TOTP, timed recovery.
# ---------------------------------------------------------------------------
PAM_SSHD = pathlib.Path("/etc/pam.d/sshd")
PAM_COMMON_AUTH = pathlib.Path("/etc/pam.d/common-auth")
TOTP_START = "# BEGIN VPS HARDENING MANAGED TOTP"
TOTP_END = "# END VPS HARDENING MANAGED TOTP"


def mfa_username(name):
    return bool(re.fullmatch(r"[a-z][a-z0-9_-]{0,30}",name)) and name not in {"root","daemon","nobody","vpsbot"}


def totp_pam_block(user):
    if not mfa_username(user): raise HardeningError("Invalid local MFA account")
    # Non-target skips exactly the OTP module, continuing original common-auth.
    # Target's OTP success terminates auth successfully; all other OTP states
    # fail closed. No nullok, no owner/permission relaxation, no password bypass
    # for other users. SSH still requires publickey first via Match User.
    # OpenSSH may establish credentials on a fresh PAM handle without the
    # auth result cache. pam_succeed_if's setcred returns PAM_IGNORE, not an
    # authentication error; permit it to proceed to the authenticator's
    # successful NO-OP setcred hook. Critically, IGNORE does NOT skip OTP in
    # the authentication phase. Unknown/failed OTP still dies closed.
    return (f"{TOTP_START}\n"
            f"auth [success=1 auth_err=ignore ignore=ignore default=die] pam_succeed_if.so quiet user != {user}\n"
            "auth [success=done default=die] pam_google_authenticator.so noskewadj\n"
            f"{TOTP_END}\n")


def totp_ssh_block(user):
    if not mfa_username(user): raise HardeningError("Invalid local MFA account")
    return (f"{TOTP_START}\n"
            f"Match User {user}\n"
            "    AuthenticationMethods publickey,keyboard-interactive:pam\n"
            "    PubkeyAuthentication yes\n"
            "    PasswordAuthentication no\n"
            "    KbdInteractiveAuthentication yes\n"
            f"{TOTP_END}\n")


def without_managed_totp(text,block):
    if TOTP_START not in text and TOTP_END not in text: return text,False
    if text.count(TOTP_START)!=1 or text.count(TOTP_END)!=1 or block not in text:
        raise HardeningError("Existing/custom TOTP managed block differs; manual review required")
    return text.replace(block,"",1),True


def pam_auth_lines(text):
    return [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def build_totp_pam(original,common_auth,user):
    block=totp_pam_block(user)
    legacy=block.replace("auth_err=ignore ignore=ignore default=die","auth_err=ignore default=die")
    if legacy in original:
        raise HardeningError("Legacy v4.2.7/4.2.8 PAM policy is still active; verify original recovery checkpoint via console before reactivating MFA with this version")
    base,existing=without_managed_totp(original,block)
    lines=pam_auth_lines(base)
    includes=[line for line in lines if line.startswith("@include ")]
    auth=[line for line in lines if re.match(r"^-?auth\s",line)]
    if auth or includes.count("@include common-auth")!=1 or any(x not in {"@include common-auth","@include common-account","@include common-session","@include common-password"} for x in includes):
        raise HardeningError("Nonstandard SSH PAM authentication stack; refusing automatic MFA")
    allowed={"pam_unix.so","pam_deny.so","pam_permit.so","pam_cap.so"}
    common=pam_auth_lines(common_auth)
    if not common or any(not re.match(r"^-?auth\s",line) for line in common):
        raise HardeningError("Nonstandard common-auth includes; refusing automatic MFA")
    for line in common:
        mods=re.findall(r"(?:^|\s)([A-Za-z0-9_.-]+\.so)(?:\s|$)",line)
        if len(mods)!=1 or mods[0] not in allowed:
            raise HardeningError("Existing custom/common-auth policy not bypassed by TOTP")
    if not any("pam_unix.so" in line for line in common):
        raise HardeningError("Standard local PAM password stack not verified")
    # Keep the original common-auth and all account/session/password rules.
    new,count=re.subn(r"(?m)^([ \t]*@include[ \t]+common-auth[ \t]*)$",lambda m:block+m.group(1),base)
    if count!=1: raise HardeningError("Cannot locate exact SSH PAM common-auth include")
    if existing and new != original:
        raise HardeningError("Existing managed TOTP PAM block is not immediately before common-auth; manual review required")
    return new,existing


def build_totp_sshd(original,dropins,user):
    block=totp_ssh_block(user)
    base,existing=without_managed_totp(original,block)
    if existing and not original.rstrip().endswith(block.rstrip()):
        raise HardeningError("Existing managed SSH Match block is not at EOF; manual review required")
    for content in [base,*dropins]:
        for line in content.splitlines():
            directive=line.split("#",1)[0].strip()
            if not directive: continue
            if re.match(r"(?i)^Match\b",directive):
                raise HardeningError("Custom SSH Match policy detected; automatic per-user MFA refused")
            if re.match(r"(?i)^Include\b",directive) and directive.split()[1:]!=["/etc/ssh/sshd_config.d/*.conf"]:
                raise HardeningError("Custom SSH Include policy detected; automatic MFA refused")
    return base.rstrip()+"\n\n"+block,existing


def ssh_context_values(runner,user,port):
    source=admin_source_cidr() or "127.0.0.1/32"
    addr=str(ipaddress.ip_network(source,strict=False).network_address)
    result=runner.run(["sshd","-T","-C",f"user={user},host=localhost,addr={addr},lport={port}"])
    values={}
    for line in result.stdout.splitlines():
        parts=line.split(None,1)
        if len(parts)!=2: continue
        key,value=parts
        # sshd -T can print a separate line for each AllowUsers entry.
        if key=="allowusers" and key in values:
            values[key]+=" "+value
        else:
            values[key]=value
    return values


def mfa_effective(values, enabled):
    return (values.get("usepam")=="yes" and values.get("pubkeyauthentication")=="yes" and
            values.get("passwordauthentication")=="no" and values.get("authorizedkeyscommand")=="none" and
            values.get("trustedusercakeys")=="none" and
            values.get("kbdinteractiveauthentication")==("yes" if enabled else "no") and
            (values.get("authenticationmethods")=="publickey,keyboard-interactive:pam" if enabled else
             values.get("authenticationmethods") in ("any","publickey")))


def totp_secret_file(account):
    home=pathlib.Path(account.pw_dir)
    if home.is_symlink() or not home.is_dir() or home.stat().st_uid!=account.pw_uid:
        raise HardeningError("Account home ownership/path unverified")
    return home/".google_authenticator"


def validate_totp_secret(account):
    # Upstream google-authenticator and its PAM module can create/replace
    # the private file with 0400. Both 0400 and 0600 are secure; never chmod,
    # chown, regenerate or follow links just to satisfy a validation check.
    path=totp_secret_file(account)
    try:
        homefd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    except OSError as exc:
        raise HardeningError("Authenticator home could not be securely opened") from exc
    try:
        home_st=os.fstat(homefd)
        if home_st.st_uid!=account.pw_uid or home_st.st_mode&0o022:
            raise HardeningError("Authenticator home must belong to the selected account and not be group/other writable")
        try:
            fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=homefd)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise HardeningError("Authenticator secret could not be safely opened; inspect path locally") from exc
        try:
            st=os.fstat(fd)
            mode=stat.S_IMODE(st.st_mode)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:
                raise HardeningError("Authenticator secret must be a regular file with one link; no overwrite")
            if st.st_uid!=account.pw_uid:
                raise HardeningError("Authenticator secret owner is not the selected administrator; no overwrite")
            if mode not in (0o400,0o600):
                raise HardeningError(f"Authenticator secret permissions {mode:04o} rejected; expected 0400 or 0600; no overwrite")
            if not 0<st.st_size<=16384:
                raise HardeningError("Authenticator secret size invalid; no overwrite")
            try:
                lines=os.read(fd,16385).decode("ascii").splitlines()
            except UnicodeError:
                raise HardeningError("Authenticator secret has invalid encoding; no overwrite") from None
            if not lines or not re.fullmatch(r"[A-Z2-7]{16,128}",lines[0]) or '" TOTP_AUTH' not in lines:
                raise HardeningError("Existing authenticator secret is not a verified TOTP enrollment")
            return True
        finally:
            os.close(fd)
    finally:
        os.close(homefd)


def choose_totp_account(runner,label,default=None):
    name=prompt_input(label,default=default,validate=mfa_username)
    account=local_account(name)
    if not account or account.pw_uid<1000 or "sudo" not in runner.capture(["id","-nG",name]).split():
        raise HardeningError("TOTP requires a verified non-root local sudo administrator")
    return account


def mfa_login_check(user,port,factor):
    print("  From a NEW terminal, use the SAME previously verified private key (replace both placeholders).")
    print(f'    ssh -v -o ControlMaster=no -o ControlPath=none -o IdentitiesOnly=yes -i "<existing-private-key>" -o PreferredAuthentications=publickey,keyboard-interactive -p {port} {user}@<VPS-address>')
    print("  For MFA, look for partial publickey success, enter the fresh code, and verify the shell really opens.")
    print("  If an authenticator code was just used, wait for the next fresh code before connecting.")
    print("  Verify the "+factor+" login and run: whoami; sudo -k; sudo -v; sudo id -u")
    print("  Confirm the correct user and sudo id 0. Keep your active working session and recovery console open.")
    return prompt_yes_no("Did the independent login and sudo succeed with the requested authentication?",default=False)


def pam_totp_module_available():
    return any(path.is_file() for root in ("/lib","/usr/lib") for path in pathlib.Path(root).glob("*/security/pam_google_authenticator.so")) or any(pathlib.Path(root,"security","pam_google_authenticator.so").is_file() for root in ("/lib","/usr/lib"))


def verify_root_config(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_uid!=0 or path.stat().st_mode & 0o022:
        raise HardeningError("Nonstandard/non-root-owned or writable SSH/PAM configuration")


def read_totp_configuration(user):
    for path in (PAM_SSHD,PAM_COMMON_AUTH,SSH_CONFIG_MAIN):
        verify_root_config(path)
    dropins=[]
    for path in sorted(SSH_CONFIG_DROPIN_DIR.glob("*.conf")):
        verify_root_config(path)
        dropins.append(path.read_text())
    pam,pam_existing=build_totp_pam(PAM_SSHD.read_text(),PAM_COMMON_AUTH.read_text(),user)
    ssh,ssh_existing=build_totp_sshd(SSH_CONFIG_MAIN.read_text(),dropins,user)
    if pam_existing!=ssh_existing:
        raise HardeningError("Partial/custom existing MFA configuration; review manually")
    return pam,ssh,ssh_existing


def single_admin_file():
    return SSH_CONFIG_DROPIN_DIR/"01-vps-hardening-sole-admin.conf"


def single_admin_content(user):
    if not valid_personal_username(user):
        raise HardeningError("Sole SSH administrator must be an eligible personal account, not a default/system user")
    return "# VPS Hardening managed sole SSH administrator\nAllowUsers "+user+"\n"


def verify_root_ssh_directory():
    if SSH_CONFIG_DROPIN_DIR.is_symlink() or not SSH_CONFIG_DROPIN_DIR.is_dir():
        raise HardeningError("Unverified SSH drop-in directory")
    directory=SSH_CONFIG_DROPIN_DIR.stat()
    if directory.st_uid!=0 or directory.st_mode&0o022:
        raise HardeningError("SSH drop-in directory is not securely root controlled")


def verify_no_other_allowusers(user):
    """Refuse to extend or override custom access policy. AllowUsers is additive."""
    managed=single_admin_file()
    verify_root_ssh_directory()
    for path in [SSH_CONFIG_MAIN,*sorted(SSH_CONFIG_DROPIN_DIR.glob("*.conf"))]:
        verify_root_config(path)
        content=path.read_text()
        if path==managed:
            if content!=single_admin_content(user):
                raise HardeningError("Existing sole-admin SSH policy differs; refusing replacement")
            continue
        for raw in content.splitlines():
            directive=raw.split("#",1)[0].strip()
            if re.match(r"(?i)^AllowUsers(?:\s|=)",directive):
                raise HardeningError("Existing unmanaged AllowUsers policy; inspect and reconcile manually, not overwritten")


def exclusive_admin_policy(runner,user,port):
    path=single_admin_file()
    if not path.exists() and not path.is_symlink():
        return False
    verify_root_config(path)
    if path.read_text()!=single_admin_content(user):
        raise HardeningError("Sole-admin SSH configuration is not the selected user's managed policy")
    verify_no_other_allowusers(user)
    for name in (user,"root","ubuntu"):
        if name=="ubuntu" and local_account("ubuntu") is None:
            continue
        values=ssh_context_values(runner,name,port)
        if values.get("allowusers","").split()!=[user]:
            return False
        if name==user and not mfa_effective(values,True):
            return False
    return True


def require_managed_totp(runner,account,port):
    if not sshd_test(runner):
        raise HardeningError("SSH configuration syntax is not verified")
    _,_,existing=read_totp_configuration(account.pw_name)
    if not existing or not mfa_effective(ssh_context_values(runner,account.pw_name,port),True):
        raise HardeningError("Complete and verify managed SSH key-plus-TOTP for the replacement administrator first")
    if not pam_totp_module_available() or not validate_totp_secret(account):
        raise HardeningError("Authenticator module or owner-only enrollment missing")
    cfg,live=verified_ssh_ports(runner)
    if cfg!={str(port)} or not cfg<=live:
        raise HardeningError("Retained SSH port/configuration/listener not verified")
    verify_managed_ssh_listeners(runner,cfg,ssh_activation_mode(runner))


def finalize_single_admin(runner,opts,info,port,*,prechecked=False):
    global _NETWORK_GUARD
    log().section("Finalize sole personal SSH administrator")
    if opts.modules!="personalize":
        raise HardeningError("Run --modules personalize alone from the personal administrator")
    caller=os.environ.get("SUDO_USER","")
    account=local_account(caller) if caller else None
    if not account or account.pw_uid<1000 or not valid_personal_username(caller) or account.pw_name!=caller:
        raise HardeningError("Log in directly as the replacement personal sudo account first")
    if "sudo" not in runner.run(["id","-nG",caller]).stdout.split():
        raise HardeningError("Replacement account is not a verified local sudo administrator")
    require_managed_totp(runner,account,port)
    verify_no_other_allowusers(caller)
    if single_admin_file().exists() or single_admin_file().is_symlink():
        if not exclusive_admin_policy(runner,caller,port):
            raise HardeningError("Existing single-admin policy does not match effective configuration")
        if not mfa_login_check(caller,port,"fresh SSH key PLUS authenticator code"):
            return outcome("existing sole-admin access not independently confirmed","REVIEW")
        return outcome("sole-admin SSH policy already active / fresh MFA login confirmed","PRESERVED",
                       evidence("Exclusive SSH policy","Only the selected personal MFA account is permitted"),
                       evidence("Independent login and sudo","Confirmed by operator","OPERATOR"))
    print("  This will deny NEW SSH sessions for every account except your personal MFA administrator.")
    print("  Existing sessions, local console logins and system/service accounts are not forcibly removed.")
    print("  SSH port, firewall and cloud policies remain unchanged. Review any SSH-based automation first.")
    print("  You MUST have a tested serial console login as the personal administrator with local password and sudo.")
    print("  A console that only works via ubuntu is not sufficient. Keep this console, a verified snapshot and recovery codes ready.")
    if not prechecked and not prompt_yes_no("Have you tested that personal console login and sudo, and made a recoverable snapshot independent of ubuntu?",default=False):
        return outcome("skipped / console and snapshot not verified","SKIPPED")
    if not prechecked and not mfa_login_check(caller,port,"SSH key PLUS fresh authenticator code"):
        return outcome("skipped / personal MFA login and sudo not verified","SKIPPED")
    if not prechecked and not prompt_yes_no("Allow only this personal administrator over SSH (blocks other SSH users and automation)?",default=False):
        return outcome("skipped / exclusive access declined","SKIPPED")
    bm=backup()
    guard=NetworkGuard(runner,bm,auth_only=True)
    try:
        guard.arm()
    except BaseException:
        runner.run(["systemctl","stop",guard.unit+".timer"],check=False)
        raise
    try:
        _NETWORK_GUARD=guard
        ssh_marker("ssh-config.changed")
        atomic_write(single_admin_file(),single_admin_content(caller),0o644)
        if not sshd_test(runner) or not exclusive_admin_policy(runner,caller,port):
            raise HardeningError("Exclusive SSH allowlist/effective MFA verification failed")
        activate_ssh_configuration(runner,{str(port)},listener_change=False)
        if not exclusive_admin_policy(runner,caller,port):
            raise HardeningError("Exclusive access policy could not be verified after reload")
        print("  Wait for a new authenticator code if the previous code was just used.")
        if not mfa_login_check(caller,port,"SSH key PLUS fresh authenticator code after access restriction"):
            raise HardeningError("Fresh sole-administrator MFA login not confirmed")
        if local_account("ubuntu") is not None:
            print("  From a new terminal, test the former default Ubuntu SSH login ONCE with its known valid key.")
            print(f"    ssh -o ControlMaster=no -o ControlPath=none -o PreferredAuthentications=publickey -p {port} ubuntu@<VPS-address>")
            print("  It must be refused. Do not repeat attempts (Fail2ban can ban your source).")
            if not prompt_yes_no("Was a fresh ubuntu SSH login denied?",default=False):
                raise HardeningError("Default-account SSH denial was not confirmed")
        guard.confirm()
    except BaseException:
        _NETWORK_GUARD=None
        try:
            restored=guard.recover()
        except Exception:
            restored=False
        finally:
            # Independent helper owns auth recovery. Never overwrite its result
            # with the generic module rollback.
            bm.commit()
        if not restored:
            log().err_ui(f"Sole-admin recovery incomplete; use provider console and {guard.path}")
        raise
    finally:
        _NETWORK_GUARD=None
    print("  Personal MFA administrator is now the only allowed SSH account. Existing ubuntu sessions are not killed.")
    print("  Ubuntu SSH is blocked. Close its sessions before removing the account.")
    return outcome("sole personal MFA administrator allowed via SSH; old account retained for staged removal","VERIFIED",
                   evidence("Exclusive SSH policy","Exact managed AllowUsers entry; effective key plus TOTP checked"),
                   evidence("Independent login and sudo","Selected administrator confirmed after reload","OPERATOR"),
                   evidence("Existing default SSH login","Denied by effective allowlist and test when account present","OPERATOR"),
                   evidence("Recovery","Independent personal console and snapshot confirmed before commit","OPERATOR"))


# Read-only-to-host PAM dispatch probe for the exact generated auth stack.
# It deliberately performs cold pam_setcred on a separate process/handle:
# never pam_authenticate, never the operator's OTP or real SSH PAM service.
PAM_CREDENTIAL_PROBE_SOURCE = r"""
import ctypes as c
import os
import sys

PAM_ESTABLISH_CRED=2
PAM_CONV_ERR=19
CALLBACK=c.CFUNCTYPE(c.c_int,c.c_int,c.c_void_p,c.c_void_p,c.c_void_p)
@CALLBACK
def deny_conversation(count,messages,response,appdata):
    return PAM_CONV_ERR
class Conv(c.Structure):
    _fields_=[("conv",CALLBACK),("appdata_ptr",c.c_void_p)]
try:
    lib=c.CDLL("libpam.so.0")
    start=lib.pam_start_confdir
except (OSError,AttributeError):
    print("PAM_PROBE_UNAVAILABLE")
    sys.exit(2)
start.argtypes=[c.c_char_p,c.c_char_p,c.POINTER(Conv),c.c_char_p,c.POINTER(c.c_void_p)]
start.restype=c.c_int
lib.pam_setcred.argtypes=[c.c_void_p,c.c_int]
lib.pam_setcred.restype=c.c_int
lib.pam_end.argtypes=[c.c_void_p,c.c_int]
lib.pam_end.restype=c.c_int
handle=c.c_void_p()
conv=Conv(deny_conversation,None)
rc=start(b"vps-hardening-credential-probe",os.fsencode(sys.argv[2]),c.byref(conv),os.fsencode(sys.argv[1]),c.byref(handle))
if rc!=0 or not handle:
    print("PAM_START_FAILED:"+str(rc))
    sys.exit(1)
rc=lib.pam_setcred(handle,PAM_ESTABLISH_CRED)
end=lib.pam_end(handle,rc)
if rc!=0 or end!=0:
    print("PAM_SETCRED_FAILED:"+str(rc)+":"+str(end))
    sys.exit(1)
print("PAM_SETCRED_OK")
"""


def verify_pam_credential_establishment(runner,user,accounts):
    # Same candidate authentication rules, expanded from the validated standard
    # common-auth include. Private alternate service, no host PAM edits.
    verify_root_config(PAM_COMMON_AUTH)
    content=totp_pam_block(user)+PAM_COMMON_AUTH.read_text()
    with tempfile.TemporaryDirectory(prefix="vps-hardening-pam-probe-") as td:
        service=pathlib.Path(td)/"vps-hardening-credential-probe"
        service.write_text(content)
        service.chmod(0o600)
        for account in accounts:
            result=runner.run(["/usr/bin/python3","-I","-c",PAM_CREDENTIAL_PROBE_SOURCE,td,account],
                              check=False,timeout=20)
            marker=result.stdout.strip()
            if result.ok and marker=="PAM_SETCRED_OK":
                continue
            if marker=="PAM_PROBE_UNAVAILABLE":
                raise HardeningError("Isolated pam_start_confdir/pam_setcred preflight unavailable; refusing untested automatic TOTP activation on this platform")
            safe=re.fullmatch(r"PAM_(?:START|SETCRED)_FAILED:[0-9]+(?::[0-9]+)?",marker)
            raise HardeningError("PAM credential preflight failed before configuration changes"+(" ("+marker+")" if safe else ""))
    log().ok("Isolated cold PAM credential establishment verified for selected and recovery account(s); no real login or OTP used.")


def setup_totp(runner,opts,info,port,notifier):
    global _NETWORK_GUARD
    log().section("Per-user SSH two-factor authentication (key + authenticator code)")
    print("  Affects one existing local sudo account only; no global MFA, no SSH password login, no changes to sudo PAM.")
    print("  Initial activation requires a second unaffected local sudo administrator, tested console and snapshot. Existing sole-admin MFA is verified without a second SSH login. Never share setup QR/secret or recovery codes.")
    if not prompt_yes_no("Configure SSH TOTP for a selected local administrator?",default=False):
        return outcome("skipped / TOTP declined","SKIPPED")
    ssh_activation_mode(runner)
    if not sshd_test(runner): raise HardeningError("Existing SSH syntax invalid; TOTP refused")
    cfg,live=verified_ssh_ports(runner)
    if str(port) not in cfg or str(port) not in live or cfg!= {str(port)}:
        raise HardeningError("Complete and verify the single retained SSH port before TOTP")
    verify_managed_ssh_listeners(runner,cfg,ssh_activation_mode(runner))
    invoking=os.environ.get("SUDO_USER")
    target=choose_totp_account(runner,"Administrator to protect with TOTP",invoking if invoking and mfa_username(invoking) and invoking!="ubuntu" else None)
    pam,ssh,ssh_existing=read_totp_configuration(target.pw_name)
    if single_admin_file().exists() or single_admin_file().is_symlink():
        if not ssh_existing:
            raise HardeningError("Sole-admin access policy present without managed MFA; review via console")
        require_managed_totp(runner,target,port)
        if not exclusive_admin_policy(runner,target.pw_name,port):
            raise HardeningError("Sole-admin policy mismatch; review via console")
        if not mfa_login_check(target.pw_name,port,"existing SSH key plus fresh authenticator code"):
            return outcome("existing sole-admin MFA login not confirmed","REVIEW")
        return outcome("existing sole administrator MFA policy and fresh login verified","PRESERVED",
                       evidence("Effective MFA and access policy","Only selected administrator permitted via SSH; key plus PAM code required"),
                       evidence("Independent MFA login and sudo","Confirmed by operator","OPERATOR"))
    if ssh_existing:
        require_managed_totp(runner,target,port)
        print("  Existing verified MFA enrollment retained; no regeneration or recovery-account prompt.")
        if not mfa_login_check(target.pw_name,port,"existing SSH key PLUS fresh authenticator code"):
            return outcome("existing MFA login not independently confirmed","REVIEW")
        return outcome("existing personal MFA retained and independently verified","PRESERVED",
                       evidence("MFA policy","Managed key plus TOTP and owner-only enrollment verified"),
                       evidence("Independent MFA login","Confirmed by operator","OPERATOR"))
    fallback=choose_totp_account(runner,"Different unaffected recovery administrator",invoking if invoking and mfa_username(invoking) and invoking!=target.pw_name else None)
    if target.pw_name==fallback.pw_name:
        raise HardeningError("TOTP recovery administrator must be a different account")
    if not mfa_effective(ssh_context_values(runner,target.pw_name,port),ssh_existing) or not mfa_effective(ssh_context_values(runner,fallback.pw_name,port),False):
        raise HardeningError("Effective key-only/MFA policy or provider-managed keys conflict; no configuration changed")
    if not mfa_login_check(fallback.pw_name,port,"unaffected recovery key"):
        return outcome("skipped / alternate access not verified","SKIPPED")
    if not mfa_login_check(target.pw_name,port,"existing key plus code" if ssh_existing else "existing SSH key"):
        return outcome("skipped / selected administrator access not verified","SKIPPED")
    if not runner.exists("google-authenticator"):
        runner.run(["apt-get","update","-qq"],check=False)
        runner.run(["apt-get","install","-y","-qq","-o","Dpkg::Options::=--force-confold","libpam-google-authenticator","libqrencode4"])
    if not runner.exists("google-authenticator") or not runner.exists("runuser"):
        raise HardeningError("Authenticator enrollment tool unavailable")
    if not pam_totp_module_available():
        raise HardeningError("Installed PAM authenticator module not observed")
    verify_pam_credential_establishment(runner,target.pw_name,[target.pw_name,fallback.pw_name])
    clock=runner.capture(["timedatectl","show","-p","NTPSynchronized","--value"])
    if clock!="yes":
        print("  [REVIEW] System time synchronization not confirmed. Check VPS and phone time before enrollment.")
        if not prompt_yes_no("Is the VPS time accurate and phone set to automatic time?",default=False):
            return outcome("skipped / time not verified","SKIPPED")
    if not validate_totp_secret(target):
        if ssh_existing: raise HardeningError("Existing MFA secret missing; use recovery console")
        print("  A private QR/secret and emergency codes will be displayed locally. Do not capture this terminal or send them to anyone.")
        print("  Scan the QR or enter the secret manually in your authenticator app. Never open a web QR-generation URL.")
        if not prompt_yes_no("Enroll the selected local account now?",default=False):
            return outcome("skipped / enrollment declined","SKIPPED")
        runner.run(["runuser","-u",target.pw_name,"--","google-authenticator","-t","-d","-r","3","-R","30","-w","3","-Q","ansi","-e","5"],capture=False,timeout=300)
        if not validate_totp_secret(target): raise HardeningError("Enrollment file not created/verified")
    else:
        print("  Existing valid user-owned TOTP secret retained; not regenerated or displayed.")
    if ssh_existing:
        return outcome("existing per-user TOTP verified by fresh key/code login","PRESERVED",evidence("MFA policy","Effective key plus PAM keyboard-interactive; target enrollment file present"),evidence("Independent MFA and recovery logins","Operator confirmed","OPERATOR"))
    print("  Next: enforce key + authenticator code only for the selected account. Enrollment remains even if activation is rolled back.")
    if not prompt_yes_no("Activate scoped MFA under the independent 10-minute recovery timer?",default=False):
        return outcome("enrollment prepared / MFA not activated","REVIEW",evidence("Enrollment","User-owned secret validated; SSH enforcement not changed","REVIEW"))
    bm=backup()
    bm.backup_file(PAM_SSHD)
    guard=NetworkGuard(runner,bm,auth_only=True)
    try:
        guard.arm()
    except BaseException:
        runner.run(["systemctl","stop",guard.unit+".timer"],check=False)
        raise
    try:
        _NETWORK_GUARD=guard
        ssh_marker("ssh-config.changed")
        atomic_write(PAM_SSHD,pam)
        atomic_write(SSH_CONFIG_MAIN,ssh)
        if not sshd_test(runner):
            raise HardeningError("SSH MFA syntax invalid")
        if not mfa_effective(ssh_context_values(runner,target.pw_name,port),True) or not mfa_effective(ssh_context_values(runner,fallback.pw_name,port),False):
            raise HardeningError("MFA effective settings or fallback policy mismatch")
        activate_ssh_configuration(runner,cfg,listener_change=False)
        print("  Test ONCE from a new terminal (key offered, but no OTP allowed):")
        print(f'    ssh -v -o ControlMaster=no -o ControlPath=none -o IdentitiesOnly=yes -i "<existing-private-key>" -o PreferredAuthentications=publickey -o KbdInteractiveAuthentication=no -p {port} {target.pw_name}@<VPS-address>')
        print("  Use the same verified private key. Require debug partial authentication success and denial because keyboard-interactive remains required, not a rejected/unrecognized key.")
        print("  It must reject key-only access; do not repeatedly fail (Fail2ban may ban you).")
        if not prompt_yes_no("Was the valid-key-only login refused because a second factor was required?",default=False):
            raise HardeningError("Key-only bypass not ruled out")
        if not mfa_login_check(target.pw_name,port,"SSH key PLUS fresh authenticator code"):
            raise HardeningError("MFA login not independently verified")
        if not mfa_login_check(fallback.pw_name,port,"unaffected recovery key"):
            raise HardeningError("Recovery administrator no longer verified")
        guard.confirm()
    except BaseException:
        _NETWORK_GUARD=None
        if not guard.recover():
            # Generic rollback must not later overwrite independently restored state.
            bm.commit()
            log().err_ui(f"MFA recovery incomplete; use provider console and {guard.path}")
            raise
        bm.commit()
        raise
    finally:
        _NETWORK_GUARD=None
    print("  To retire the default admin: connect as the personal MFA administrator, test serial-console password/sudo, then run --retire-default-account.")
    return outcome("per-user SSH key + TOTP enforced; independent recovery access verified","VERIFIED",
        evidence("Enrollment","Owner-only TOTP file verified; existing secret retained if present"),
        evidence("PAM credential preflight","Isolated fresh-handle setcred succeeded for both selected and recovery accounts; no OTP used"),
        evidence("Effective SSH MFA","Selected account requires SSH public key and PAM keyboard-interactive; fallback retains key-only policy"),
        evidence("Negative key-only test","Operator confirmed key alone refused","OPERATOR"),
        evidence("Independent MFA and fallback logins","Operator confirmed successful key plus OTP and unaffected recovery login with sudo","OPERATOR"))


# ---------------------------------------------------------------------------
# Daily health and security monitoring -- fixed read-only probes, no scans,
# no package installs, no raw journal, credentials, addresses or process details
# in Telegram. The report is a snapshot, not proof of security.
# ---------------------------------------------------------------------------
HEALTH_DIR = pathlib.Path("/usr/local/lib/vps-hardening")
HEALTH_AGENT = HEALTH_DIR / "health-agent.py"
HEALTH_SERVICE = pathlib.Path("/etc/systemd/system/vps-hardening-health.service")
HEALTH_TIMER = pathlib.Path("/etc/systemd/system/vps-hardening-health.timer")
HEALTH_MARKER = "# VPS Hardening managed daily health"
HEALTH_DESTINATION = TELEGRAM_CONF_DIR / "health-destination.json"
HEALTH_LOCK = pathlib.Path("/run/lock/vps-hardening.lock")
HEALTH_SERVICE_NAME = "vps-hardening-health.service"
HEALTH_TIMER_NAME = "vps-hardening-health.timer"
HEALTH_JOURNAL_LIMIT = 500
HEALTH_STATES = ("OK", "WARN", "CRITICAL", "REVIEW", "UNKNOWN", "INFO")
HEALTH_DF = ["df","-P","-l","-x","tmpfs","-x","devtmpfs"]
HEALTH_DFI = ["df","-Pi","-l","-x","tmpfs","-x","devtmpfs"]
HEALTH_FAILED_UNITS = ["systemctl","--failed","--no-legend","--plain","--no-pager"]
HEALTH_CLOCK = ["timedatectl","show","-p","NTPSynchronized","--value"]
HEALTH_APT = ["apt","list","--upgradable"]
HEALTH_DPKG = ["dpkg","--audit"]
HEALTH_SOCKETS = ["ss","-H","-lntu"]
HEALTH_WG = ["wg","show","all","latest-handshakes"]
HEALTH_DOCKER = ["docker","ps","-a","--format","{{.Status}}"]
HEALTH_TIMER_NEXT = ["systemctl","show",HEALTH_TIMER_NAME,"-p","NextElapseUSecRealtime","--value"]
HEALTH_SERVICE_RESULT = ["systemctl","show",HEALTH_SERVICE_NAME,"-p","Result","-p","ExecMainStatus","-p","ExecMainExitTimestamp"]
HEALTH_JOURNAL_BASE = ["journalctl","--no-pager","--quiet","--since","24 hours ago","-n",str(HEALTH_JOURNAL_LIMIT),"-o","json","--output-fields=MESSAGE"]
HEALTH_SSH_JOURNAL = HEALTH_JOURNAL_BASE + ["-u","ssh.service","-u","sshd.service","-u","ssh.socket"]
HEALTH_ERROR_JOURNAL = HEALTH_JOURNAL_BASE + ["-p","err"]
HEALTH_SCAN_JOURNAL = ["journalctl","--no-pager","--quiet","--since","8 days ago","-n","1","-o","json","--output-fields=MESSAGE"]
HEALTH_AIDE_JOURNAL = [x if x!="8 days ago" else "48 hours ago" for x in HEALTH_SCAN_JOURNAL]


class HealthRunner(ReadOnlyRunner):
    """Commands are allowlisted and bounded; never run a scanner or refresh APT."""
    def run(self, argv, **kwargs):
        args=[str(x) for x in argv]
        kwargs["check"]=False
        kwargs["timeout"]=min(kwargs.get("timeout") or 5,5)
        kwargs["env"]={"LC_ALL":"C","LANG":"C"}
        exact=(HEALTH_DF,HEALTH_DFI,HEALTH_FAILED_UNITS,HEALTH_CLOCK,HEALTH_APT,HEALTH_DPKG,
               HEALTH_SOCKETS,HEALTH_SSH_JOURNAL,HEALTH_ERROR_JOURNAL,HEALTH_WG,HEALTH_DOCKER,HEALTH_TIMER_NEXT,HEALTH_SERVICE_RESULT)
        extra=(args in exact or
               args==HEALTH_AIDE_JOURNAL+["-t","vps-aide"] or any(args==HEALTH_SCAN_JOURNAL+["-t",name] for name in ("vps-rootkit","vps-lynis")) or
               (len(args)==4 and args[:3]==["sshd","-T","-C"] and
                re.fullmatch(r"user=[a-z_][a-z0-9_-]{0,31},host=localhost,addr=127\.0\.0\.1,lport=[0-9]{1,5}",args[3])))
        if extra:
            if not self.exists(args[0]): return CommandResult(args,127)
            try: return CommandRunner.run(self,args,**kwargs)
            except (HardeningError,OSError): return CommandResult(args,1)
        return super().run(args,**kwargs)


def health_row(group,control,status,detail):
    if status not in HEALTH_STATES: status="UNKNOWN"
    return {"group":group,"control":control,"status":status,"detail":detail}


def health_percent(value):
    return "CRITICAL" if value>=95 else "WARN" if value>=85 else "OK"


def health_df(result):
    """Return count and largest utilization, never paths or device names."""
    if not result.ok: return None
    rows=result.stdout.splitlines()[1:]
    values=[]
    for row in rows:
        fields=row.split(None,5)
        if len(fields)!=6 or not re.fullmatch(r"\d+%",fields[4]): return None
        value=int(fields[4][:-1])
        if not 0<=value<=100: return None
        values.append(value)
    return (len(values),max(values)) if values else None


def health_resources(runner):
    rows=[]
    add=lambda control,status,detail: rows.append(health_row("Health",control,status,detail))
    try:
        load=os.getloadavg()
        cores=os.cpu_count() or 1
        # Load is runnable/uninterruptible work, not CPU utilization percent.
        normalized=load[0]/cores
        add("Load","WARN" if normalized>=1.5 else "OK",f"1/5/15m {load[0]:.2f}/{load[1]:.2f}/{load[2]:.2f}; {cores} vCPU")
    except OSError: add("Load","UNKNOWN","Unavailable")
    try:
        uptime=int(float(pathlib.Path("/proc/uptime").read_text().split()[0]))
        add("Uptime","INFO",f"{uptime//86400}d {(uptime%86400)//3600}h")
    except (OSError,ValueError,IndexError): add("Uptime","UNKNOWN","Unavailable")
    try:
        mem={}
        for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
            key,_,value=line.partition(":")
            if key in ("MemTotal","MemAvailable","SwapTotal","SwapFree"): mem[key]=int(value.split()[0])
        total,avail=mem["MemTotal"],mem["MemAvailable"]
        if not 0<=avail<=total or total<=0: raise ValueError()
        used=round(100*(total-avail)/total)
        add("RAM",health_percent(used),f"{used}% used; {avail//1024} MiB available")
        swap,free=mem["SwapTotal"],mem["SwapFree"]
        if not 0<=free<=swap: raise ValueError()
        if swap:
            used=round(100*(swap-free)/swap)
            add("Swap",health_percent(used),f"{used}% used")
        else: add("Swap","INFO","Not configured")
    except (OSError,ValueError,KeyError,IndexError):
        add("Memory/swap","UNKNOWN","Could not fully inspect")
    for label,cmd in (("Local disk",HEALTH_DF),("Local inodes",HEALTH_DFI)):
        result=health_df(runner.run(cmd,check=False))
        if result:
            count,pct=result
            add(label,health_percent(pct),f"Worst {pct}% across {count} visible local filesystems")
        else: add(label,"UNKNOWN","Filesystem utilization unavailable")
    result=runner.run(HEALTH_FAILED_UNITS,check=False)
    if result.ok:
        count=sum(1 for line in result.stdout.splitlines() if re.search(r"\bfailed\b",line))
        add("Failed systemd units","WARN" if count else "OK",str(count)+" observed")
    else: add("Failed systemd units","UNKNOWN","Unavailable")
    clock=runner.run(HEALTH_CLOCK,check=False)
    synced=clock.stdout.strip() if clock.ok else ""
    add("Clock","OK" if synced=="yes" else "WARN" if synced=="no" else "UNKNOWN",
        "NTP synchronized" if synced=="yes" else "Not synchronized" if synced=="no" else "Unavailable")
    add("Reboot","WARN" if REBOOT_REQUIRED_FILE.exists() else "INFO",
        "Reboot required marker present" if REBOOT_REQUIRED_FILE.exists() else "No reboot-required marker; not proof no reboot needed")
    return rows


def managed_mfa_user(include_default=False):
    """Return the exact, verified managed policy target or None; never read OTP secrets."""
    try:
        verify_root_config(SSH_CONFIG_MAIN)
        content=SSH_CONFIG_MAIN.read_text()
        if TOTP_START not in content: return None
        matches=re.findall(r"(?m)^"+re.escape(TOTP_START)+r"\nMatch User ([a-z_][a-z0-9_-]{0,31})\n",content)
        if len(matches)!=1 or not (valid_personal_username(matches[0]) or (include_default and matches[0]=="ubuntu")): return None
        _,_,existing=read_totp_configuration(matches[0])
        return matches[0] if existing and local_account(matches[0]) else None
    except (HardeningError,OSError,ValueError): return None


def health_access(runner,info):
    rows=[]
    add=lambda control,status,detail: rows.append(health_row("Security",control,status,detail))
    try:
        target=managed_mfa_user()
        raw=runner.run(["sshd","-T"],check=False)
        ports=re.findall(r"(?m)^port (\d+)$",raw.stdout) if raw.ok else []
        if target and len(ports)==1:
            # Sample one local context only; don't depend on the sender's SSH_CONNECTION.
            result=runner.run(["sshd","-T","-C",f"user={target},host=localhost,addr=127.0.0.1,lport={ports[0]}"],check=False)
            values={}
            for line in result.stdout.splitlines():
                parts=line.split(None,1)
                if len(parts)==2:
                    k,v=parts
                    values[k]=values[k]+" "+v if k=="allowusers" and k in values else v
            account=local_account(target)
            secret=totp_secret_file(account) if account else None
            # Owner/mode/type only. Do not read the TOTP file in the monitor.
            meta=secret.lstat() if secret else None
            protected=bool(meta and stat.S_ISREG(meta.st_mode) and meta.st_uid==account.pw_uid and
                           stat.S_IMODE(meta.st_mode) in (0o400,0o600) and meta.st_nlink==1)
            correct=result.ok and mfa_effective(values,True) and protected and pam_totp_module_available()
            add("Managed MFA","OK" if correct else "WARN","Key + OTP observed in sampled effective context; no live login tested" if correct else "Policy, module or enrollment metadata not verified")
            managed=single_admin_file()
            sole=(managed.is_file() and not managed.is_symlink() and managed.stat().st_uid==0 and
                  not managed.stat().st_mode&0o022 and managed.read_text()==single_admin_content(target) and
                  values.get("allowusers","").split()==[target])
            add("Exclusive SSH","OK" if sole and correct else "WARN",
                "Managed sole-admin allowlist observed in sampled context" if sole and correct else "Finish default-account retirement; another SSH access path may remain")
        else:
            add("Managed MFA","REVIEW","Managed personal-admin MFA not verified")
        if info.os_id=="ubuntu":
            old=local_account("ubuntu")
            if old is None: add("Default Ubuntu account","OK","Local account absent")
            else:
                expiry=old_account_expiry("ubuntu")
                expired=bool(expiry and int(expiry)<=int(time.time()//86400))
                add("Default Ubuntu account","REVIEW" if expired else "WARN",
                    "Expired; account removal pending" if expired else "Present, not expired; verify retirement workflow")
    except (HardeningError,OSError,ValueError,AttributeError): add("Account access","UNKNOWN","Could not fully inspect; review locally")
    return rows


def health_audit_groups(runner,info):
    """Aggregate existing read-only checks without forwarding raw descriptions."""
    checks=audit_posture(runner,info)
    groups={
        "SSH baseline":lambda n:n.startswith("SSH ") or n.startswith("Legacy TCP/") or n.startswith("Recorded old TCP/"),
        "Host firewall":lambda n:n=="Host firewall",
        "Kernel protections":lambda n:n.startswith(("kernel.","net.","fs.")),
        "Intrusion protection":lambda n:n.startswith(("Fail2ban","CrowdSec","Intrusion prevention")),
        "Automatic updates":lambda n:n.startswith(("apt-daily","Unattended upgrades")),
        "AppArmor":lambda n:n.startswith("AppArmor"),
        "Kernel auditing":lambda n:n.startswith("Auditd"),
        "VPN":lambda n:n=="WireGuard",
        "Mount protections":lambda n:"tmpfs protection" in n,
        "Container policy":lambda n:n=="Container port policy",
    }
    rows=[]
    for control,match in groups.items():
        selected=[x for x in checks if match(x["control"])]
        if not selected:
            rows.append(health_row("Security",control,"INFO","Not observed / optional or unavailable"))
            continue
        passed=sum(x["status"]=="PASS" for x in selected)
        unknown=sum(x["status"]=="UNKNOWN" for x in selected)
        review=len(selected)-passed-unknown
        certain_insecure = control=="SSH baseline" and any(
            x["control"] in ("SSH password authentication","SSH direct root login (expected no)")
            and x["detail"]=="yes" for x in selected)
        status="CRITICAL" if certain_insecure else "REVIEW" if review else "UNKNOWN" if unknown else "OK"
        rows.append(health_row("Security",control,status,f"{passed}/{len(selected)} observed checks pass; {review} review, {unknown} unknown"))
    rows.append(health_row("Security","Cloud firewall / IAM","REVIEW","Provider control plane not accessed; inspect manually"))
    return rows


def health_journal(result):
    if not result.ok: return None
    messages=[]
    for line in result.stdout.splitlines():
        try:
            obj=json.loads(line)
            if not isinstance(obj,dict): return None
            message=obj.get("MESSAGE")
            if not isinstance(message,str): return None
            messages.append(message)
        except (ValueError,TypeError): return None
    return messages


def health_events(runner):
    rows=[]
    add=lambda control,status,detail: rows.append(health_row("Activity",control,status,detail))
    for label,cmd,ssh in (("System errors (24h)",HEALTH_ERROR_JOURNAL,False),("SSH failures (24h)",HEALTH_SSH_JOURNAL,True)):
        messages=health_journal(runner.run(cmd,check=False))
        if messages is None:
            add(label,"UNKNOWN","Journal unavailable");continue
        count=sum(bool(re.search(r"(?i)failed (?:password|publickey|keyboard-interactive)|invalid user|authentication failure|pam_setcred\(\)",m)) for m in messages) if ssh else len(messages)
        capped=len(messages)>=HEALTH_JOURNAL_LIMIT
        add(label,"WARN" if count else "REVIEW" if capped else "INFO",
            f"{count} matched in {len(messages)} records"+(" (sample capped)" if capped else " (observed, not exhaustive)"))
    result=runner.run(["fail2ban-client","status","sshd"],check=False)
    if result.ok:
        fields={k.lower():int(v) for k,v in re.findall(r"(?i)(Currently failed|Total failed|Currently banned|Total banned):\s*(\d+)",result.stdout)}
        if len(fields)==4:
            add("Fail2ban counters","INFO",f"{fields['currently banned']} banned now; {fields['total failed']} failures since jail start")
        else: add("Fail2ban counters","UNKNOWN","Counters not recognized")
    else: add("Fail2ban counters","INFO","No responding SSH jail; see protection check")
    sockets=runner.run(HEALTH_SOCKETS,check=False)
    if sockets.ok:
        tcp=sum(line.startswith("tcp ") for line in sockets.stdout.splitlines())
        udp=sum(line.startswith("udp ") for line in sockets.stdout.splitlines())
        add("Listening sockets","INFO",f"{tcp} TCP / {udp} UDP entries; external exposure not tested")
    else: add("Listening sockets","UNKNOWN","Socket inspection unavailable")
    return rows


def vpn_firewall_health(runner):
    """Aggregate IPv4 policy observations, never print tunnel keys/addresses."""
    rows=[]
    add=lambda name,status,detail:rows.append(health_row("Security",name,status,detail))
    try:
        result=runner.run(["wg","show","all","listen-port"],check=False)
        ports=[line.split() for line in result.stdout.splitlines()]
        if not result.ok:raise HardeningError("WireGuard port query unavailable")
        if not ports:
            add("VPN gateway","REVIEW","No running WireGuard interface observed")
            return rows
        if len(ports)!=1 or len(ports[0])!=2 or not wg_name(ports[0][0]):
            add("VPN gateway","REVIEW","Multiple/custom interfaces; inspect policy manually")
            return rows
        iface,port=ports[0]
        addresses=json.loads(runner.run(["ip","-j","-4","addr","show","dev",iface]).stdout)
        ip4=[f"{entry['local']}/{entry['prefixlen']}" for row in addresses for entry in row["addr_info"] if entry["family"]=="inet"]
        if len(ip4)!=1:raise HardeningError("Tunnel address unavailable")
        cfg=wg_config_values(iface,ip4[0],port,wg_default_interface(runner))
        # Check current exact rules and placement, not merely existence or handshake.
        for table,chain in WG_CHAINS:
            current,policy=wg_chain_read(runner,table,chain)
            expected,_=wg_chain_plan(cfg,chain,current,policy)
            name={"INPUT":"VPN UDP access","FORWARD":"VPN forwarding","POSTROUTING":"VPN NAT"}[chain]
            if not wg_rule_equal(current,expected):
                add(name,"WARN","Expected scoped rule, order or duplicate count differs")
            else:
                add(name,"OK","Expected live IPv4 rule placement observed; external path not tested")
        saved=wg_root_file(IPTABLES_RULES_V4)
        persisted=wg_persisted_plan(saved,cfg)
        enabled=runner.capture(["systemctl","is-enabled","netfilter-persistent"])=="enabled"
        unit_enabled=runner.capture(["systemctl","is-enabled","wg-quick@"+iface])=="enabled"
        if not enabled or not unit_enabled or persisted!=saved:
            add("VPN firewall persistence","WARN","Saved rules or enabled service do not match target policy")
        else:
            add("VPN firewall persistence","OK","Expected saved rules and boot enablement observed")
        forward=runner.capture(["sysctl","-n","net.ipv4.ip_forward"])
        add("VPN IPv4 forwarding setting","OK" if forward=="1" else "WARN" if forward=="0" else "UNKNOWN",
            "Enabled" if forward=="1" else "Not verified enabled")
    except (HardeningError,OSError,ValueError,TypeError,KeyError,IndexError):
        add("VPN gateway policy","REVIEW","One or more live/saved observations unavailable or custom; inspect locally")
    return rows


def health_optional_services(runner,info):
    rows=[]
    for binary,service,name in (("aa-status","apparmor","AppArmor service"),("auditctl","auditd","Auditd service")):
        if runner.exists(binary):
            active=runner.capture(["systemctl","is-active",service])
            rows.append(health_row("Security",name,"OK" if active=="active" else "REVIEW",
                                   "Active" if active=="active" else "Service activity not verified"))
    if info.has_wireguard or runner.exists("wg"):
        result=runner.run(HEALTH_WG,check=False)
        times=[]
        if result.ok:
            for line in result.stdout.splitlines():
                parts=line.split()
                if len(parts)!=3 or not parts[2].isdigit():
                    times=None;break
                times.append(int(parts[2]))
        if not result.ok or times is None:
            rows.append(health_row("Activity","VPN handshakes","UNKNOWN","WireGuard status unavailable"))
        elif times:
            recent=sum(0<t<=time.time() and time.time()-t<=86400 for t in times)
            rows.append(health_row("Activity","VPN handshakes","INFO",f"{recent}/{len(times)} peers observed in last 24h; idle peers may be normal"))
        else: rows.append(health_row("Activity","VPN handshakes","INFO","No configured peers observed"))
        rows.extend(vpn_firewall_health(runner))
    if info.has_docker:
        data=runner.run(HEALTH_DOCKER,check=False)
        if data.ok:
            statuses=[line.lower() for line in data.stdout.splitlines() if line.strip()]
            running=sum(line.startswith("up ") for line in statuses)
            unhealthy=sum("unhealthy" in line or line.startswith(("restarting","dead")) for line in statuses)
            rows.append(health_row("Activity","Containers","WARN" if unhealthy else "INFO",f"{running}/{len(statuses)} running; {unhealthy} unhealthy/restarting/dead"))
        else: rows.append(health_row("Activity","Containers","UNKNOWN","Container query unavailable"))
    if HEALTH_TIMER.is_file():
        active=runner.capture(["systemctl","is-active",HEALTH_TIMER_NAME])
        enabled=runner.capture(["systemctl","is-enabled",HEALTH_TIMER_NAME])
        next_run=runner.capture(HEALTH_TIMER_NEXT)
        good=active=="active" and enabled=="enabled" and next_run and next_run.lower() not in ("n/a","0","infinity")
        rows.append(health_row("Maintenance","Daily timer","OK" if good else "WARN",
                               "Enabled, active, next trigger observed" if good else "Timer not fully verified"))
        service=runner.run(HEALTH_SERVICE_RESULT,check=False)
        values=dict(line.split("=",1) for line in service.stdout.splitlines() if "=" in line) if service.ok else {}
        timestamp=values.get("ExecMainExitTimestamp","").strip()
        if timestamp and timestamp.lower() not in ("n/a","0"):
            success=values.get("Result")=="success" and values.get("ExecMainStatus")=="0"
            rows.append(health_row("Maintenance","Daily delivery service","OK" if success else "WARN",
                                   "Previous service exit successful (API delivery accepted)" if success else "Previous service exit not successful"))
        else: rows.append(health_row("Maintenance","Daily delivery service","INFO","No completed service exit observed in this snapshot"))
    return rows


def health_package_rows(runner):
    rows=[]
    result=runner.run(HEALTH_APT,check=False)
    # apt list reads existing APT metadata; no network refresh.
    try:
        index=[p.stat().st_mtime for p in pathlib.Path("/var/lib/apt/lists").iterdir() if p.is_file() and
               (p.name.endswith("_InRelease") or "_Packages" in p.name)]
        age=max(0,int((time.time()-max(index))//86400)) if index else None
    except OSError: age=None
    listing=result.stdout.splitlines()
    if result.ok and listing and listing[0].startswith("Listing") and age is not None:
        entries=[line for line in listing[1:] if line.strip()]
        if any("/" not in line or "[upgradable from:" not in line for line in entries):
            rows.append(health_row("Maintenance","Cached updates","UNKNOWN","APT output not recognized"))
        else:
            count=len(entries)
            rows.append(health_row("Maintenance","Cached updates","WARN" if count or age>2 else "INFO",
                                   f"{count} package upgrades visible; index file newest {age}d old (not a security-only count)"))
    else: rows.append(health_row("Maintenance","Cached updates","UNKNOWN","APT metadata absent/unavailable; no refresh performed"))
    dpkg=runner.run(HEALTH_DPKG,check=False)
    rows.append(health_row("Maintenance","Package consistency","WARN" if dpkg.ok and dpkg.stdout.strip() else "OK" if dpkg.ok else "UNKNOWN",
                           "Incomplete package items reported" if dpkg.ok and dpkg.stdout.strip() else "No dpkg audit findings observed" if dpkg.ok else "Unavailable"))
    return rows


def health_latest_states(limit=80):
    """Use recent root-owned run history, not just a health-only last apply."""
    result={}
    directory=STATE_DIR_DEFAULT/"runs"
    try:
        if directory.is_symlink() or not directory.is_dir() or directory.stat().st_uid!=0 or directory.stat().st_mode&0o022: return result
        paths=sorted(directory.glob("*.json"),reverse=True)[:limit]
        for p in paths:
            if p.is_symlink() or not p.is_file() or p.stat().st_uid!=0 or p.stat().st_mode&0o022 or p.stat().st_size>2*1024*1024: continue
            try:
                data=json.loads(p.read_text())
                if not isinstance(data,dict): continue
                for item in data.get("results",[]):
                    if not isinstance(item,dict): continue
                    name=item.get("module")
                    state=item.get("state")
                    if name in MODULES and name not in result and state in ("VERIFIED","PRESERVED","REVIEW","FAILED","MANUAL"):
                        result[name]=state
            except (ValueError,OSError,TypeError): continue
    except OSError: pass
    return result


def health_scan_rows(runner):
    rows=[]
    cron_active=runner.capture(["systemctl","is-active","cron"])=="active"
    for name,cron,tag in (("AIDE",AIDE_CRON,"vps-aide"),("Rootkit",RKHUNTER_CRON,"vps-rootkit"),("Lynis",LYNIS_CRON,"vps-lynis")):
        try:
            safe=cron.is_file() and not cron.is_symlink() and cron.stat().st_uid==0 and not cron.stat().st_mode&0o022 and bool(cron.stat().st_mode&0o111)
        except OSError: safe=False
        if not safe:
            rows.append(health_row("Maintenance",name,"INFO","Managed scan schedule not observed"));continue
        if not cron_active:
            rows.append(health_row("Maintenance",name,"WARN","Managed scan file present, cron activity not verified"));continue
        window=HEALTH_AIDE_JOURNAL if tag=="vps-aide" else HEALTH_SCAN_JOURNAL
        journal=health_journal(runner.run(window+["-t",tag],check=False))
        if not journal:
            rows.append(health_row("Maintenance",name,"UNKNOWN","Scheduled file observed; recent scanner event not verified"));continue
        msg=journal[-1].lower()
        if any(word in msg for word in ("found issues","detected changes","exited","below threshold")):
            state,detail="WARN","Recent scanner event requires local review"
        elif "lynis audit:" in msg:
            match=re.search(r"index=(\d{1,3})",msg)
            score=int(match.group(1)) if match and int(match.group(1))<=100 else None
            state,detail=("WARN" if score<65 else "INFO",f"Recent index {score}/100; not a compliance score") if score is not None else ("REVIEW","Recent audit event; index unavailable")
        elif any(word in msg for word in ("check passed","completed without matched indicators")):
            state,detail="INFO","Recent completion recorded; findings not independently assessed"
        else: state,detail="REVIEW","Recent event not recognized; inspect locally"
        rows.append(health_row("Maintenance",name,state,detail))
    states=health_latest_states()
    # No raw exception texts, paths, prompt answers or history payloads.
    failed=sorted(n for n,s in states.items() if s=="FAILED" and n!="health")
    rows.append(health_row("Maintenance","Previous hardening failures","WARN" if failed else "INFO" if states else "UNKNOWN",
                           ", ".join(failed) if failed else "None recorded in recent observed module outcomes" if states else "No trusted run history observed"))
    return rows


def collect_health_report(runner=None):
    global _DRY_RUN
    runner=runner or HealthRunner()
    previous=_DRY_RUN
    _DRY_RUN=True  # provider detection must not probe for a primary IP
    try: info=gather_system_info(runner)
    finally: _DRY_RUN=previous
    rows=[]
    for group,collector,args in (
        ("Health",health_resources,(runner,)),("Security",health_audit_groups,(runner,info)),
        ("Security",health_access,(runner,info)),("Activity",health_events,(runner,)),
        ("Activity",health_optional_services,(runner,info)),
        ("Maintenance",health_package_rows,(runner,)),("Maintenance",health_scan_rows,(runner,))):
        try: rows.extend(collector(*args))
        except (HardeningError,OSError,ValueError,TypeError,IndexError): rows.append(health_row(group,"Inspection","UNKNOWN","Inspection unavailable"))
    return {"version":SCRIPT_VERSION,"timestamp":_dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z"),
            "host":re.sub(r"[^A-Za-z0-9.-]","_",info.hostname)[:63] or "VPS",
            "provider":info.provider.value,"rows":rows}


HEALTH_SIGNAL = {"OK":"🟢","WARN":"🟠","CRITICAL":"🔴","REVIEW":"🟠","UNKNOWN":"🟠","INFO":"⚪"}
HEALTH_PRIORITY = {"CRITICAL":0,"WARN":1,"REVIEW":2,"UNKNOWN":3,"OK":4,"INFO":5}
HEALTH_ACTION = {
    "RAM":"Review memory pressure and running workloads.",
    "Swap":"Review sustained swap usage and memory pressure.",
    "Load":"Review running workload and CPU saturation.",
    "Local disk":"Review disk usage; free space safely.",
    "Local inodes":"Review inode usage and small-file accumulation.",
    "Disk":"Review disk usage; free space safely.",
    "Disk inodes":"Review inode usage and small-file accumulation.",
    "Failed systemd units":"Inspect failed services locally.",
    "Clock":"Restore time synchronization; TOTP depends on accurate time.",
    "Reboot":"Plan a maintenance reboot with console recovery.",
    "Managed MFA":"Review effective key + TOTP and verify a fresh login.",
    "Exclusive SSH":"Verify sole personal-admin policy; do not disable your recovery access prematurely.",
    "Default Ubuntu account":"Complete the guarded retirement wizard from your personal admin.",
    "SSH baseline":"Review SSH configuration, legacy ports and a fresh independent login.",
    "Host firewall":"Review host rules, IPv4/IPv6 and persistence; test access.",
    "Cloud firewall / IAM":"Review the provider console; no cloud checks were performed.",
    "Kernel protections":"Review audit details before changing kernel settings.",
    "Intrusion protection":"Inspect the configured intrusion-prevention service and rules.",
    "Automatic updates":"Review the security update policy and pending packages.",
    "AppArmor":"Review enforcing profiles and workload compatibility.",
    "Kernel auditing":"Check auditd status, lost events and rule coverage.",
    "VPN":"Independently test VPN peer handshakes and routes.",
    "Mount protections":"Check workload compatibility and missing protection flags.",
    "Container policy":"Review exposed container ports and host rules.",
    "Cached updates":"Review package updates and refresh metadata during maintenance.",
    "Package consistency":"Inspect package database errors locally.",
    "Previous hardening failures":"Review saved outcomes; retry only failed controls.",
}


def health_report_lines(report,*,markup=False):
    """Render independently balanced lines; never interpolate unescaped HTML."""
    rows=report["rows"]
    if not isinstance(rows,list): raise ValueError("invalid health rows")
    for row in rows:
        if row["status"] not in HEALTH_STATES or row["group"] not in ("Health","Security","Activity","Maintenance"):
            raise ValueError("invalid health status/group")
    def esc(value):
        text=str(value).replace("\r"," ").replace("\n"," ")
        return html.escape(text,quote=False) if markup else text
    def bold(value):
        text=esc(value)
        return "<b>"+text+"</b>" if markup else text
    counts={s:sum(r["status"]==s for r in rows) for s in HEALTH_STATES}
    attention=counts["WARN"]+counts["REVIEW"]+counts["UNKNOWN"]
    status="CRITICAL" if counts["CRITICAL"] else "ATTENTION" if attention or not counts["OK"] else "OBSERVED OK"
    led="🔴" if counts["CRITICAL"] else "🟠" if status=="ATTENTION" else "🟢"
    lines=[bold("VPS GUARD · DAILY BRIEF")+"  "+led+" "+bold(status),
           esc(report["host"])+"  ·  "+esc(str(report["provider"]).upper()),
           esc(report["timestamp"])+"  ·  v"+esc(report.get("version",SCRIPT_VERSION)),
           "",
           bold(f"🟢 {counts['OK']} OK   🟠 {attention} attention   🔴 {counts['CRITICAL']} critical"),
           esc(f"{counts['WARN']} warnings · {counts['REVIEW']} review · {counts['UNKNOWN']} unknown · {counts['INFO']} informational")]
    actionable=[r for r in rows if r["status"] in ("CRITICAL","WARN","REVIEW","UNKNOWN")]
    actionable.sort(key=lambda r: HEALTH_PRIORITY[r["status"]])
    if actionable:
        lines+=["",bold("PRIORITY ACTIONS")]
        for row in actionable[:4]:
            action=HEALTH_ACTION.get(row["control"],"Inspect this finding locally; do not assume an unverified control passed.")
            lines.append(HEALTH_SIGNAL[row["status"]]+" "+bold(row["control"])+" — "+esc(action))
        if len(actionable)>4:
            lines.append(esc(f"+ {len(actionable)-4} additional findings below"))
    icons={"Health":"📊 SYSTEM HEALTH","Security":"🛡 SECURITY POSTURE","Activity":"📈 LAST 24H / ACTIVITY","Maintenance":"🛠 MAINTENANCE"}
    for group,label in icons.items():
        subset=[r for r in rows if r["group"]==group]
        if not subset: continue
        lines+=["",bold(label)]
        for row in sorted(subset,key=lambda r:HEALTH_PRIORITY[r["status"]]):
            line=HEALTH_SIGNAL[row["status"]]+" "+bold(row["control"])+" · "+esc(row["detail"])+"  ["+esc(row["status"])+"]"
            if row["control"] in ("RAM","Swap","Local disk","Local inodes") and row["status"] in ("OK","WARN","CRITICAL"):
                percent=re.search(r"(\d{1,3})%",row["detail"])
                if percent and 0<=int(percent[1])<=100:
                    filled=(int(percent[1])+5)//10
                    line+="  "+("▰"*filled+"▱"*(10-filled))
            lines.append(line)
    lines+=["",esc("Read-only observation, not a compliance score or complete malware scan. Cloud, external access and live-login checks remain manual.")]
    return lines


def render_health_report(report):
    return "\n".join(health_report_lines(report))


def health_report_chunks(report):
    # Telegram HTML parse mode permits bold text but not arbitrary font colors.
    # Colored emoji make status clear; use UTF-16 units conservatively, and
    # never split a balanced HTML line or entity across messages.
    def units(text): return len(text.encode("utf-16-le"))//2
    chunks=[];current=""
    for line in health_report_lines(report,markup=True):
        if units(line)>3500: raise ValueError("health line too long")
        candidate=current+"\n"+line if current else line
        if current and units(candidate)>3500:
            chunks.append(current)
            current=line
        else:
            current=candidate
    if current: chunks.append(current)
    return chunks


def health_destination_content(cfg):
    return json.dumps({"chat_id":cfg.chat_id,"token_sha256":hashlib.sha256(cfg.token.encode()).hexdigest()},sort_keys=True)+"\n"


def health_destination_matches(cfg):
    if not cfg: return False
    try:
        secure_health_dir(HEALTH_DESTINATION.parent)
        verify_root_config(HEALTH_DESTINATION)
        if stat.S_IMODE(HEALTH_DESTINATION.stat().st_mode)!=0o600 or HEALTH_DESTINATION.stat().st_nlink!=1 or HEALTH_DESTINATION.stat().st_size>1024:
            return False
        return HEALTH_DESTINATION.read_text()==health_destination_content(cfg)
    except (HardeningError,OSError,ValueError): return False


def health_private_send(cfg,report,runner):
    # Confirm a private destination before releasing any server information.
    if runner.dry_run: return False,"read_only"
    if not cfg or not re.fullmatch(r"[1-9][0-9]{0,19}",cfg.chat_id): return False,"private_chat_required"
    notifier=TelegramNotifier(cfg,runner)
    chat=notifier.api("getChat",{"chat_id":cfg.chat_id})
    if not chat.ok: return False,chat.category or "invalid_response"
    if not isinstance(chat.result,dict) or str(chat.result.get("id"))!=str(cfg.chat_id) or chat.result.get("type")!="private":
        return False,"private_chat_required"
    # Multiple bounded messages if necessary, never truncate a security finding.
    try: chunks=health_report_chunks(report)
    except (ValueError,TypeError,KeyError): return False,"invalid_report"
    for i,part in enumerate(chunks,1):
        prefix=f"({i}/{len(chunks)}) " if len(chunks)>1 else ""
        result=notifier.api("sendMessage",{"chat_id":cfg.chat_id,"text":prefix+part,"parse_mode":"HTML","disable_web_page_preview":True})
        if not result.ok: return False,result.category or "invalid_response"
        data=result.result.get("chat") if isinstance(result.result,dict) else None
        if not isinstance(data,dict) or str(data.get("id"))!=str(cfg.chat_id) or data.get("type")!="private":
            return False,"invalid_response"
    return True,"delivered"


def health_units(hourminute):
    if not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d",hourminute): raise HardeningError("Use HH:MM in 24-hour time")
    service=textwrap.dedent(f"""\
        {HEALTH_MARKER}
        [Unit]
        Description=VPS Hardening daily health report
        Wants=network-online.target
        After=network-online.target
        StartLimitIntervalSec=15min
        StartLimitBurst=5

        [Service]
        Type=exec
        User=root
        Group=root
        UMask=0077
        ExecStart=/usr/bin/python3 -I {HEALTH_AGENT} --health-send
        TimeoutStartSec=300
        RuntimeMaxSec=300
        Restart=no
        RestartForceExitStatus=75
        RestartSec=2min
        NoNewPrivileges=true
        ProtectSystem=strict
        ProtectHome=read-only
        DevicePolicy=closed
        ProtectKernelTunables=true
        ProtectKernelModules=true
        ProtectControlGroups=true
        RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
        ReadWritePaths=/run/lock -/run/xtables.lock
        """)
    timer=textwrap.dedent(f"""\
        {HEALTH_MARKER}
        [Unit]
        Description=Send daily VPS health report

        [Timer]
        OnCalendar=*-*-* {hourminute}:00
        Persistent=true
        AccuracySec=1min
        Unit={HEALTH_SERVICE_NAME}

        [Install]
        WantedBy=timers.target
        """)
    return service,timer


def secure_health_dir(path):
    for parent in reversed([path,*path.parents]):
        if parent.is_symlink() or not parent.is_dir() or parent.stat().st_uid!=0 or parent.stat().st_mode&0o022:
            raise HardeningError("Monitoring installation directory is not securely root controlled")


def setup_health(runner,opts,info,notifier):
    log().section("Daily health report • Telegram")
    cfg=TelegramConfig.load()
    if not cfg or not re.fullmatch(r"[1-9][0-9]{0,19}",cfg.chat_id):
        return outcome("private Telegram setup required first","REVIEW",evidence("Destination","Run --modules telegram and pair a private chat","REVIEW"))
    secure_health_dir(TELEGRAM_CONF_DIR)
    print("  Daily color-coded report: priorities, resource usage, security checks, activity and maintenance.")
    print("  Sends only summarized findings to your paired private chat. No tokens, IPs, keys, raw logs or usernames.")
    if not prompt_yes_no("Enable the daily Telegram report?",default=False):
        return outcome("skipped / daily report declined","SKIPPED")
    tz=runner.capture(["timedatectl","show","-p","Timezone","--value"])
    print("  Schedule uses the VPS clock ("+(tz if re.fullmatch(r"[A-Za-z0-9_+/-]{1,80}",tz or "") else "local timezone")+").")
    default="08:00"
    if HEALTH_TIMER.is_file() and not HEALTH_TIMER.is_symlink():
        match=re.search(r"(?m)^OnCalendar=\*-\*-\* ((?:[01]\d|2[0-3]):[0-5]\d):00$",HEALTH_TIMER.read_text())
        if match: default=match[1]
    when=prompt_input("Daily report time (HH:MM)",default=default,validate=lambda x:bool(re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d",x)))
    service_text,timer_text=health_units(when)
    for path in (HEALTH_SERVICE,HEALTH_TIMER):
        if path.exists() or path.is_symlink():
            verify_root_config(path)
            if not path.read_text().startswith(HEALTH_MARKER+"\n"): raise HardeningError("Existing unmanaged monitoring unit; refusing replacement")
    active_value=runner.run(["systemctl","is-active",HEALTH_TIMER_NAME],check=False).stdout.strip()
    enabled_value=runner.run(["systemctl","is-enabled",HEALTH_TIMER_NAME],check=False).stdout.strip()
    timer_active=active_value=="active"
    enabled=enabled_value=="enabled"
    if active_value not in ("active","inactive","failed","unknown","") or enabled_value not in ("enabled","disabled","not-found","") or timer_active!=enabled:
        raise HardeningError("Existing daily timer is in a nonstandard state; review before changing")
    if runner.run(["systemctl","is-active",HEALTH_SERVICE_NAME],check=False).stdout.strip() in ("active","activating","deactivating"):
        raise HardeningError("A health report is running; retry when it finishes")
    # Test the exact report and intended chat before persistence.
    ok,reason=health_private_send(cfg,collect_health_report(),runner)
    if not ok:
        return outcome("daily report delivery failed; scheduler unchanged","FAILED",evidence("Telegram delivery","Private report was not accepted; review token/chat/connectivity","FAILED"))
    if not prompt_yes_no("Did the HEALTH report appear in your intended private Telegram chat?",default=False):
        return outcome("daily report delivery unconfirmed; scheduler unchanged","REVIEW",evidence("Telegram receipt","Not confirmed; schedule not changed","REVIEW"))
    secure_health_dir(HEALTH_DESTINATION.parent)
    if HEALTH_DESTINATION.exists() or HEALTH_DESTINATION.is_symlink():
        verify_root_config(HEALTH_DESTINATION)
        if stat.S_IMODE(HEALTH_DESTINATION.stat().st_mode)!=0o600 or HEALTH_DESTINATION.stat().st_nlink!=1:
            raise HardeningError("Unsafe existing health destination consent file")
    secure_health_dir(HEALTH_DIR.parent)
    HEALTH_DIR.mkdir(mode=0o755,exist_ok=True)
    secure_health_dir(HEALTH_DIR)
    if HEALTH_AGENT.exists() or HEALTH_AGENT.is_symlink():
        verify_root_config(HEALTH_AGENT)
        if "HEALTH_MARKER = "+repr(HEALTH_MARKER) not in HEALTH_AGENT.read_text() and 'HEALTH_MARKER = "'+HEALTH_MARKER+'"' not in HEALTH_AGENT.read_text():
            raise HardeningError("Existing unmanaged health agent; refusing replacement")
    source=pathlib.Path(__file__).read_text()
    bm=backup()
    def restore_timer():
        runner.run(["systemctl","daemon-reload"])
        if enabled: runner.run(["systemctl","enable","--now",HEALTH_TIMER_NAME])
    bm.register_undo("restore previous health timer",restore_timer)
    if enabled:
        runner.run(["systemctl","stop",HEALTH_TIMER_NAME])
    destination=health_destination_content(cfg)
    atomic_write(HEALTH_DESTINATION,destination,0o600)
    atomic_write(HEALTH_AGENT,source,0o600)
    atomic_write(HEALTH_SERVICE,service_text,0o644)
    atomic_write(HEALTH_TIMER,timer_text,0o644)
    for path,expected,mode in ((HEALTH_DESTINATION,destination,0o600),(HEALTH_AGENT,source,0o600),(HEALTH_SERVICE,service_text,0o644),(HEALTH_TIMER,timer_text,0o644)):
        verify_root_config(path)
        if path.read_text()!=expected or stat.S_IMODE(path.stat().st_mode)!=mode: raise HardeningError("Daily health configuration readback failed")
    if not health_destination_matches(cfg): raise HardeningError("Destination consent readback not verified")
    runner.run(["systemd-analyze","verify",str(HEALTH_SERVICE),str(HEALTH_TIMER)],timeout=30)
    bm.register_undo("disable candidate daily timer",lambda:runner.run(["systemctl","disable","--now",HEALTH_TIMER_NAME]))
    runner.run(["systemctl","daemon-reload"])
    runner.run(["systemctl","enable","--now",HEALTH_TIMER_NAME])
    if runner.capture(["systemctl","is-enabled",HEALTH_TIMER_NAME])!="enabled" or runner.capture(["systemctl","is-active",HEALTH_TIMER_NAME])!="active":
        raise HardeningError("Daily timer enablement/activity not verified")
    next_run=runner.capture(["systemctl","show",HEALTH_TIMER_NAME,"-p","NextElapseUSecRealtime","--value"])
    if not next_run or next_run.lower() in ("n/a","0","infinity"): raise HardeningError("No next daily report time observed")
    print("  Next: "+next_run)
    print("  To test the installed service after this run: sudo systemctl start "+HEALTH_SERVICE_NAME)
    return outcome("daily timer active; initial private report confirmed; installed service test pending","REVIEW",
                   evidence("Telegram delivery","API verified private destination and report"),
                   evidence("Receipt","Operator confirmed private report arrival","OPERATOR"),
                   evidence("Monitoring files","Root-owned agent and units verified; systemd-analyze verify passed"),
                   evidence("Daily schedule","Enabled, active; next run observed at "+when+" VPS local time"),
                   evidence("Service execution","Initial direct report delivered; scheduled execution must be tested separately","MANUAL"))


def health_cli(opts):
    if os.geteuid()!=0:
        print("Use sudo to inspect privileged health/security controls.",file=sys.stderr)
        return EXIT_PREREQ
    if opts.health_report:
        try: report=collect_health_report()
        except (HardeningError,OSError,ValueError,TypeError):
            print("Health inspection unavailable; review permissions and system utilities.",file=sys.stderr)
            return EXIT_PARTIAL
        print(json.dumps(report,indent=2) if opts.report_format=="json" else render_health_report(report))
        return EXIT_OK if not any(r["status"] in ("WARN","CRITICAL","REVIEW","UNKNOWN") for r in report["rows"]) else EXIT_FINDINGS
    # A time-triggered snapshot must not report half-completed SSH transactions.
    # The apply lock exists as root-only; open read-only so no files are created.
    try:
        lockpath=HEALTH_LOCK
        fd=os.open(lockpath,os.O_RDONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"rb") as lock:
            st=os.fstat(lock.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:
                raise HardeningError("Unsafe apply lock")
            try: fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
            except BlockingIOError:
                print("Daily health report deferred: hardening apply in progress.",file=sys.stderr)
                return 75  # systemd retries lock contention only; never uncertain Telegram sends
            cfg=TelegramConfig.load()
            if not health_destination_matches(cfg):
                print("Daily report paused: Telegram destination changed or consent missing. Rerun --modules health.",file=sys.stderr)
                return EXIT_PARTIAL
            ok,reason=health_private_send(cfg,collect_health_report(),HealthRunner())
        if not ok:
            print("Daily health report failed: private delivery not confirmed.",file=sys.stderr)
            return EXIT_PARTIAL
        print("Daily health report delivered to verified private Telegram chat.")
        return EXIT_OK
    except (HardeningError,OSError,ValueError):
        print("Daily health report failed: inspect local configuration and service journal.",file=sys.stderr)
        return EXIT_PARTIAL


def retirement_menu_task(info):
    # Read-only hint only; stage-specific verification happens in the wizard.
    if info.os_id=="ubuntu" and local_account("ubuntu") is not None and managed_mfa_user(include_default=True):
        print(c("  ACTION REQUIRED",Colour.YELLOW)+"  Default Ubuntu account remains. Finish account retirement [13].")


def retirement_next_message():
    print(c("\n  NEXT TASK  ·  Secure the remaining SSH access",Colour.YELLOW))
    print("  Finish default-account removal from your personal administrator.")
    print("  Log in as your personal administrator, test serial-console password + sudo,")
    print("  then run: sudo python3 v4.2-harden.py --retire-default-account")
    print("  One guided run verifies your replacement, retains valid MFA, and retires Ubuntu. No automatic reboot.")


def retirement_account_pair(runner,info):
    """Local-only, no guessing of provider users and no forced logout."""
    if info.os_id!="ubuntu":
        raise HardeningError("Account retirement is supported only on Ubuntu")
    caller=os.environ.get("SUDO_USER","")
    personal=local_account(caller) if caller and valid_personal_username(caller) else None
    old=local_account("ubuntu")
    if old is None:
        return personal,None
    if not personal or personal.pw_uid<1000 or old.pw_uid<1000 or personal.pw_uid==old.pw_uid:
        raise HardeningError("Log in directly as your personal non-root sudo account first")
    if "sudo" not in runner.run(["id","-nG",caller]).stdout.split():
        raise HardeningError("Replacement user must be a local sudo administrator")
    if "usepam yes" not in runner.run(["sshd","-T"]).stdout.splitlines():
        raise HardeningError("PAM account policy not verified")
    retirement_no_processes(runner)
    return personal,old


def retirement_no_processes(runner):
    procs=runner.run(["ps","-u","ubuntu","-o","pid="],check=False)
    if procs.returncode not in (0,1) or procs.stdout.strip() or procs.stderr.strip():
        raise HardeningError("Ubuntu still has processes or could not be inspected. Close its sessions and review services; no forced logout.")


def transfer_default_mfa(runner,personal,old,port):
    """Move only exact script-managed default-user MFA to the personal account.

    A separate enrollment is required if absent; a valid existing personal seed
    is preserved. Never copy the retiring account's secret or weaken MFA.
    """
    global _NETWORK_GUARD
    if old.pw_name!="ubuntu" or not valid_personal_username(personal.pw_name):
        raise HardeningError("Invalid MFA transfer accounts")
    user=personal.pw_name
    require_managed_totp(runner,old,port)
    verify_no_other_allowusers(user)
    if single_admin_file().exists() or single_admin_file().is_symlink():
        raise HardeningError("Existing exclusivity conflict; use console and review")
    if not mfa_effective(ssh_context_values(runner,user,port),False):
        raise HardeningError("Personal key-only access before transfer is not verified")
    if not verify_new_admin(runner,user,port):
        return outcome("personal access not confirmed; Ubuntu retained","SKIPPED")
    if not runner.exists("google-authenticator") or not runner.exists("runuser"):
        raise HardeningError("Authenticator enrollment tool unavailable")
    if not pam_totp_module_available():
        raise HardeningError("PAM authenticator module unavailable")
    if not validate_totp_secret(personal):
        print("  Ubuntu currently owns MFA. Enroll a NEW private authenticator for your personal user; the old seed is never copied.")
        if runner.capture(["timedatectl","show","-p","NTPSynchronized","--value"])!="yes":
            if not prompt_yes_no("Confirm VPS and phone clocks are synchronized?",default=False):
                return outcome("clock not verified; Ubuntu retained","SKIPPED")
        if not prompt_yes_no("Create private TOTP enrollment for personal user now?",default=False):
            return outcome("personal enrollment declined; Ubuntu retained","SKIPPED")
        runner.run(["runuser","-u",user,"--","google-authenticator","-t","-d","-r","3","-R","30","-w","3","-Q","ansi","-e","5"],capture=False,timeout=300)
        if not validate_totp_secret(personal):
            raise HardeningError("Personal authenticator enrollment not verified")
    else:
        print("  Existing personal enrollment retained; no secret rotation.")
    # Old files have already passed exact managed-block validation.
    old_pam=PAM_SSHD.read_text()
    old_ssh=SSH_CONFIG_MAIN.read_text()
    pam_base,_=without_managed_totp(old_pam,totp_pam_block("ubuntu"))
    ssh_base,_=without_managed_totp(old_ssh,totp_ssh_block("ubuntu"))
    dropins=[]
    for path in sorted(SSH_CONFIG_DROPIN_DIR.glob("*.conf")):
        verify_root_config(path)
        dropins.append(path.read_text())
    pam,_=build_totp_pam(pam_base,PAM_COMMON_AUTH.read_text(),user)
    ssh,_=build_totp_sshd(ssh_base,dropins,user)
    verify_pam_credential_establishment(runner,user,[user,"ubuntu"])
    bm=backup()
    bm.backup_file(PAM_SSHD)
    guard=NetworkGuard(runner,bm,auth_only=True)
    try:
        guard.arm()
    except BaseException:
        runner.run(["systemctl","stop",guard.unit+".timer"],check=False)
        raise
    try:
        _NETWORK_GUARD=guard
        ssh_marker("ssh-config.changed")
        atomic_write(PAM_SSHD,pam)
        atomic_write(SSH_CONFIG_MAIN,ssh)
        # Switch required MFA AND allowlist in the same guarded auth transaction.
        atomic_write(single_admin_file(),single_admin_content(user),0o644)
        if not sshd_test(runner) or not exclusive_admin_policy(runner,user,port):
            raise HardeningError("Personal MFA and exclusive SSH policy did not validate")
        activate_ssh_configuration(runner,{str(port)},listener_change=False)
        require_managed_totp(runner,personal,port)
        if not exclusive_admin_policy(runner,user,port):
            raise HardeningError("Personal MFA policy not verified after reload")
        print("  Test key-only ONCE using the known valid personal private key; debug output must show partial publickey success and second-factor refusal.")
        print(f'    ssh -v -o ControlMaster=no -o ControlPath=none -o IdentitiesOnly=yes -i "<existing-private-key>" -o PreferredAuthentications=publickey -o KbdInteractiveAuthentication=no -p {port} {user}@<VPS-address>')
        if not prompt_yes_no("Was valid-key-only access refused because MFA is required?",default=False):
            raise HardeningError("Key-only bypass not ruled out")
        if not mfa_login_check(user,port,"SSH key PLUS personal authenticator code"):
            raise HardeningError("Personal MFA login not verified")
        print("  Test the old ubuntu SSH login ONCE, with its known key. It must be refused.")
        print(f"    ssh -o ControlMaster=no -o ControlPath=none -o PreferredAuthentications=publickey -p {port} ubuntu@<VPS-address>")
        if not prompt_yes_no("Was the old Ubuntu SSH login denied?",default=False):
            raise HardeningError("Default SSH denial not verified")
        guard.confirm()
    except BaseException:
        _NETWORK_GUARD=None
        try: restored=guard.recover()
        except Exception: restored=False
        bm.commit()
        if not restored:
            log().err_ui(f"MFA transfer recovery incomplete; use provider console and {guard.path}")
        raise
    finally:
        _NETWORK_GUARD=None
    return outcome("MFA transferred to personal administrator; exclusive access verified","VERIFIED",
                   evidence("Personal MFA","Separate owner-only enrollment and effective SSH key plus TOTP observed"),
                   evidence("Independent login","Key-only refused, fresh personal MFA login confirmed","OPERATOR"))


def retirement_wizard(runner,opts,info,port):
    if opts.modules!="personalize":
        raise HardeningError("Account retirement must run alone")
    log().section("Retire default Ubuntu account • one guided run")
    if info.os_id!="ubuntu":
        return outcome("Ubuntu-only account retirement","MANUAL",evidence("Account policy","Other distro/provider users require manual review","MANUAL"))
    if local_account("ubuntu") is None:
        return outcome("default Ubuntu account absent","PRESERVED",evidence("Default account","Local ubuntu account absent"))
    personal,old=retirement_account_pair(runner,info)
    target=managed_mfa_user(include_default=True)
    if target==personal.pw_name:
        require_managed_totp(runner,personal,port)
        print("  Personal SSH key + TOTP is already configured. Existing enrollment retained; no rotation.")
    elif target=="ubuntu":
        print("  Only Ubuntu has managed MFA. Transfer MFA to the personal account before deletion, with timed recovery.")
    else:
        return outcome("personal MFA or supported default MFA transfer required first","REVIEW",evidence("MFA","No matching supported managed MFA policy; enroll personal admin or review custom policy via console","REVIEW"))
    print("  One run: permit ONLY the personal MFA administrator over SSH (including automation restrictions), expire/remove Ubuntu; keep its files. No automatic reboot.")
    if (target==personal.pw_name or validate_totp_secret(personal)) and not prompt_yes_no("Are existing personal TOTP credentials private (never shared)?",default=False):
        return outcome("retirement paused / private personal enrollment required","SKIPPED")
    if not prompt_yes_no("Tested PERSONAL serial-console local password + sudo, and verified recoverable snapshot independent of Ubuntu?",default=False):
        return outcome("retirement paused / recovery not confirmed","SKIPPED")
    if not prompt_yes_no("Reviewed cloud-init, sudoers, jobs, services, files/UID reuse and SSH automation dependencies?",default=False):
        return outcome("retirement paused / dependency review not confirmed","SKIPPED")
    if prompt_input("Type REMOVE ubuntu to confirm irreversible account removal (home retained)")!="REMOVE ubuntu":
        return outcome("skipped / deletion not confirmed","SKIPPED")
    if target=="ubuntu":
        # Fresh enrollment only if existing protected personal enrollment is absent.
        access=transfer_default_mfa(runner,personal,old,port)
    elif not exclusive_admin_policy(runner,personal.pw_name,port):
        if not mfa_login_check(personal.pw_name,port,"existing SSH key PLUS fresh authenticator code"):
            return outcome("retirement paused / personal MFA login not confirmed","REVIEW")
        access=finalize_single_admin(runner,opts,info,port,prechecked=True)
    else:
        if not mfa_login_check(personal.pw_name,port,"existing SSH key PLUS fresh authenticator code"):
            return outcome("retirement paused / personal MFA login not confirmed","REVIEW")
        access=outcome("sole personal access already active","PRESERVED")
    if access.state not in ("VERIFIED","PRESERVED"):
        return access
    # Re-check identities, processes and effective SSH immediately before irreversible mutation.
    now_personal,now_old=retirement_account_pair(runner,info)
    if not now_old or now_personal.pw_uid!=personal.pw_uid or now_old.pw_uid!=old.pw_uid:
        raise HardeningError("Account identity changed during retirement; no removal performed")
    require_managed_totp(runner,now_personal,port)
    if not exclusive_admin_policy(runner,personal.pw_name,port):
        raise HardeningError("Personal exclusive SSH not verified; Ubuntu retained")
    # Auth checkpoint is permanent before touching the account DB. A failed deletion
    # must never restore an AllowUsers policy for the now-retired identity.
    backup().commit()
    expiry=old_account_expiry("ubuntu")
    if not expiry or int(expiry)>int(time.time()//86400):
        runner.run(["chage","-E","1","ubuntu"])
        if old_account_expiry("ubuntu")!="1":
            raise HardeningError("Default account expiration not verified; no deletion")
    print("  [VERIFIED] Ubuntu expired: its login is disabled, and the personal MFA account remains allowed.")
    retirement_no_processes(runner)
    if not mfa_login_check(personal.pw_name,port,"SSH key PLUS fresh code after Ubuntu expiry"):
        return outcome("Ubuntu expired, retained / personal MFA recheck pending","REVIEW",
                       evidence("Default account","Expired, not deleted; use verified personal console","REVIEW"))
    retirement_no_processes(runner)
    if not exclusive_admin_policy(runner,personal.pw_name,port):
        raise HardeningError("Exclusive SSH policy changed; no deletion")
    if not local_account("ubuntu") or local_account("ubuntu").pw_uid!=old.pw_uid:
        raise HardeningError("Default account identity changed; no deletion")
    deletion=runner.run(["userdel","ubuntu"],check=False)
    lookup=runner.run(["getent","passwd","ubuntu"],check=False)
    removed=local_account("ubuntu") is None and lookup.returncode==2 and not lookup.stdout.strip() and not lookup.stderr.strip()
    if not removed:
        return outcome("Ubuntu removal unconfirmed; account may remain expired","REVIEW",
                       evidence("Default account","Account removal not verified; inspect locally","REVIEW"))
    if not deletion.ok:
        return outcome("Ubuntu absent but userdel returned nonzero; review dependencies","REVIEW",
                       evidence("Default account","Absent in local and NSS lookup; deletion returned nonzero","REVIEW"))
    # Never misreport a failed post-delete test as rollback; account is already gone.
    try:
        require_managed_totp(runner,personal,port)
        confirmed=exclusive_admin_policy(runner,personal.pw_name,port) and mfa_login_check(personal.pw_name,port,"SSH key PLUS fresh authenticator code after removal")
    except (HardeningError,KeyboardInterrupt,OSError):
        confirmed=False
    print("  Reboot during a maintenance window, then recheck MFA, services and cloud-init. Home/files retained; review orphaned UID ownership.")
    return outcome("Ubuntu removed / personal MFA retained / reboot and cloud-init review" if confirmed else "Ubuntu removed / personal access recheck pending — use console",
                   "VERIFIED" if confirmed else "REVIEW",
                   evidence("Default account","Local and NSS account absence verified; home not deleted"),
                   evidence("Replacement login","Fresh personal MFA/sudo confirmed" if confirmed else "Unconfirmed after deletion; use console","OPERATOR" if confirmed else "REVIEW"),
                   evidence("Persistence","Post-removal reboot/services and cloud-init review remains manual","MANUAL"))


def rotate_managed_totp(runner,opts,info,port):
    """Explicit rotation for compromised enrollment while a recovery admin works.
    Never back up/reinstate an exposed seed, print it, or modify the SSH/PAM policy.
    """
    log().section("Replace exposed authenticator enrollment")
    if opts.modules!="totp":
        raise HardeningError("Authenticator rotation must run alone")
    target=managed_mfa_user()
    if not target: raise HardeningError("Managed personal MFA policy not verified")
    if single_admin_file().exists() or single_admin_file().is_symlink():
        raise HardeningError("This rotation workflow requires the unaffected recovery SSH account before exclusive access; use provider console and reviewed recovery procedure for sole-admin rotation")
    account=local_account(target)
    require_managed_totp(runner,account,port)
    caller=os.environ.get("SUDO_USER","")
    fallback=choose_totp_account(runner,"Verified recovery administrator",caller if caller and caller!=target and mfa_username(caller) else None)
    if fallback.pw_name==target or not mfa_effective(ssh_context_values(runner,fallback.pw_name,port),False):
        raise HardeningError("A distinct unaffected key-only sudo recovery administrator is required")
    if not mfa_login_check(fallback.pw_name,port,"unaffected recovery key"):
        return outcome("skipped / recovery login unverified","SKIPPED")
    print("  Keep the verified recovery session and console open. The old code and emergency codes will stop working.")
    print("  Do not record, screenshot, paste or share the new QR, seed, code or recovery codes.")
    if not prompt_yes_no("Replace the enrolled seed and emergency recovery codes now?",default=False):
        return outcome("skipped / rotation declined","SKIPPED")
    if not runner.exists("google-authenticator") or not runner.exists("runuser"):
        raise HardeningError("Existing authenticator enrollment tool unavailable")
    secret=totp_secret_file(account)
    if not validate_totp_secret(account):
        raise HardeningError("Existing enrollment not verified")
    # Only compare seeds in memory; never retain a backup of the exposed value.
    old_seed=secret.read_text().splitlines()[0]
    result=runner.run(["runuser","-u",target,"--","google-authenticator","-t","-d","-r","3","-R","30","-w","3","-Q","ansi","-e","5"],capture=False,check=False,timeout=300)
    if not result.ok or not validate_totp_secret(account):
        return outcome("rotation not verified; keep recovery account and retry privately","FAILED",
                       evidence("Enrollment","New enrollment not confirmed; no SSH policy changed","FAILED"))
    if secret.read_text().splitlines()[0]==old_seed:
        return outcome("rotation not performed / previous seed still present","REVIEW",evidence("Enrollment","New seed not observed","REVIEW"))
    del old_seed
    if not mfa_login_check(target,port,"SSH key PLUS newly enrolled authenticator code"):
        return outcome("new seed enrolled but login unverified; use retained recovery access","REVIEW",evidence("Enrollment","Seed replaced; fresh MFA login pending","REVIEW"))
    if not mfa_login_check(fallback.pw_name,port,"unaffected recovery key"):
        return outcome("new MFA login confirmed; fallback login requires review","REVIEW",evidence("Recovery","Independent fallback login unconfirmed","REVIEW"))
    return outcome("authenticator seed replaced; fresh MFA login verified","VERIFIED",
                   evidence("Enrollment","Different owner-only seed verified; new recovery codes generated by authenticator CLI"),
                   evidence("Independent login","New key + authenticator code and recovery key logins confirmed","OPERATOR"))


def run_module(name: str, runner: CommandRunner, opts: RunOptions, info: SystemInfo,
               port: str, notifier: TelegramNotifier) -> Any:
    simple = {
        "sysctl": harden_kernel_sysctl, "updates": setup_auto_updates, "apparmor": setup_apparmor,
        "shared-memory":setup_shared_memory, "temporary-mounts":setup_temporary_mounts,
        "unused-protocols":setup_unused_protocols, "core-limits":setup_core_limits,
        "sudo-policy":setup_sudo_policy, "legacy-review":setup_legacy_review,
        "livepatch": setup_livepatch, "luks": setup_luks, "aide": setup_aide,
        "rootkit": setup_rootkit_scanners, "auditd": setup_auditd, "remote-syslog": setup_remote_syslog,
        "lynis": setup_lynis, "secrets": setup_secrets, "docker": harden_docker, "openscap": setup_openscap,
    }
    with_port = {"fail2ban": setup_fail2ban, "crowdsec": setup_crowdsec,
                 "wireguard": setup_wireguard, "geoip": setup_geoip}
    if name == "telegram":
        return setup_telegram(runner, opts, info)
    if name == "health":
        return setup_health(runner,opts,info,notifier)
    if name == "personalize":
        return personalize_vps(runner, opts, info, port)
    if name in simple:
        return simple[name](runner, opts, info, notifier)
    elif name in with_port:
        return with_port[name](runner, opts, info, port, notifier)
    elif name=="totp":
        if opts.rotate_totp: return rotate_managed_totp(runner,opts,info,port)
        return setup_totp(runner,opts,info,port,notifier)
    elif name=="fwknop":
        # Legacy global PAM mutation is not safe for multi-user/cloud-managed
        # identities. Keep implementation for lab review, not automatic apply.
        log().warn_ui(f"{name}: access-restricting automation disabled until per-user VM tests are completed.")
        return outcome("manual / no configuration changed", "MANUAL", evidence(name, "Separate lab and recovery validation required", "MANUAL"))
    raise HardeningError("No implementation registered for selected module")


def save_run_state(report: dict) -> None:
    STATE_DIR_DEFAULT.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(STATE_DIR_DEFAULT, 0o700)
    payload=json.dumps(report,indent=2)+"\n"
    atomic_write(STATE_FILE_DEFAULT,payload,0o600)
    if report.get("mode")=="last apply":
        runs=STATE_DIR_DEFAULT/"runs"
        if runs.is_symlink(): raise HardeningError("Unsafe run history directory")
        runs.mkdir(mode=0o700,exist_ok=True)
        os.chmod(runs,0o700)
        stamp=_dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        history=runs/(stamp+"-"+uuid.uuid4().hex[:10]+".json")
        atomic_write(history,payload,0o600)
        log().info_ui(f"Run evidence: {history}")

def optional_failure_can_continue(name,exc,rollback_errors):
    # Never continue access-control/network failures, cancellation, unknown
    # exceptions, package transactions or incomplete rollback.
    return (name in {"rootkit","lynis","aide","secrets"} and isinstance(exc,HardeningError)
            and not rollback_errors and not re.search(r"(?i)\b(?:apt-get|dpkg)\b",str(exc)))


def main(argv: Sequence[str]) -> int:
    global GLOBAL_LOG, BACKUP, _DRY_RUN, _ASSUME_YES
    opts = parse_args(argv)
    if fcntl is None or pwd is None or termios is None:
        print("Hardening and inspection require Linux. Use --version or --help on Windows.",file=sys.stderr)
        return EXIT_PREREQ
    _DRY_RUN = _ASSUME_YES = False
    if opts.beginner_guide:
        print_beginner_guide()
        return EXIT_OK
    if opts.interactive_menu or opts.guided:
        if os.geteuid() != 0 or not sys.stdin.isatty():
            print("The interactive menu requires sudo and a terminal. Use --beginner-guide, --dry-run or --audit-only for read-only help.", file=sys.stderr)
            return EXIT_PREREQ
        try:
            if not interactive_plan(opts):
                print("No modules selected; no hardening changes applied.")
                return EXIT_OK
        except (HardeningError, KeyboardInterrupt) as exc:
            print(f"Cancelled before apply: {exc}", file=sys.stderr)
            return EXIT_USER_ABORT
    if opts.health_report or opts.health_send:
        return health_cli(opts)
    try:
        chosen = selected_modules(opts)
    except HardeningError as e:
        print(e, file=sys.stderr)
        return EXIT_PREREQ
    if opts.list_modules:
        if opts.report_format == "json":
            print(json.dumps({"modules":MODULES,"profiles":PROFILES,"experimental":sorted(EXPERIMENTAL)}, indent=2))
        else:
            for name, detail in MODULES.items():
                print(f"{name:15} {detail}")
        return EXIT_OK
    if opts.dry_run or opts.status or opts.audit_only:
        return inspect_report(opts, chosen)
    if not chosen:
        print("Choose at least one module with --modules or a non-empty profile.", file=sys.stderr)
        return EXIT_PREREQ
    if os.geteuid() != 0 or not sys.stdin.isatty():
        print("Apply requires root and an interactive TTY. Use --dry-run or --audit-only for planning.", file=sys.stderr)
        return EXIT_PREREQ
    os.umask(0o077)
    # A second apply process must not race the active transaction.
    with open("/run/lock/vps-hardening.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Another hardening run is active.", file=sys.stderr)
            return EXIT_PREREQ
        GLOBAL_LOG = Logger(LOG_FILE_DEFAULT, verbose=opts.verbose)
        GLOBAL_LOG.banner()
        runner = CommandRunner()
        install_signal_handlers()
        results = []
        info = None
        report = {"version":SCRIPT_VERSION, "mode":"last apply",
                  "timestamp":_dt.datetime.now(_dt.timezone.utc).isoformat(),
                  "modules":chosen, "results":results}
        code = EXIT_OK
        try:
            info = preflight(runner, opts)
            report.update(provider=info.provider.value, provider_evidence=info.provider_evidence,
                          os=info.os_pretty_name, architecture=info.arch)
            print(f"Selected {len(chosen)} module(s): " + ", ".join(chosen))
            if opts.verbose:
                for name in chosen: print(f"  {name}: {MODULES[name]}")
            print("  Only selected modules run; additional safety confirmations remain.")
            if not prompt_yes_no("Proceed with this plan? Package installation is not reversible by configuration rollback.", default=False):
                code = EXIT_USER_ABORT
                return code
            notifier = TelegramNotifier(None, runner)
            port = current_ssh_port(runner)
            if {"ssh", "firewall", "ssh-cleanup"} & set(chosen):
                try:
                    port, network_results = _run_network(runner, opts, info, chosen, notifier)
                except BaseException:
                    for member in ("ssh","firewall","ssh-cleanup"):
                        if member in chosen:
                            results.append({"module":member,"status":"network checkpoint not committed / recovery may be required","state":"FAILED","verification":[],"seconds":0})
                    raise
                results.extend(network_results)
            for index, name in enumerate(chosen, start=1):
                if name in ("ssh", "firewall", "ssh-cleanup"):
                    continue
                print(f"\n  [{index}/{len(chosen)}] {name.upper()}")
                started = time.monotonic()
                if name in EXPERIMENTAL:
                    print(f"EXPERIMENTAL: {MODULES[name]}. Take a disposable VM snapshot first.")
                    if not prompt_yes_no(f"Run experimental {name} module on this lab host?", default=False):
                        item={"module":name,"status":"experimental module declined","state":"SKIPPED","verification":[],"seconds":0}
                        results.append(item)
                        show_module_result(item,detailed=opts.verbose)
                        continue
                bm = init_backup(runner)
                try:
                    result = run_module(name, runner, opts, info, port, notifier)
                    item=checked_result(name,result,time.monotonic()-started)
                    if isinstance(result.notifier,TelegramNotifier): notifier=result.notifier
                    bm.commit()
                    item["backup"]=str(bm.session_dir)
                    results.append(item)
                    show_module_result(item,detailed=opts.verbose)
                except BaseException as exc:
                    bm.rollback()
                    failure_detail=("failed / earlier checkpoint committed; review current state" if bm._committed else
                                    "failed / rollback incomplete" if bm.rollback_errors else "failed / rollback attempted")
                    item={"module":name,"status":failure_detail,
                          "state":"FAILED","verification":[],"seconds":round(time.monotonic()-started,2),"backup":str(bm.session_dir)}
                    results.append(item)
                    show_module_result(item,detailed=opts.verbose)
                    if optional_failure_can_continue(name,exc,bm.rollback_errors):
                        log().warn_ui(f"{name}: optional local tool failed; configuration rollback reported no errors. Continuing unrelated modules; packages may remain installed.")
                    else:
                        raise
                finally:
                    BACKUP = None
            if any(r["module"]=="totp" and r["state"] in ("VERIFIED","PRESERVED") for r in results) and info.os_id=="ubuntu" and local_account("ubuntu") is not None:
                retirement_next_message()
                try:
                    if prompt_yes_no("Finish Ubuntu retirement as your next separate task?",default=False):
                        print("  Next command: sudo python3 v4.2-harden.py --retire-default-account")
                    else: print("  Deferred. The dashboard will keep showing the retirement task.")
                except (HardeningError,KeyboardInterrupt):
                    print("  Retirement deferred; no account change made.")
            report["ssh_port"] = port
            if getattr(opts,"_ssh_migration",None): report["ssh_migration"]=opts._ssh_migration
            report["checks"] = audit_posture(ReadOnlyRunner(), info)
            report["command_count"] = runner.command_count
            report["reboot_required"] = REBOOT_REQUIRED_FILE.exists()
            report["note"] = "Review is required for unknown or unverified controls. No cloud-side API changes were made."
            if any(c["status"] in ("REVIEW", "UNKNOWN") for c in report["checks"]) or any(r.get("state","REVIEW") in ("REVIEW","FAILED","MANUAL") for r in results):
                code = EXIT_FINDINGS
            emit_report(report, opts)
            print(f"  Selected modules processed: {len(results)}/{len(chosen)} (see verified, preserved, manual, skipped and review totals; not all were applied).")
            if code == EXIT_FINDINGS:
                if any(r.get("state")=="FAILED" for r in results):
                    print("  Run processed selections with FAILED modules; inspect evidence and retry only those controls.")
                else:
                    print("  Run completed with review findings. REVIEW is not a crash; check the listed controls before claiming hardening is complete.")
            if opts.verbose or {"ssh","firewall","ssh-cleanup"} & set(chosen):
                print_cloud_guidance(info, [(f"tcp/{port}", "SSH")])
            if "totp" not in chosen: retirement_menu_task(info)
        except KeyboardInterrupt:
            log().warn_ui("Interrupted; completed checkpoints remain committed. Inspect the console and backups.")
            code = EXIT_USER_ABORT
        except SystemExit as e:
            code = int(e.code or EXIT_PREREQ)
        except Exception as e:
            log().err_ui(f"Apply stopped: {type(e).__name__}: {e if isinstance(e, HardeningError) else 'see local service status'}")
            code = EXIT_PARTIAL
        finally:
            recorded={r["module"] for r in results}
            for name in chosen:
                if name not in recorded:
                    results.append({"module":name,"status":"not run / apply stopped or cancelled","state":"NOT_RUN","verification":[],"seconds":0})
            report["exit_code"] = code
            report["outcome"] = "completed" if code == EXIT_OK else "review required" if code == EXIT_FINDINGS else "stopped/partial"
            if code not in (EXIT_OK,EXIT_FINDINGS):
                report["note"]="Apply stopped or cancelled. Earlier committed stages remain; FAILED/NOT_RUN are not completed."
                emit_report(report,opts)
            BACKUP = None
            try:
                save_run_state(report)
                log().info_ui(f"Run state: {STATE_FILE_DEFAULT}")
            except Exception as e:
                log().err_ui("Could not write run state: " + type(e).__name__)
                if code == EXIT_OK:
                    code = EXIT_PARTIAL
        return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
