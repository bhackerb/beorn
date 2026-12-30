"""Update scanning — apt, snap, flatpak, pip."""

from __future__ import annotations

import re
import shutil
import subprocess
import os
import tempfile
from datetime import datetime, timezone
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional


class UpdateType(str, Enum):
    SECURITY = "security"
    BUGFIX = "bugfix"
    FEATURE = "feature"
    UNKNOWN = "unknown"


@dataclass
class PendingUpdate:
    package: str
    current_version: str
    new_version: str
    source: str  # apt, snap, flatpak
    update_type: UpdateType = UpdateType.UNKNOWN
    repository: str = ""


@dataclass
class ScanResult:
    updates: list[PendingUpdate] = field(default_factory=list)
    reboot_required: bool = False
    restart_services: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    scanned_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    native_manager: str = "unsupported"
    native_inventory: str = "unsupported"
    security_classification: str = "unknown"
    # Pending packages pacman holds; None = not determined. Unused on other hosts.
    held_packages: Optional[list[str]] = None

    @property
    def security_count(self) -> int:
        return sum(1 for u in self.updates if u.update_type == UpdateType.SECURITY)

    @property
    def total_count(self) -> int:
        return len(self.updates)

    def summary(self) -> str:
        """One-line summary of scan results."""
        parts = [f"{self.total_count} updates"]
        if self.security_count:
            parts.append(f"{self.security_count} security")
        if self.reboot_required:
            parts.append("REBOOT REQUIRED")
        if self.restart_services:
            parts.append(f"{len(self.restart_services)} services need restart")
        return " | ".join(parts)


# Patterns that indicate a security update
_SECURITY_PATTERNS = [
    r"-security",
    r"CVE-\d{4}",
    r"USN-\d+",
    r"DSA-\d+",
]

# Patterns that indicate potentially breaking updates
_BREAKING_PATTERNS = [
    r"linux-image",
    r"linux-headers",
    r"nvidia-",
    r"postgresql-\d+",
    r"docker-ce",
    r"systemd",
]


def _classify_update(package: str, repository: str) -> UpdateType:
    """Classify an update as security, bugfix, feature, or unknown."""
    combined = f"{package} {repository}"
    for pat in _SECURITY_PATTERNS:
        if re.search(pat, combined, re.IGNORECASE):
            return UpdateType.SECURITY
    return UpdateType.UNKNOWN


def _run(cmd: list[str], timeout: int = 30) -> tuple[str, str, int]:
    """Run a command and return (stdout, stderr, returncode)."""
    try:
        # Locale-stable output: apt list and friends are parsed as C/English.
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            env={**os.environ, "LC_ALL": "C", "LANG": "C"},
        )
        return result.stdout, result.stderr, result.returncode
    except FileNotFoundError:
        return "", f"{cmd[0]}: not found", 127
    except subprocess.TimeoutExpired:
        return "", f"{cmd[0]}: timed out after {timeout}s", 124


def scan_apt() -> tuple[list[PendingUpdate], list[str]]:
    """Scan for pending apt updates."""
    updates: list[PendingUpdate] = []
    errors: list[str] = []

    if not shutil.which("apt"):
        return updates, errors

    # Refresh package lists
    stdout, stderr, rc = _run(["sudo", "apt", "update", "-qq"], timeout=120)
    if rc != 0:
        errors.append(f"apt refresh failed: {stderr.strip()[:250] or rc}")
        return updates, errors

    # List upgradable
    stdout, stderr, rc = _run(["apt", "list", "--upgradable"], timeout=30)
    if rc != 0:
        errors.append(f"apt list failed: {stderr.strip()}")
        return updates, errors

    for line in stdout.strip().splitlines():
        if line.startswith("Listing") or not line.strip():
            continue
        # Format: package/repo version arch [upgradable from: old_version]
        match = re.match(
            r"^(\S+)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from:\s+(\S+)\]",
            line,
        )
        if match:
            pkg, repo, new_ver, old_ver = match.groups()
            update_type = _classify_update(pkg, repo)
            updates.append(PendingUpdate(
                package=pkg,
                current_version=old_ver,
                new_version=new_ver,
                source="apt",
                update_type=update_type,
                repository=repo,
            ))

    return updates, errors


def _pacman_holds(database: str) -> Optional[list[str]]:
    """Pending packages pacman holds, or None. Never raises: it must not stop the scan."""
    try:
        from beorn.pacman import held_pending

        return held_pending(database)
    except Exception as error:
        print(f"Could not determine pacman holds: {str(error)[:200]}")
        return None


def scan_arch() -> tuple[list[PendingUpdate], list[str], Optional[list[str]]]:
    """Native repository inventory only, using an isolated checkupdates database.

    Returns (updates, errors, held packages). checkupdates leaves held packages
    out of its list, so they are read from its database before that is deleted.

    checkupdates is intentionally not pacman -Sy: it must never modify the real
    system sync database. AUR/custom package advisory coverage remains separate.
    No update here is classified SECURITY without advisory matching evidence.
    """
    if not shutil.which("checkupdates"):
        return [], ["Arch native inventory unavailable: install pacman-contrib/checkupdates"], None
    with tempfile.TemporaryDirectory(prefix="beorn-checkupdates-") as database:
        env = {**os.environ, "CHECKUPDATES_DB": database, "LC_ALL": "C"}
        try:
            result = subprocess.run(["checkupdates"], capture_output=True, text=True, timeout=120, env=env)
        except (OSError, subprocess.TimeoutExpired) as error:
            return [], [f"checkupdates unavailable: {type(error).__name__}"], None
        none_pending = result.returncode == 2 and not result.stdout.strip()
        if result.returncode != 0 and not none_pending:
            return [], [f"checkupdates failed ({result.returncode}): {result.stderr.strip()[:250]}"], None
        held = _pacman_holds(database)
    if none_pending:
        return [], [], held
    updates = []
    errors = []
    for line in result.stdout.splitlines():
        match = re.fullmatch(r"(\S+)\s+(\S+)\s+->\s+(\S+)", line.strip())
        if not match:
            if line.strip():
                errors.append("checkupdates returned an unrecognized inventory row")
            continue
        package, current, candidate = match.groups()
        updates.append(PendingUpdate(package=package, current_version=current, new_version=candidate,
                                     source="pacman", update_type=UpdateType.UNKNOWN))
    return updates, errors, held


def scan_snap() -> tuple[list[PendingUpdate], list[str]]:
    """Scan for pending snap updates."""
    updates: list[PendingUpdate] = []
    errors: list[str] = []

    if not shutil.which("snap"):
        return updates, errors

    stdout, stderr, rc = _run(["snap", "refresh", "--list"], timeout=30)
    if rc != 0:
        # Exit code 0 = updates available, non-zero can mean "no updates"
        if "no updates" in stderr.lower() or "no updates" in stdout.lower():
            return updates, errors
        if stderr.strip():
            errors.append(f"snap: {stderr.strip()}")
        return updates, errors

    for line in stdout.strip().splitlines()[1:]:  # Skip header
        parts = line.split()
        if len(parts) >= 2:
            updates.append(PendingUpdate(
                package=parts[0],
                current_version=parts[1] if len(parts) > 1 else "",
                new_version=parts[2] if len(parts) > 2 else "",
                source="snap",
            ))

    return updates, errors


def scan_flatpak() -> tuple[list[PendingUpdate], list[str]]:
    """Scan for pending flatpak updates."""
    updates: list[PendingUpdate] = []
    errors: list[str] = []

    if not shutil.which("flatpak"):
        return updates, errors

    stdout, stderr, rc = _run(
        ["flatpak", "remote-ls", "--updates", "--columns=name,version"],
        timeout=30,
    )
    if rc != 0:
        if stderr.strip():
            errors.append(f"flatpak: {stderr.strip()}")
        return updates, errors

    for line in stdout.strip().splitlines():
        parts = line.split("\t")
        if parts and parts[0].strip():
            updates.append(PendingUpdate(
                package=parts[0].strip(),
                current_version="",
                new_version=parts[1].strip() if len(parts) > 1 else "",
                source="flatpak",
            ))

    return updates, errors


def check_reboot_required() -> bool:
    """Check if the system needs a reboot."""
    return Path("/var/run/reboot-required").exists()


def check_restart_services() -> list[str]:
    """Check for services that need restarting (via needrestart or checkrestart)."""
    services: list[str] = []

    if shutil.which("needrestart"):
        stdout, stderr, rc = _run(
            ["sudo", "needrestart", "-b"], timeout=30,
        )
        if rc == 0:
            for line in stdout.splitlines():
                match = re.match(r"NEEDRESTART-SVC:\s+(.+)", line)
                if match:
                    services.append(match.group(1).strip())

    return services


def native_manager() -> str:
    """The host's own package manager: pacman, apt or unsupported."""
    if Path("/etc/arch-release").exists():
        return "pacman"
    return "apt" if shutil.which("apt") else "unsupported"


def full_scan() -> ScanResult:
    """Run a complete update scan across all package managers."""
    result = ScanResult()

    result.native_manager = native_manager()
    if result.native_manager == "pacman":
        updates, errors, result.held_packages = scan_arch()
        # Available versions are known; security/advisory coverage is still partial.
        result.security_classification = "partial"
    elif result.native_manager == "apt":
        updates, errors = scan_apt()
        result.security_classification = "repository-labels"
    else:
        result.errors.append("Native package inventory unsupported on this OS")
    if result.native_manager != "unsupported":
        result.updates.extend(updates)
        result.errors.extend(errors)
        result.native_inventory = "failed" if errors else "complete"

    for scanner in [scan_snap, scan_flatpak]:
        updates, errors = scanner()
        result.updates.extend(updates)
        result.errors.extend(errors)

    result.reboot_required = check_reboot_required()
    result.restart_services = check_restart_services()

    return result
