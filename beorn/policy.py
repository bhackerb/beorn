"""Update policy — decide what to auto-apply and what to hold."""

from __future__ import annotations

import fnmatch
import json
import re
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

from beorn.config import BeornConfig
from beorn.scanner import PendingUpdate, ScanResult, UpdateType


_system_held_cache: tuple[float, set[str]] | None = None


def _system_held_packages() -> set[str]:
    """Return the set of system-held packages from `apt-mark showhold`.

    Cached for 60 seconds — the call shells out and we may classify many
    updates per scan. Empty set when apt-mark is missing or fails (Beorn
    keeps working on non-Debian hosts; system holds simply don't apply
    there).
    """
    global _system_held_cache
    now = time.monotonic()
    if _system_held_cache and now - _system_held_cache[0] < 60:
        return _system_held_cache[1]
    try:
        out = subprocess.run(
            ["apt-mark", "showhold"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        held = {line.strip() for line in out.stdout.splitlines() if line.strip()}
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        held = set()
    _system_held_cache = (now, held)
    return held


def is_held(update: PendingUpdate, config: BeornConfig) -> bool:
    """Check if a package is held — by config pattern OR by system apt-mark.

    System holds (apt-mark showhold) carry the operator's deliberate
    "don't touch" intent and must be honored. Without this check, security
    updates for system-held packages slip into auto_apply and apt rejects
    the install with "Held packages were changed and -y was used without
    --allow-change-held-packages" (2026-05-05 incident: nodejs held
    externally, applied silently 2x both rc=100 with no operator visibility).
    """
    for pattern in config.policy.hold_packages:
        if fnmatch.fnmatch(update.package, pattern):
            return True
    if update.package in _system_held_packages():
        return True
    return False


def in_maintenance_window(config: BeornConfig) -> bool:
    """Check if we're currently in the maintenance window."""
    now = datetime.now()
    return now.hour == config.policy.maintenance_hour


def get_auto_applicable(scan: ScanResult, config: BeornConfig) -> list[PendingUpdate]:
    """Return the list of updates that policy allows to auto-apply.

    Rules:
    1. Only security updates if auto_security is True
    2. Never held packages
    3. Only during maintenance window (unless security + critical)
    """
    if not config.policy.auto_security:
        return []

    applicable: list[PendingUpdate] = []
    for update in scan.updates:
        if is_held(update, config):
            continue
        if update.update_type == UpdateType.SECURITY:
            applicable.append(update)

    return applicable


def should_auto_apply_now(config: BeornConfig) -> bool:
    """Determine if auto-apply should run right now based on policy."""
    if not config.policy.auto_security:
        return False
    return in_maintenance_window(config)


def classify_scan(scan: ScanResult, config: BeornConfig) -> dict[str, list[PendingUpdate]]:
    """Classify all updates into action categories."""
    result: dict[str, list[PendingUpdate]] = {
        "auto_apply": [],
        "held": [],
        "manual": [],
    }

    for update in scan.updates:
        if is_held(update, config):
            result["held"].append(update)
        elif update.update_type == UpdateType.SECURITY and config.policy.auto_security:
            result["auto_apply"].append(update)
        else:
            result["manual"].append(update)

    return result


# ---------------------------------------------------------------------------
# Sentinel patch autonomy, Phase 2 (protocol 2 typed commands)
#
# Mithrandir's guard (config/patch-policy.json, src/security/sentinel-patch.ts)
# already refuses non-routine names before queueing. These checks repeat it on
# the host as defense-in-depth: a policy mismatch or a forged command must not
# become an install. First matching tier wins; unmatched names are routine.
# ---------------------------------------------------------------------------

MAX_INSTALL_PACKAGES = 40
REMEDIATION_COMMANDS = (
    "dpkg-configure",
    "apt-fix-broken",
    "wait-for-lock",
    "clean-package-cache",
    "refresh-package-lists",
)

# Keep in step with Mithrandir config/patch-policy.json (tier order matters).
NON_ROUTINE_TIERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("major", ("postgresql-18*", "postgresql-19*", "postgresql-2*")),
    ("boot-critical", (
        "linux-image-*", "linux-headers-*", "linux", "linux-lts", "linux-cachyos*",
        "linux-firmware*", "nvidia*", "*-nvidia*", "libnvidia*", "libcuda*",
        "firmware-nvidia*", "dkms", "systemd-boot*", "grub*", "limine*",
    )),
    ("restart-sensitive", (
        "postgresql*", "libpq*", "docker*", "containerd*", "runc", "systemd",
        "libsystemd*", "openssh*", "caddy", "ollama*", "pip:*",
    )),
)

_PACKAGE_NAME = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,127}$")
DEFAULT_PATCH_WINDOW = (2, 6)


class PatchCommandError(ValueError):
    """A typed patch command failed host-side validation; nothing was changed."""


def valid_package_name(name: object) -> bool:
    """Mirror of Mithrandir validPackageName. A trailing '-' asks apt to remove."""
    return (
        isinstance(name, str)
        and not name.endswith("-")
        and _PACKAGE_NAME.fullmatch(name) is not None
    )


def tier_for(name: str) -> str:
    """Return the patch tier for a package name (routine when nothing matches)."""
    for tier, patterns in NON_ROUTINE_TIERS:
        if any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns):
            return tier
    return "routine"


def is_held_name(name: str, config: BeornConfig) -> bool:
    """is_held for a bare package name (config pattern or apt-mark showhold)."""
    return is_held(PendingUpdate(package=name, current_version="", new_version="", source="apt"), config)


def validate_install_payload(cmd: dict) -> tuple[list[str], bool]:
    """Validate a protocol-2 install-packages command. Returns (packages, windowOnly).

    The whole batch is refused when any name is invalid or non-routine: that is
    a policy mismatch with Mithrandir and must not be partially honored.
    """
    if not isinstance(cmd, dict) or cmd.get("command") != "install-packages":
        raise PatchCommandError("not an install-packages command")
    if "args" in cmd:
        raise PatchCommandError("install-packages refuses free-form args")
    window_only = cmd.get("windowOnly")
    if not isinstance(window_only, bool):
        raise PatchCommandError("install-packages requires boolean windowOnly")
    packages = cmd.get("packages")
    if not isinstance(packages, list) or not 1 <= len(packages) <= MAX_INSTALL_PACKAGES:
        raise PatchCommandError(f"install-packages requires 1..{MAX_INSTALL_PACKAGES} package names")
    invalid = [p for p in packages if not valid_package_name(p)]
    if invalid:
        shown = ", ".join(repr(p)[:40] for p in invalid[:5])
        raise PatchCommandError(f"install-packages refused invalid package names: {shown}")
    if len(set(packages)) != len(packages):
        raise PatchCommandError("install-packages refused duplicate package names")
    non_routine = [f"{p} ({tier_for(p)})" for p in packages if tier_for(p) != "routine"]
    if non_routine:
        raise PatchCommandError("install-packages refused non-routine packages: " + ", ".join(non_routine[:10]))
    return list(packages), window_only


def validate_remediation_payload(cmd: dict) -> str:
    """Validate a typed remediation command. Returns the remediation name."""
    command = cmd.get("command") if isinstance(cmd, dict) else None
    if command not in REMEDIATION_COMMANDS:
        raise PatchCommandError(f"unknown remediation: {str(command)[:60]}")
    if "args" in cmd or "packages" in cmd:
        raise PatchCommandError(f"{command} refuses args and packages")
    return command


def _valid_window(start: object, end: object) -> bool:
    ints = all(isinstance(v, int) and not isinstance(v, bool) for v in (start, end))
    return ints and 0 <= start <= 23 and 1 <= end <= 24 and start < end  # type: ignore[operator]


def patch_window(config: BeornConfig) -> tuple[int, int]:
    """Host-local patch window [start, end) in hours.

    Order: policy.reboot_policy_path (Mithrandir's reboot-policy.json) when set,
    else policy.patch_window_start_hour/end_hour, else 02:00-06:00. A configured
    but unreadable or invalid source raises, so window-only work fails closed.
    """
    path = getattr(config.policy, "reboot_policy_path", "") or ""
    if path:
        try:
            window = json.loads(Path(path).read_text())["window"]
            start, end = window["startHour"], window["endHour"]
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise PatchCommandError(f"patch window unreadable from reboot policy: {type(e).__name__}") from e
        if not _valid_window(start, end):
            raise PatchCommandError("patch window invalid in reboot policy")
        return start, end
    start = getattr(config.policy, "patch_window_start_hour", DEFAULT_PATCH_WINDOW[0])
    end = getattr(config.policy, "patch_window_end_hour", DEFAULT_PATCH_WINDOW[1])
    if not _valid_window(start, end):
        raise PatchCommandError("patch window invalid in Beorn policy config")
    return start, end


def in_patch_window(config: BeornConfig, now: Optional[datetime] = None) -> bool:
    """Same rule as Mithrandir inPatchWindow: start <= local hour < end."""
    start, end = patch_window(config)
    hour = (now or datetime.now()).hour
    return start <= hour < end
