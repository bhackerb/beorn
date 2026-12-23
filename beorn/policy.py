"""Update policy — decide what to auto-apply and what to hold."""

from __future__ import annotations

import fnmatch
import subprocess
import time
from datetime import datetime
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
