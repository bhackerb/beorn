"""CLI commands — scan, status, report, apply, daemon, init."""

from __future__ import annotations

import argparse
import hashlib
import tempfile
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from beorn import __version__
from beorn.config import (
    CONFIG_PATH,
    STATE_DIR,
    BeornConfig,
    ensure_dirs,
    load_config,
)
from beorn.policy import REMEDIATION_COMMANDS, require_protocol2_claim


REBOOT_REQUIRED_FILE = "/var/run/reboot-required"
REBOOT_STATE_FILE = STATE_DIR / "reboot_state.json"
LAST_APPLY_FILE = STATE_DIR / "last_apply.json"
MAINTENANCE_STATE_FILE = STATE_DIR / "maintenance_state.json"
STALE_REBOOT_HOURS = 72


def _persist_apply_result(command: str, result: object, applicable: list) -> None:
    """Snapshot an apply outcome to STATE_DIR/last_apply.json so reporter.py
    can fold it into the next report. Mithrandir-side reads this to render
    "tried 3, applied 1, 2 blocked" on the Security tab.
    """
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        # `result` is an UpdateResult dataclass; pull what we need without
        # taking a hard import dependency on the type.
        applied = list(getattr(result, "applied", []) or [])
        skipped = list(getattr(result, "skipped", []) or [])
        failed = list(getattr(result, "failed", []) or [])
        log = list(getattr(result, "log", []) or [])
        success = bool(getattr(result, "success", False))
        # Detect blockers from log lines (the updater pre-flight emits
        # "blocked by held dependency [pkg1, pkg2]").
        blockers: list[str] = []
        for line in log:
            if "blocked by held dependency [" in line:
                start = line.find("[") + 1
                end = line.find("]", start)
                if start > 0 and end > start:
                    blockers = [b.strip() for b in line[start:end].split(",") if b.strip()]
        snapshot = {
            "command": command,
            "attemptedAt": datetime.utcnow().isoformat() + "Z",
            "targets": [u.package for u in applicable],
            "applied": applied,
            "skipped": skipped,
            "failed": failed,
            "blockers": blockers,
            "success": success,
            "summary": result.summary() if hasattr(result, "summary") else "",
            # Trim log for transport — operator reads the journal for full detail.
            "log": [str(line)[:300] for line in log][-10:],
        }
        REBOOT_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        LAST_APPLY_FILE.write_text(json.dumps(snapshot, indent=2))
    except OSError as e:
        print(f"[{_ts()}] Failed to persist apply result: {e}")


def _check_pending_reboot(config: BeornConfig) -> None:
    """Scheduler for /var/run/reboot-required.

    Runs every daemon cycle. Three behaviors:

    1. Persist current state (age + path) to STATE_DIR/reboot_state.json
       so reporter.py can include it in the next report (Mithrandir uses
       this to surface a "reboot in N hours" countdown + the 72h stale
       Discord ping).
    2. If `auto_reboot` is enabled AND we're in the configured maintenance
       hour AND we haven't already scheduled today: invoke `shutdown -r +5`.
       The 5-minute lead lets the daemon flush its report first and gives
       any in-flight package work a chance to settle.
    3. If pending > 72h: don't auto-reboot (something's clearly wrong with
       the schedule); just record `stale: true` so Mithrandir alerts.
    """
    if not os.path.exists(REBOOT_REQUIRED_FILE):
        # Clear stale state when reboot is no longer needed.
        try:
            if REBOOT_STATE_FILE.exists():
                REBOOT_STATE_FILE.unlink()
        except OSError:
            pass
        return

    try:
        mtime = os.path.getmtime(REBOOT_REQUIRED_FILE)
    except OSError:
        return
    age_hours = (time.time() - mtime) / 3600.0
    pending_since = datetime.fromtimestamp(mtime).isoformat() + "Z"

    state = {}
    try:
        if REBOOT_STATE_FILE.exists():
            state = json.loads(REBOOT_STATE_FILE.read_text())
    except (OSError, json.JSONDecodeError):
        state = {}

    state["pendingSince"] = pending_since
    state["pendingHours"] = round(age_hours, 1)
    state["stale"] = age_hours >= STALE_REBOOT_HOURS

    # Read the trigger packages, if available
    try:
        pkgs_path = "/var/run/reboot-required.pkgs"
        if os.path.exists(pkgs_path):
            state["triggerPackages"] = [p.strip() for p in open(pkgs_path).readlines() if p.strip()][:8]
    except OSError:
        pass

    # Decide whether to schedule now.
    now = datetime.now()
    today_iso = now.strftime("%Y-%m-%d")
    last_scheduled_day = state.get("lastScheduledDay")
    in_window = now.hour == config.policy.maintenance_hour
    can_schedule = (
        getattr(config.policy, "auto_reboot", config.role == "server")
        and in_window
        and not state["stale"]                      # past 72h: hand off to operator
        and last_scheduled_day != today_iso         # already scheduled this day
    )

    if can_schedule:
        try:
            cmd = ["sudo", "shutdown", "-r", "+5", f"Beorn auto-reboot (pending {age_hours:.0f}h)"]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            scheduled_at = now.isoformat()
            if res.returncode == 0:
                state["lastScheduledDay"] = today_iso
                state["lastScheduledAt"] = scheduled_at
                state["lastScheduledFor"] = (now.replace(microsecond=0)).isoformat()
                state["lastScheduleError"] = None
                print(f"[{_ts()}] Reboot scheduled — `shutdown -r +5` issued ({age_hours:.0f}h pending).")
            else:
                state["lastScheduleError"] = (res.stderr or res.stdout or "").strip()[:200]
                print(f"[{_ts()}] Reboot schedule failed: {state['lastScheduleError']}")
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
            state["lastScheduleError"] = str(e)[:200]
            print(f"[{_ts()}] Reboot schedule errored: {e}")
    elif state["stale"] and not state.get("staleReportedDay"):
        # Mark that we've crossed the threshold so reporter can dispatch a
        # one-time ping. Mithrandir clears its dedup separately.
        state["staleReportedDay"] = today_iso
        print(f"[{_ts()}] Pending reboot is stale ({age_hours:.1f}h). Stale flag set; Mithrandir will alert.")

    try:
        REBOOT_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        REBOOT_STATE_FILE.write_text(json.dumps(state, indent=2))
    except OSError as e:
        print(f"[{_ts()}] Failed to persist reboot state: {e}")


def cmd_scan(args: argparse.Namespace, config: BeornConfig) -> int:
    """One-shot update + security scan, print results."""
    from beorn.scanner import full_scan
    from beorn.security import full_security_scan
    from beorn.engine import Carrock

    print(f"Beorn scanning {config.hostname} ({config.role})...\n")

    # Hive (Plugins)
    print("=== The Hive (Plugins) ===")
    carrock = Carrock(config)
    bee_results = carrock.run_all()
    for name, res in bee_results.items():
        print(f"  {name.upper()}: {res.summary}")
        if res.data.get("changes"):
            for change in res.data["changes"]:
                print(f"    ! {change}")
    print()

    # Update scan
    print("=== Updates ===")
    scan = full_scan()
    print(scan.summary())
    if scan.updates:
        for u in scan.updates:
            marker = " [SECURITY]" if u.update_type.value == "security" else ""
            print(
                f"  {u.source}: {u.package} {u.current_version} -> {u.new_version}{marker}"
            )
    if scan.reboot_required:
        print("\n  *** REBOOT REQUIRED ***")
    if scan.restart_services:
        print(f"\n  Services needing restart: {', '.join(scan.restart_services)}")
    if scan.errors:
        print(f"\n  Errors: {'; '.join(scan.errors)}")

    # Security scan
    print("\n=== Security ===")
    sec_report = full_security_scan(config)
    print(sec_report.summary())
    print(sec_report.format_text())
    if sec_report.errors:
        print(f"\n  Errors: {'; '.join(sec_report.errors)}")

    return 0


def cmd_status(args: argparse.Namespace, config: BeornConfig) -> int:
    """Show current state — pending updates, security posture."""
    from beorn.scanner import full_scan, check_reboot_required
    from beorn.security import full_security_scan

    print(f"Beorn v{__version__} — {config.hostname} ({config.role})")
    print(f"Config: {CONFIG_PATH}")
    print()

    scan = full_scan()
    sec = full_security_scan(config)

    print(f"Updates:  {scan.summary()}")
    print(f"Security: {sec.summary()}")

    if check_reboot_required():
        print("\n*** REBOOT REQUIRED ***")

    return 0


def cmd_apply(args: argparse.Namespace, config: BeornConfig) -> int:
    """Apply security updates."""
    from beorn.scanner import full_scan
    from beorn.policy import get_auto_applicable, classify_scan
    from beorn.updater import apply_updates

    scan = full_scan()
    classified = classify_scan(scan, config)
    applicable = classified["auto_apply"]

    if not applicable:
        print("No security updates to apply.")
        return 0

    print(f"Security updates to apply ({len(applicable)}):")
    for u in applicable:
        print(f"  {u.package} {u.current_version} -> {u.new_version}")

    if classified["held"]:
        print(f"\nHeld packages ({len(classified['held'])}):")
        for u in classified["held"]:
            print(f"  {u.package} (held by policy)")

    if not args.yes:
        try:
            answer = input("\nProceed? [y/N] ").strip().lower()
            if answer not in ("y", "yes"):
                print("Aborted.")
                return 1
        except (EOFError, KeyboardInterrupt):
            print("\nAborted.")
            return 1

    result = apply_updates(applicable, config)
    print(f"\nResult: {result.summary()}")
    for line in result.log:
        print(f"  {line}")

    return 0 if result.success else 1


def cmd_report(args: argparse.Namespace, config: BeornConfig) -> int:
    """Send full report to Mithrandir."""
    from beorn.scanner import full_scan
    from beorn.security import full_security_scan
    from beorn.reporter import send_report

    print(f"Scanning {config.hostname}...")
    scan = full_scan()
    sec = full_security_scan(config)

    print("Sending report...")
    messages = send_report(config, scan, sec)
    for msg in messages:
        print(f"  {msg}")

    return 0


def _execute_command(cmd: dict, config: BeornConfig) -> str:
    """Execute a command received from Mithrandir."""
    from beorn.scanner import full_scan
    from beorn.security import full_security_scan
    from beorn.policy import get_auto_applicable, classify_scan
    from beorn.updater import apply_updates
    from beorn.reporter import send_report
    from beorn.config import update_config_policy

    command = cmd.get("command", "")
    print(f"[{_ts()}] Command received: {command}")
    outcome = "Command completed"

    if command == "scan":
        scan_result = full_scan()
        if scan_result.errors:
            send_report(config, scan_result)
            raise RuntimeError("scan incomplete: " + "; ".join(scan_result.errors))
        sec_result = full_security_scan(config)
        outcome = scan_result.summary()
        print(f"[{_ts()}] Scan complete — {scan_result.summary()}, {sec_result.summary()}")
        messages = send_report(config, scan_result, sec_result)
        for msg in messages:
            print(f"[{_ts()}]   {msg}")

    elif command == "apply-security":
        scan_result = full_scan()
        if scan_result.errors:
            send_report(config, scan_result)
            raise RuntimeError("scan incomplete: " + "; ".join(scan_result.errors))
        if getattr(scan_result, "native_manager", "apt") != "apt":
            send_report(config, scan_result)
            raise RuntimeError("apply-security unsupported for native package manager " + str(getattr(scan_result, "native_manager", "unknown")) + "; inventory reported, use the host update authority")
        classified = classify_scan(scan_result, config)
        applicable = classified["auto_apply"]
        if applicable:
            pkgs = ", ".join(p.package for p in applicable)
            print(f"[{_ts()}] Applying {len(applicable)} security updates: {pkgs}")
            result = apply_updates(applicable, config)
            outcome = result.summary()
            print(f"[{_ts()}] Apply result: {result.summary()}")
            # Print every log line so failures are diagnosable in journalctl.
            # Without this the agent silently emitted "N FAILED" with no error
            # context (2026-05-05 audit: 2 attempts both failed without a
            # single visible reason — apt stderr was being dropped).
            for line in result.log:
                print(f"[{_ts()}]   {line}")
            # Persist for the next report so Mithrandir's UI can show
            # "tried 3, applied 1, 2 blocked by held [nodejs]".
            _persist_apply_result(command, result, applicable)
            if not result.success:
                raise RuntimeError(result.summary())
            sec_result = full_security_scan(config)
            send_report(config, full_scan(), sec_result)
        else:
            outcome = "No applicable security updates (policy or holds may exclude candidates)"
            print(f"[{_ts()}] No applicable security updates.")
            _persist_apply_result(command, type("R", (), {
                "applied": [], "skipped": [], "failed": [], "log": ["No applicable security updates"],
                "success": True, "summary": lambda self="": "no targets"
            })(), [])

    elif command == "install-packages":
        require_protocol2_claim(cmd, config)
        outcome = _run_install_packages(cmd, config)

    elif command in REMEDIATION_COMMANDS:
        require_protocol2_claim(cmd, config)
        outcome = _run_remediation(cmd, config)

    elif command == "enable-auto-security":
        update_config_policy(auto_security=True)
        config.policy.auto_security = True
        print(f"[{_ts()}] Mode set to Protective (auto_security=True)")

    elif command == "disable-auto-security":
        update_config_policy(auto_security=False)
        config.policy.auto_security = False
        print(f"[{_ts()}] Mode set to Audit (auto_security=False)")

    elif command == "hold":
        pkg = cmd.get("args", "")
        if pkg and pkg not in config.policy.hold_packages:
            config.policy.hold_packages.append(pkg)
            print(f"[{_ts()}] Held package: {pkg}")

    elif command == "unhold":
        pkg = cmd.get("args", "")
        if pkg in config.policy.hold_packages:
            config.policy.hold_packages.remove(pkg)
            print(f"[{_ts()}] Unheld package: {pkg}")

    else:
        raise ValueError(f"Unknown command: {command}")
    return outcome


def _report_best_effort(config: BeornConfig, scan_result=None) -> None:
    """Send a fresh report; a reporting failure never changes a command outcome."""
    from beorn.scanner import full_scan
    from beorn.security import full_security_scan
    from beorn.reporter import send_report

    try:
        if scan_result is None:
            scan_result = full_scan()
        for message in send_report(config, scan_result, full_security_scan(config)):
            print(f"[{_ts()}]   {message}")
    except Exception as e:
        print(f"[{_ts()}] Report after command failed: {str(e)[:200]}")


def _run_install_packages(cmd: dict, config: BeornConfig, clock=datetime.now) -> str:
    """Sentinel routine-tier install (protocol 2). Raises so the receipt fails.

    Host-side defense in depth: strict payload and tier validation, the
    host-local window for windowOnly batches (checked at start and again
    just before the real install), a fresh scan, fresh fail-closed holds,
    and unsafe-transaction refusal before anything is installed. On a pacman
    host the names are requests: beorn.pacman installs whole dependency groups.
    """
    from types import SimpleNamespace
    from beorn.policy import fresh_system_holds, in_patch_window, is_held_name, patch_window, validate_install_payload
    from beorn.scanner import full_scan
    from beorn.updater import apply_routine_apt_packages
    from beorn.pacman import apply_routine_pacman_packages

    requested, window_only = validate_install_payload(cmd)
    if window_only and not in_patch_window(config, clock()):
        start, end = patch_window(config)
        raise RuntimeError(f"install-packages refused: windowOnly outside host window {start:02d}:00-{end:02d}:00")

    scan_result = full_scan()
    if scan_result.errors:
        _report_best_effort(config, scan_result)
        raise RuntimeError("install-packages refused: scan incomplete: " + "; ".join(scan_result.errors)[:200])
    manager = getattr(scan_result, "native_manager", "apt")
    # A pacman host whose scan lists apt candidates is not a host we understand.
    consistent = manager == "pacman" and not any(u.source == "apt" for u in scan_result.updates)
    if manager != "apt" and not consistent:
        _report_best_effort(config, scan_result)
        raise RuntimeError(f"install-packages refused: native package manager {manager} is not apt")

    # pacman's own holds (IgnorePkg, IgnoreGroup) cover whole groups, so beorn.pacman reads them.
    system_holds = fresh_system_holds() if manager == "apt" else set()
    pending = {u.package: u for u in scan_result.updates if u.source == manager}
    applicable, held, not_pending = [], [], []
    for name in requested:
        update = pending.get(name)
        if update is None:
            not_pending.append(name)
        elif is_held_name(name, config, system_holds):
            held.append(name)
        else:
            applicable.append(update)
    notes = []
    if held:
        notes.append(f"held, skipped: {', '.join(held)}")
    if not_pending:
        notes.append(f"not pending, skipped: {', '.join(not_pending)}")
    for note in notes:
        print(f"[{_ts()}] install-packages {note}")

    if not applicable:
        summary = "install-packages no-op: no eligible pending candidates" + (f" ({'; '.join(notes)})" if notes else "")
        _persist_apply_result("install-packages", SimpleNamespace(
            applied=[], skipped=held + not_pending, failed=[], log=[summary], success=True,
            summary=lambda: "no targets",
        ), [])
        _report_best_effort(config)
        return summary[:300]

    print(f"[{_ts()}] install-packages: {len(applicable)} routine {manager} package(s): {', '.join(u.package for u in applicable)}")
    window_check = (lambda: in_patch_window(config, clock())) if window_only else None
    if manager == "pacman":
        result = apply_routine_pacman_packages(applicable, config, window_check=window_check)
    else:
        result = apply_routine_apt_packages(applicable, config, system_holds=system_holds, window_check=window_check)
    result.skipped.extend(held + not_pending)
    result.log.extend(notes)
    for line in result.log:
        print(f"[{_ts()}]   {line}")
    _persist_apply_result("install-packages", result, applicable)
    _report_best_effort(config)
    summary = f"install-packages: {result.summary()}"
    if result.health:
        summary += f"; {result.health}"
    if not result.success:
        refusal = next((line for line in result.log if line.startswith(("REFUSED", "ABORT", "apt-get"))), "")
        raise RuntimeError((summary + (f"; {refusal}" if refusal else ""))[:300])
    return summary[:300]


def _run_remediation(cmd: dict, config: BeornConfig) -> str:
    """One typed remediation (protocol 2). No args, no packages, no free text."""
    from beorn.policy import validate_remediation_payload
    from beorn.scanner import full_scan, native_manager
    from beorn import pacman, updater

    command = validate_remediation_payload(cmd)
    on_pacman = native_manager() == "pacman"
    if on_pacman and command in ("dpkg-configure", "apt-fix-broken"):
        raise RuntimeError(f"{command} refused: this host uses pacman, not apt")
    if command == "dpkg-configure":
        try:
            return updater.remediate_dpkg_configure()
        finally:
            _report_best_effort(config)
    if command == "apt-fix-broken":
        try:
            return updater.remediate_apt_fix_broken(config)
        finally:
            _report_best_effort(config)
    if command == "wait-for-lock":
        return pacman.wait_for_lock() if on_pacman else updater.wait_for_package_locks()
    if command == "clean-package-cache":
        return pacman.clean_package_cache() if on_pacman else updater.clean_package_cache()
    # refresh-package-lists. On pacman the scan itself refreshes a private
    # database; the system one must not get ahead of what is installed.
    outcome = "private package database refreshed" if on_pacman else updater.refresh_package_lists()
    scan_result = full_scan()
    _report_best_effort(config, scan_result)
    if scan_result.errors:
        raise RuntimeError("package lists refreshed but scan incomplete: " + "; ".join(scan_result.errors)[:200])
    return f"{outcome}; {scan_result.summary()}"


def _handle_command_cycle(cmd, config):
    """Serialize executions across daemon processes, including after operator reconciliation.

    An overdue receipt is uncertainty, not cancellation. Even if another daemon
    claims a newly queued command, it must never overlap the still-running work.
    """
    import fcntl
    import os
    lock_path = MAINTENANCE_STATE_FILE.parent / "command-execution.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"[{_ts()}] Command execution already active; held without replay")
            return
        _handle_command_cycle_unlocked(cmd, config)
    finally:
        os.close(fd)


def _handle_command_cycle_unlocked(cmd, config):
    """Retry private receipts before new work; never repeat execution to repair an ack."""
    from beorn.reporter import acknowledge_command
    outbox = MAINTENANCE_STATE_FILE.parent / "command-receipts"
    legacy_path = MAINTENANCE_STATE_FILE.parent / "command-receipt.json"
    paths = sorted(outbox.glob("*.json")) if outbox.exists() else []
    if legacy_path.exists():
        paths.insert(0, legacy_path)
    pending_ids = set()
    for path in paths:
        try:
            # Also repair permissions on receipts written by earlier versions.
            path.chmod(0o600)
            receipt = json.loads(path.read_text())
            previous = receipt["command"]
            if not previous.get("id") or not previous.get("claimToken"):
                path.unlink()  # Legacy delivery has no acknowledgement protocol.
                continue
            pending_ids.add(previous["id"])
            if acknowledge_command(config, previous, receipt["success"], receipt["summary"]):
                path.unlink()
        except (OSError, ValueError, KeyError, TypeError) as e:
            print(f"[{_ts()}] Command receipt retry failed: {type(e).__name__}")
    if not cmd or cmd.get("id") in pending_ids:
        return
    success, summary = False, "Command failed"
    try:
        summary = _execute_command(cmd, config)
        success = True
    except Exception as e:
        summary = str(e)[:300]
        print(f"[{_ts()}] Command execution failed: {summary}")
    if not cmd.get("id") or not cmd.get("claimToken"):
        print(f"[{_ts()}] Legacy command delivered without completion acknowledgement support")
        return
    receipt = {"command": cmd, "success": success, "summary": summary}
    path = outbox / (hashlib.sha256(str(cmd["id"]).encode()).hexdigest() + ".json")
    temporary = None
    persisted = False
    try:
        outbox.mkdir(parents=True, mode=0o700, exist_ok=True)
        outbox.chmod(0o700)
        fd, name = tempfile.mkstemp(prefix=".receipt-", dir=outbox)
        temporary = Path(name)  # mkstemp creates exclusively with mode 0600.
        with os.fdopen(fd, "w") as handle:
            json.dump(receipt, handle)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
        persisted = True
    except OSError as e:
        print(f"[{_ts()}] Command completed but receipt persistence failed: {type(e).__name__}; reconcile on server if acknowledgement fails")
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    if acknowledge_command(config, cmd, success, summary) and persisted:
        path.unlink()


def _check_security_maintenance(config: BeornConfig):
    """Check every cycle; claim today's attempt durably before scanning or applying.

    The maintenance hour uses the same local clock as Beorn's existing policy.
    An unreadable guard fails closed, and failed attempts wait until the next day.
    """
    from beorn.scanner import full_scan
    from beorn.security import full_security_scan
    from beorn.policy import get_auto_applicable, should_auto_apply_now
    from beorn.updater import apply_updates
    from beorn.reporter import send_report
    from types import SimpleNamespace

    if not should_auto_apply_now(config):
        return None
    today = datetime.now().strftime("%Y-%m-%d")
    state = {}
    try:
        if MAINTENANCE_STATE_FILE.exists():
            state = json.loads(MAINTENANCE_STATE_FILE.read_text())
            if not isinstance(state, dict):
                raise ValueError("maintenance state is not an object")
        if state.get("lastAttemptDay") == today:
            return None
        state = {"lastAttemptDay": today, "status": "started"}
        MAINTENANCE_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        temporary = MAINTENANCE_STATE_FILE.with_suffix(".tmp")
        temporary.write_text(json.dumps(state, indent=2))
        temporary.replace(MAINTENANCE_STATE_FILE)
    except (OSError, ValueError) as e:
        print(f"[{_ts()}] Security maintenance blocked: cannot persist attempt guard: {e}")
        return None

    scan_result = None
    applicable = []
    applied_result = None
    try:
        print(f"[{_ts()}] Running maintenance update scan...")
        scan_result = full_scan()
        if scan_result.errors:
            raise RuntimeError("maintenance scan incomplete: " + "; ".join(scan_result.errors))
        applicable = get_auto_applicable(scan_result, config)
        if applicable:
            print(f"[{_ts()}] Auto-applying {len(applicable)} security updates...")
            applied_result = apply_updates(applicable, config)
            print(f"[{_ts()}] Apply result: {applied_result.summary()}")
            for line in applied_result.log:
                print(f"[{_ts()}]   {line}")
            _persist_apply_result("auto-security", applied_result, applicable)
            state["status"] = "completed" if applied_result.success else "failed"
            if not applied_result.success:
                state["error"] = (applied_result.summary() + ": " +
                                  "; ".join(str(line) for line in applied_result.log))[:300]
            # Report current pending packages, never the pre-apply inventory.
            scan_result = None
            scan_result = full_scan()
        else:
            state["status"] = "no-targets"
            print(f"[{_ts()}] No applicable security updates in maintenance window.")
    except Exception as e:
        state["status"] = "failed"
        state["error"] = str(e)[:300]
        print(f"[{_ts()}] Security maintenance failed: {e}")
        if applied_result is None:
            _persist_apply_result("auto-security", SimpleNamespace(
                applied=[], skipped=[], failed=[u.package for u in applicable],
                log=[str(e)], success=False, summary=lambda: "maintenance failed",
            ), applicable)
    finally:
        try:
            temporary.write_text(json.dumps(state, indent=2))
            temporary.replace(MAINTENANCE_STATE_FILE)
        except OSError as e:
            print(f"[{_ts()}] Failed to persist maintenance outcome: {e}")

    # Publish the outcome before reporter reads maintenance_state.json. Failures
    # also get one immediate reporting attempt, without retrying package work.
    if applicable or state["status"] == "failed":
        try:
            if scan_result is None:
                scan_result = full_scan()
            for message in send_report(config, scan_result, full_security_scan(config)):
                print(f"[{_ts()}]   {message}")
        except Exception as e:
            state["reportingError"] = str(e)[:250]
            print(f"[{_ts()}] Maintenance report failed: {e}")
            try:
                temporary.write_text(json.dumps(state, indent=2))
                temporary.replace(MAINTENANCE_STATE_FILE)
            except OSError as persistence_error:
                print(f"[{_ts()}] Failed to persist maintenance reporting error: {persistence_error}")
    return scan_result


def cmd_daemon(args: argparse.Namespace, config: BeornConfig) -> int:
    """Run as background daemon — scan on schedule, auto-apply security."""
    from beorn.scanner import full_scan
    from beorn.security import full_security_scan
    from beorn.reporter import send_report, poll_command
    from beorn.engine import Carrock

    print(f"Beorn daemon starting — {config.hostname} ({config.role})")
    print(f"  Update scan every {config.schedule.update_scan_hours}h")
    print(f"  Security scan every {config.schedule.security_scan_hours}h")
    print(f"  Report every {config.schedule.report_hours}h")
    print(f"  Command poll every 5m")
    print(f"  Maintenance window: {config.policy.maintenance_hour}:00")
    print()

    carrock = Carrock(config)
    last_update_scan = 0.0
    last_security_scan = 0.0
    last_report = 0.0
    last_fettle_snapshot = None

    update_interval = config.schedule.update_scan_hours * 3600
    security_interval = config.schedule.security_scan_hours * 3600
    report_interval = config.schedule.report_hours * 3600

    try:
        while True:
            now = time.time()
            scan_result = None
            sec_result = None

            # Command poll — check for instructions from Mithrandir
            cmd = poll_command(config)
            _handle_command_cycle(cmd, config)

            # Pulse Check (The Hive)
            pulse_results = carrock.run_pulse()
            for name, res in pulse_results.items():
                if res.data.get("changes"):
                    print(f"[{_ts()}]   ALERT [{name.upper()}]: {res.summary}")

            # Maintenance runs independently of the six-hour scan cadence.
            maintenance_scan = _check_security_maintenance(config)
            if maintenance_scan is not None:
                scan_result = maintenance_scan
                last_update_scan = now

            # Update scan
            if now - last_update_scan >= update_interval:
                print(f"[{_ts()}] Running update scan...")
                scan_result = full_scan()
                print(f"[{_ts()}] Updates: {scan_result.summary()}")
                last_update_scan = now

            # Pending-reboot scheduler — runs every cycle, refreshes state
            # for the report and schedules `shutdown -r +5` once per day in
            # the maintenance hour. >72h pending flips a stale flag for
            # Mithrandir-side Discord nudge.
            try:
                _check_pending_reboot(config)
            except Exception as e:
                print(f"[{_ts()}] Reboot check errored: {e}")

            # Security scan
            if now - last_security_scan >= security_interval:
                print(f"[{_ts()}] Running security scan...")
                sec_result = full_security_scan(config)
                print(f"[{_ts()}] Security: {sec_result.summary()}")
                last_security_scan = now

            # The audit timer writes evidence independently; publish it on the
            # next cycle instead of waiting for the normal 24-hour report.
            try:
                fettle_snapshot = (STATE_DIR / "fettle-pilot.json").stat().st_mtime_ns
            except OSError:
                fettle_snapshot = None
            audit_changed = fettle_snapshot != last_fettle_snapshot
            # Report
            if now - last_report >= report_interval or audit_changed:
                if not scan_result:
                    scan_result = full_scan()
                if not sec_result:
                    sec_result = full_security_scan(config)
                print(f"[{_ts()}] Sending report to Mithrandir...")
                messages = send_report(config, scan_result, sec_result)
                for msg in messages:
                    print(f"[{_ts()}]   {msg}")
                last_report = now
                last_fettle_snapshot = fettle_snapshot

            # Sleep 5 minutes between checks
            time.sleep(300)

    except KeyboardInterrupt:
        print(f"\n[{_ts()}] Daemon stopped.")
        return 0


def cmd_init(args: argparse.Namespace, config: BeornConfig) -> int:
    """Create config file interactively."""
    ensure_dirs()

    if CONFIG_PATH.exists() and not args.force:
        print(f"Config already exists at {CONFIG_PATH}")
        print("Use --force to overwrite.")
        return 1

    import socket

    hostname = input(f"Hostname [{socket.gethostname()}]: ").strip()
    if not hostname:
        hostname = socket.gethostname()

    role = input("Role (workstation/server/nas) [workstation]: ").strip()
    if role not in ("workstation", "server", "nas"):
        role = "workstation"

    api_key = input("Mithrandir API key (blank to skip): ").strip()
    engram_secret = input("Engram secret (blank to skip): ").strip()

    # Find the example config
    example = Path(__file__).parent.parent / "config.example.yaml"
    if example.exists():
        content = example.read_text()
    else:
        # Inline fallback
        content = _DEFAULT_CONFIG

    content = content.replace('hostname: "laptop"', f'hostname: "{hostname}"')
    content = content.replace('role: "workstation"', f'role: "{role}"')
    if api_key:
        content = content.replace('api_key: ""', f'api_key: "{api_key}"')
    if engram_secret:
        content = content.replace(
            'engram_secret: ""', f'engram_secret: "{engram_secret}"'
        )

    CONFIG_PATH.write_text(content)
    print(f"\nConfig written to {CONFIG_PATH}")
    print("Edit it to fine-tune settings, then run: beorn scan")

    return 0


def _ts() -> str:
    """Current timestamp string."""
    return datetime.now().strftime("%H:%M:%S")


_DEFAULT_CONFIG = """\
hostname: "unknown"
role: "workstation"
mithrandir:
  url: "https://gwaihir.bhackerb.com"
  api_key: ""
  engram_url: "https://engram.bhackerb.com/mcp"
  engram_secret: ""
schedule:
  update_scan_hours: 6
  security_scan_hours: 12
  report_hours: 24
policy:
  auto_security: true
  hold_packages:
    - "nvidia-*"
    - "linux-image-*"
    - "postgresql-*"
    - "docker-ce"
  maintenance_hour: 3
security:
  check_ufw: true
  check_fail2ban: true
  check_ssh_config: true
  check_open_ports: true
  check_listening_services: true
  alert_on_new_port: true
"""


def main() -> None:
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="beorn",
        description="Beorn — lightweight security & update agent",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"beorn {__version__}",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to config file (default: ~/.config/beorn/config.yaml)",
    )

    sub = parser.add_subparsers(dest="command")

    # scan
    sub.add_parser("scan", help="One-shot update + security scan")

    # status
    sub.add_parser("status", help="Show current state")

    # apply
    apply_p = sub.add_parser("apply", help="Apply security updates")
    apply_p.add_argument("-y", "--yes", action="store_true", help="Skip confirmation")

    # report
    sub.add_parser("report", help="Send full report to Mithrandir")

    # daemon
    sub.add_parser("daemon", help="Run as background daemon")

    # init
    init_p = sub.add_parser("init", help="Create config file")
    init_p.add_argument(
        "--force", action="store_true", help="Overwrite existing config"
    )

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    config = load_config(args.config)

    commands = {
        "scan": cmd_scan,
        "status": cmd_status,
        "apply": cmd_apply,
        "report": cmd_report,
        "daemon": cmd_daemon,
        "init": cmd_init,
    }

    handler = commands.get(args.command)
    if handler:
        sys.exit(handler(args, config))
    else:
        parser.print_help()
        sys.exit(1)
