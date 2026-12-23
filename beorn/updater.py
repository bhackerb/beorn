"""Apply updates with pre/post checks and safety guards."""

from __future__ import annotations

import fcntl
import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from beorn.config import BeornConfig
from beorn.scanner import PendingUpdate


@dataclass
class UpdateResult:
    success: bool = False
    applied: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    log: list[str] = field(default_factory=list)
    healthy: bool = True
    health: str = ""

    def summary(self) -> str:
        parts = []
        if self.applied:
            parts.append(f"{len(self.applied)} applied")
        if self.failed:
            parts.append(f"{len(self.failed)} FAILED")
        if self.skipped:
            parts.append(f"{len(self.skipped)} skipped")
        if not self.healthy:
            parts.append("HEALTH DEGRADED")
        return " | ".join(parts) if parts else "nothing to do"


def _run(cmd: list[str], timeout: int = 300) -> tuple[str, str, int]:
    """Run a command and return (stdout, stderr, returncode)."""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
        )
        return result.stdout, result.stderr, result.returncode
    except FileNotFoundError:
        return "", f"{cmd[0]}: not found", 127
    except subprocess.TimeoutExpired:
        return "", f"{cmd[0]}: timed out after {timeout}s", 124


def check_disk_space(min_mb: int = 500) -> tuple[bool, str]:
    """Verify enough disk space on /. Returns (ok, message)."""
    try:
        stat = shutil.disk_usage("/")
        free_mb = stat.free // (1024 * 1024)
        if free_mb < min_mb:
            return False, f"Only {free_mb}MB free on / (need {min_mb}MB)"
        return True, f"{free_mb}MB free on /"
    except OSError as e:
        return False, f"Cannot check disk space: {e}"


def hold_packages(config: BeornConfig) -> list[str]:
    """Apply apt-mark hold on configured packages. Returns list of held packages."""
    held: list[str] = []
    if not shutil.which("apt-mark"):
        return held

    for pattern in config.policy.hold_packages:
        if "*" in pattern:
            # Resolve wildcard against installed packages
            stdout, _, rc = _run(["dpkg", "--get-selections"])
            if rc == 0:
                for line in stdout.splitlines():
                    parts = line.split()
                    if parts and parts[-1] == "install":
                        import fnmatch
                        if fnmatch.fnmatch(parts[0], pattern):
                            _run(["sudo", "apt-mark", "hold", parts[0]])
                            held.append(parts[0])
        else:
            _, _, rc = _run(["sudo", "apt-mark", "hold", pattern])
            if rc == 0:
                held.append(pattern)

    return held


def apply_apt_updates(packages: list[PendingUpdate]) -> UpdateResult:
    """Apply apt updates for the given packages."""
    result = UpdateResult()

    if not packages:
        result.success = True
        return result

    apt_packages = [u for u in packages if u.source == "apt"]
    if not apt_packages:
        result.success = True
        return result

    # Pre-check: disk space
    ok, msg = check_disk_space()
    result.log.append(f"Disk check: {msg}")
    if not ok:
        result.log.append("ABORT: insufficient disk space")
        result.skipped = [u.package for u in apt_packages]
        return result

    # Run apt update first
    stdout, stderr, rc = _run(["sudo", "apt", "update", "-qq"], timeout=120)
    if rc != 0:
        result.log.append(f"apt update failed: {stderr.strip()}")
        result.failed = [u.package for u in apt_packages]
        return result

    # Pre-flight simulate. apt's solver may reject the upgrade because a
    # target package shares a tight `=` version dependency with a held
    # package (e.g. libnode115 can't go to u2 while nodejs is held at u1
    # since nodejs Depends libnode115 (= u1)). Detect this BEFORE running
    # the real install so we can surface a clean "blocked by held
    # dependency" message instead of an opaque "rc=100 FAILED".
    pkg_names = [u.package for u in apt_packages]
    sim_cmd = ["sudo", "apt", "install", "--simulate", "-y", "--only-upgrade"] + pkg_names
    sim_stdout, sim_stderr, sim_rc = _run(sim_cmd, timeout=120)
    applicable = pkg_names
    if sim_rc != 0:
        # Batch simulate failed. Partition: simulate each package alone to
        # find which ones actually pass. The single-package simulate is
        # cheap (~1-2s each) and we only do it on the failure path.
        # Without this, a single held-by-dependency package (e.g. libnode115
        # blocked by held nodejs) would skip every co-batched security
        # update including unrelated ones like linux-headers-amd64.
        applicable = []
        skipped: list[str] = []
        blocker_set: set[str] = set()
        for pkg in pkg_names:
            sub_rc = _run(
                ["sudo", "apt", "install", "--simulate", "-y", "--only-upgrade", pkg],
                timeout=60,
            )[2]
            if sub_rc == 0:
                applicable.append(pkg)
            else:
                skipped.append(pkg)
        if skipped:
            blockers = _detect_held_blockers(sim_stdout, sim_stderr)
            blocker_set.update(blockers)
            blocker_list = ", ".join(sorted(blocker_set)) or "(unknown — see apt output)"
            result.log.append(
                f"Pre-flight: skipping {len(skipped)} package(s) "
                f"({', '.join(skipped)}) — blocked by held dependency [{blocker_list}]. "
                f"Resolution: unhold the blocker(s) so the security update can flow, "
                f"OR add the target package(s) to config.policy.hold_packages."
            )
            result.skipped = skipped
        if not applicable:
            result.success = False
            return result

    # Install applicable packages
    cmd = [
        "sudo", "apt", "install", "-y",
        "--only-upgrade",
        "-o", "Dpkg::Options::=--force-confold",
    ] + applicable

    result.log.append(f"Running: {' '.join(cmd)}")
    stdout, stderr, rc = _run(cmd, timeout=600)

    if rc == 0:
        result.success = True
        result.applied = applicable
        result.log.append(f"Updates applied successfully: {', '.join(applicable)}")
    else:
        result.success = False
        result.failed = applicable
        result.log.append(f"apt install failed (rc={rc}): {stderr.strip()}")

    return result


def _detect_held_blockers(stdout: str, stderr: str) -> set[str]:
    """Parse apt simulate output for held-package conflicts.

    Returns the names of held packages whose version constraints are
    blocking the requested upgrade. Empty when no hold conflict is
    detected. Tries multiple patterns since apt's output varies by
    solver version:

    1. "Changing held packages: foo bar" (legacy solver, apt would unhold).
    2. "Held packages were changed and -y was used without ..." (apt CLI
       direct rejection — package list not always inline so we cross-
       reference apt-mark showhold).
    3. Solver-3 output: "Depends X (= old-version)" lines — X is the
       package being pinned to old; cross-reference with apt-mark
       showhold to find the *held parent* that's enforcing the pin.
    4. "may be caused by held packages" + "Unsatisfied dependencies"
       (vague hint — fall back to apt-mark showhold and intersect with
       packages mentioned in the error).
    """
    blockers: set[str] = set()
    combined = f"{stdout}\n{stderr}"
    lower = combined.lower()

    # Pattern 1
    for line in combined.splitlines():
        line = line.strip()
        if line.lower().startswith("changing held packages:"):
            for name in line.split(":", 1)[1].split():
                blockers.add(name.strip(",;"))
    if blockers:
        return blockers

    # Patterns 2-4: load the system hold list, then look for any held
    # package mentioned anywhere in the error output. apt's solver-3
    # error blocks reference the held parent by name (e.g. "nodejs:amd64
    # =... Depends libnode115 (= ...)") and the held parent is in
    # apt-mark showhold.
    if (
        "held packages" in lower
        or "unsatisfied dependencies" in lower
        or "held packages were changed" in lower
    ):
        try:
            held_out = subprocess.run(
                ["apt-mark", "showhold"], capture_output=True, text=True, timeout=10
            )
            held_names = {h.strip() for h in held_out.stdout.split() if h.strip()}
            for h in held_names:
                # Match on word boundary so libnode115 doesn't match libnode115-foo.
                if h in combined and (
                    f"{h}:" in combined or f" {h} " in combined or f"{h}=" in combined
                ):
                    blockers.add(h)
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            pass

    return blockers


def apply_updates(packages: list[PendingUpdate], config: BeornConfig) -> UpdateResult:
    """Apply updates, dispatching by source."""
    # Hold configured packages first
    held = hold_packages(config)
    if held:
        pass  # Holds applied silently

    # For now, only apt is supported for auto-apply
    apt_packages = [u for u in packages if u.source == "apt"]
    non_apt = [u for u in packages if u.source != "apt"]

    result = apply_apt_updates(apt_packages)
    result.skipped.extend([u.package for u in non_apt])

    return result


# ---------------------------------------------------------------------------
# Sentinel patch autonomy, Phase 2: routine apt installs and typed remediations
# ---------------------------------------------------------------------------

CORE_UNITS = ("mithrandir.service", "engram-http.service", "postgresql.service")
PACKAGE_LOCKS = (
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/var/lib/apt/lists/lock",
)
_SETTLING_STATES = ("activating", "reloading", "deactivating", "refreshing")


def _simulated_name(token: str) -> str:
    """'libfoo:amd64' -> 'libfoo'."""
    return token.split(":", 1)[0]


def assess_simulation(stdout: str, config: BeornConfig) -> list[str]:
    """Return the reasons an apt-get --simulate transaction is unsafe (empty = safe).

    Unsafe: any removal or purge, or any install/upgrade that touches a
    non-routine or held package, including as a transitive dependency.
    """
    from beorn.policy import is_held_name, tier_for

    problems: list[str] = []
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        action, name = parts[0], _simulated_name(parts[1])
        if action in ("Remv", "Purg"):
            problems.append(f"removes {name}")
        elif action == "Inst":
            tier = tier_for(name)
            if tier != "routine":
                problems.append(f"touches {tier} package {name}")
            elif is_held_name(name, config):
                problems.append(f"touches held package {name}")
    return problems


def _simulate_install(names: list[str], config: BeornConfig) -> tuple[bool, list[str], str, str]:
    """Simulate an only-upgrade, no-remove install. Returns (safe, problems, stdout, stderr)."""
    cmd = ["sudo", "apt-get", "install", "--simulate", "-y", "--only-upgrade", "--no-remove", "--"] + names
    stdout, stderr, rc = _run(cmd, timeout=120)
    problems = assess_simulation(stdout, config)
    if rc != 0:
        problems.insert(0, f"simulate rc={rc}: {stderr.strip()[:160]}")
    return not problems, problems, stdout, stderr


def dpkg_audit() -> tuple[bool, str]:
    """dpkg --audit must exit 0 with no output. Returns (ok, message)."""
    stdout, stderr, rc = _run(["dpkg", "--audit"], timeout=60)
    detail = (stdout.strip() or stderr.strip())[:200]
    if rc != 0 or stdout.strip() or stderr.strip():
        return False, f"dpkg --audit reported problems (rc={rc}): {detail or 'no detail'}"
    return True, "dpkg --audit clean"


def _unit_state(unit: str) -> tuple[str, str]:
    active = _run(["systemctl", "is-active", unit], timeout=15)[0].strip() or "unknown"
    enabled = _run(["systemctl", "is-enabled", unit], timeout=15)[0].strip() or "unknown"
    return active, enabled


def core_unit_states(units: tuple[str, ...] = CORE_UNITS) -> dict[str, tuple[str, str]]:
    """Snapshot (is-active, is-enabled) for each core host unit."""
    return {unit: _unit_state(unit) for unit in units}


def check_core_units(
    before: dict[str, tuple[str, str]],
    attempts: int = 3,
    interval: float = 5.0,
    sleep=time.sleep,
) -> tuple[bool, str]:
    """Compare core units with their pre-install state.

    A unit is degraded when it was active before and is not active now, or
    when it is enabled and now failed. Missing or deliberately stopped units
    are ignored. Units still settling are re-read a few times first.
    """
    degraded: list[str] = []
    healthy: list[str] = []
    for unit, (was_active, enabled) in before.items():
        expected = was_active == "active"
        if not expected and enabled != "enabled":
            continue
        active, _ = _unit_state(unit)
        for _ in range(max(0, attempts - 1)):
            if active not in _SETTLING_STATES:
                break
            sleep(interval)
            active, _ = _unit_state(unit)
        if (expected and active != "active") or (enabled == "enabled" and active == "failed"):
            degraded.append(f"{unit} {active}")
        elif active == "active":
            healthy.append(unit)
    if degraded:
        return False, "core units degraded: " + ", ".join(degraded)
    return True, "core units ok" + (f" ({', '.join(healthy)})" if healthy else "")


def post_install_health(before: dict[str, tuple[str, str]], sleep=time.sleep) -> tuple[bool, str]:
    """dpkg --audit plus core unit comparison. Returns (ok, concise summary)."""
    audit_ok, audit_msg = dpkg_audit()
    units_ok, units_msg = check_core_units(before, sleep=sleep)
    return audit_ok and units_ok, f"{audit_msg}; {units_msg}"


def apply_routine_apt_packages(
    packages: list[PendingUpdate],
    config: BeornConfig,
    sleep=time.sleep,
) -> UpdateResult:
    """Install already-validated routine apt candidates with unsafe-transaction refusal.

    Callers validate names and tiers first. This re-checks every transaction
    apt would perform: a removal, or a transitive change to a non-routine or
    held package, is refused. On a failed or unsafe batch, packages are tried
    one at a time and only individually safe ones go ahead, after the safe
    subset is re-simulated as one batch. The real install keeps --no-remove.
    """
    from beorn.policy import tier_for

    result = UpdateResult()
    result.healthy = True
    names = [u.package for u in packages if u.source == "apt"]
    result.skipped = [u.package for u in packages if u.source != "apt"]
    if not names:
        result.success = True
        result.log.append("No routine apt candidates")
        return result
    unsafe_names = [n for n in names if tier_for(n) != "routine"]
    if unsafe_names:
        # Callers already refuse these; never install one if a caller forgot.
        result.failed = names
        result.log.append("REFUSED: non-routine package in batch: " + ", ".join(unsafe_names))
        return result

    ok, msg = check_disk_space()
    result.log.append(f"Disk check: {msg}")
    if not ok:
        result.log.append("ABORT: insufficient disk space")
        result.skipped.extend(names)
        return result

    _, stderr, rc = _run(["sudo", "apt-get", "update", "-qq"], timeout=120)
    if rc != 0:
        result.log.append(f"apt-get update failed (rc={rc}): {stderr.strip()[:200]}")
        result.failed = names
        return result

    safe, problems, sim_stdout, sim_stderr = _simulate_install(names, config)
    applicable = names
    if not safe:
        result.log.append("Pre-flight batch refused: " + "; ".join(problems)[:300])
        applicable = []
        for name in names:
            one_safe, one_problems, _, _ = _simulate_install([name], config)
            if one_safe:
                applicable.append(name)
            else:
                result.skipped.append(name)
                result.log.append(f"Pre-flight: skipping {name}: " + "; ".join(one_problems)[:240])
        blockers = _detect_held_blockers(sim_stdout, sim_stderr)
        if blockers and result.skipped:
            result.log.append(
                f"Pre-flight: blocked by held dependency [{', '.join(sorted(blockers))}]"
            )
        if applicable:
            # Individually safe packages can still combine into an unsafe
            # transaction; the subset must pass as the exact batch installed.
            again_safe, again_problems, _, _ = _simulate_install(applicable, config)
            if not again_safe:
                result.log.append("REFUSED: safe subset unsafe as a batch: " + "; ".join(again_problems)[:240])
                result.skipped.extend(applicable)
                applicable = []
        if not applicable:
            result.log.append("REFUSED: no package passed the unsafe-transaction pre-flight")
            return result

    before = core_unit_states()
    cmd = [
        "sudo", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y",
        "--only-upgrade", "--no-remove", "-o", "Dpkg::Options::=--force-confold", "--",
    ] + applicable
    result.log.append(f"Running: {' '.join(cmd)}")
    _, stderr, rc = _run(cmd, timeout=900)
    if rc == 0:
        result.success = True
        result.applied = applicable
        result.log.append(f"Installed: {', '.join(applicable)}")
    else:
        result.failed = applicable
        result.log.append(f"apt-get install failed (rc={rc}): {stderr.strip()[:200]}")

    healthy, health = post_install_health(before, sleep=sleep)
    result.healthy = healthy
    result.health = health
    result.log.append(f"Post-install health: {health}")
    if not healthy:
        result.success = False
    return result


def remediate_dpkg_configure() -> str:
    """dpkg --configure -a, then dpkg --audit must be clean."""
    _, stderr, rc = _run(["sudo", "DEBIAN_FRONTEND=noninteractive", "dpkg", "--configure", "-a"], timeout=300)
    if rc != 0:
        raise RuntimeError(f"dpkg --configure -a failed (rc={rc}): {stderr.strip()[:200]}")
    ok, msg = dpkg_audit()
    if not ok:
        raise RuntimeError(f"dpkg --configure -a ran but {msg}")
    return f"dpkg --configure -a completed; {msg}"


def remediate_apt_fix_broken(config: BeornConfig) -> str:
    """apt-get -f, only when its simulation is a clean additive repair."""
    stdout, stderr, rc = _run(
        ["sudo", "apt-get", "install", "--simulate", "-y", "--no-remove", "-f"], timeout=120,
    )
    if rc != 0:
        raise RuntimeError(f"apt-fix-broken refused: simulation failed (rc={rc}): {stderr.strip()[:200]}")
    problems = assess_simulation(stdout, config)
    if problems:
        raise RuntimeError("apt-fix-broken refused: " + "; ".join(problems)[:260])
    _, stderr, rc = _run(
        ["sudo", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-remove",
         "-o", "Dpkg::Options::=--force-confold", "-f"],
        timeout=900,
    )
    if rc != 0:
        raise RuntimeError(f"apt-get -f failed (rc={rc}): {stderr.strip()[:200]}")
    ok, msg = dpkg_audit()
    if not ok:
        raise RuntimeError(f"apt-get -f ran but {msg}")
    return f"apt-get -f completed; {msg}"


def _proc_lock_ids(proc_locks: str) -> Optional[set[tuple[int, int, int]]]:
    """(major, minor, inode) of every lock in /proc/locks; None when unreadable."""
    try:
        text = Path(proc_locks).read_text()
    except OSError:
        return None
    ids: set[tuple[int, int, int]] = set()
    for line in text.splitlines():
        fields = [f for f in line.split() if f != "->"]
        if len(fields) < 6:
            continue
        try:
            major, minor, inode = fields[5].split(":")
            ids.add((int(major, 16), int(minor, 16), int(inode)))
        except ValueError:
            continue
    return ids


def _lock_held(path: str, proc_ids: Optional[set[tuple[int, int, int]]]) -> bool:
    """Is a lock held on path? Never takes the lock when /proc/locks is readable.

    dpkg and apt use fcntl (POSIX) record locks, which flock() cannot see, and
    the lock files are root-only 0640. /proc/locks lists POSIX, OFD and flock
    locks by inode and is readable unprivileged. Without it, fall back to a
    non-blocking lockf + flock probe; when neither is possible, fail closed.
    """
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return False
    if proc_ids is not None:
        return (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino) in proc_ids
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    except OSError:
        return True
    try:
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.lockf(fd, fcntl.LOCK_UN)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            return True
        return False
    finally:
        os.close(fd)


def wait_for_package_locks(
    timeout: float = 90.0,
    interval: float = 5.0,
    paths: tuple[str, ...] = PACKAGE_LOCKS,
    proc_locks: str = "/proc/locks",
    sleep=time.sleep,
    clock=time.monotonic,
) -> str:
    """Bounded wait until dpkg/apt locks are free. Raises RuntimeError on timeout."""
    deadline = clock() + timeout
    while True:
        ids = _proc_lock_ids(proc_locks)
        held = [p for p in paths if _lock_held(p, ids)]
        if not held:
            return "package locks free"
        if clock() >= deadline:
            raise RuntimeError(f"package locks still held after {timeout:.0f}s: {', '.join(held)}")
        sleep(interval)


def clean_package_cache() -> str:
    """apt-get clean, then log free disk space."""
    _, stderr, rc = _run(["sudo", "apt-get", "clean"], timeout=120)
    if rc != 0:
        raise RuntimeError(f"apt-get clean failed (rc={rc}): {stderr.strip()[:200]}")
    _, msg = check_disk_space()
    return f"apt-get clean completed; {msg}"


def refresh_package_lists() -> str:
    """apt-get update; caller rescans and reports."""
    _, stderr, rc = _run(["sudo", "apt-get", "update", "-qq"], timeout=120)
    if rc != 0:
        raise RuntimeError(f"apt-get update failed (rc={rc}): {stderr.strip()[:200]}")
    return "apt-get update completed"
