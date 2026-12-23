"""Apply updates with pre/post checks and safety guards."""

from __future__ import annotations

import fcntl
import os
import re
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
        # Locale-stable output: simulation, audit and probe parsing assume C.
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            env={**os.environ, "LC_ALL": "C", "LANG": "C"},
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
_ACTIVE_STATES = {"active", "reloading", "inactive", "failed", "activating", "deactivating", "maintenance", "refreshing"}
_LOAD_STATES = {"loaded", "not-found", "bad-setting", "error", "merged", "masked", "stub"}
_ENABLED_STATES = ("enabled", "enabled-runtime")
_NO_DOWNGRADES = ["-o", "APT::Get::Allow-Downgrades=false"]

_SIM_INST = re.compile(r"^Inst\s+(\S+)(?:\s+\[([^\]]+)\])?\s+\((\S+)(?:\s.*)?\)(?:\s+\[[^\]]*\])?$")
_SIM_CONF = re.compile(r"^Conf\s+(\S+)\s+\((\S+)(?:\s.*)?\)$")
_SIM_REMOVE = re.compile(r"^(Remv|Purg)\s+(\S+)")
_SIM_SUMMARY = re.compile(r"^(\d+) upgraded, (\d+) newly installed, (\d+) to remove\b")
_MAX_SIMULATION_PASSES = 4


class ProbeError(RuntimeError):
    """A health probe could not produce a trustworthy answer."""


@dataclass
class SimulationPlan:
    installs: dict[str, tuple[str, str]] = field(default_factory=dict)  # name -> (old, new)
    configures: dict[str, str] = field(default_factory=dict)  # name -> version
    removals: list[str] = field(default_factory=list)
    unrecognized: list[str] = field(default_factory=list)
    zero_change: bool = False  # apt printed "0 upgraded, 0 newly installed, 0 to remove"

    def changed_targets(self) -> set[str]:
        """Bare names that the transaction would actually install or upgrade."""
        return {name.split(":", 1)[0] for name in self.installs}


def parse_simulation(stdout: str) -> SimulationPlan:
    """Parse apt-get --simulate output (LC_ALL=C). Transaction lines that do
    not match the expected shape are kept as unrecognized so callers fail closed."""
    plan = SimulationPlan()
    for raw in stdout.splitlines():
        line = raw.strip()
        words = line.split(None, 1)
        word = words[0] if words else ""
        summary = _SIM_SUMMARY.match(line)
        if summary:
            plan.zero_change = summary.groups() == ("0", "0", "0")
        if word == "Inst":
            match = _SIM_INST.fullmatch(line)
            if match:
                plan.installs[match.group(1)] = (match.group(2) or "", match.group(3))
            else:
                plan.unrecognized.append(line[:120])
        elif word == "Conf":
            match = _SIM_CONF.fullmatch(line)
            if match:
                plan.configures[match.group(1)] = match.group(2)
            else:
                plan.unrecognized.append(line[:120])
        elif word in ("Remv", "Purg"):
            match = _SIM_REMOVE.match(line)
            plan.removals.append(match.group(2) if match else line[:120])
    return plan


def assess_simulation(stdout: str, config: BeornConfig, system_holds: set[str]) -> list[str]:
    """Return the reasons an apt-get --simulate transaction is unsafe (empty = safe).

    Unsafe: any removal or purge; any downgrade or unparseable version; any
    install, upgrade or configure that touches a non-routine or held package
    (qualified or bare name), including transitive dependencies; any
    transaction line that cannot be parsed.
    """
    from beorn.policy import compare_debian_versions, is_held_name, tier_for, valid_debian_version

    plan = parse_simulation(stdout)
    problems: list[str] = [f"removes {name}" for name in plan.removals]
    problems += [f"unrecognized transaction line: {line}" for line in plan.unrecognized]
    versions = [(name, new) for name, (_, new) in plan.installs.items()]
    versions += [(name, old) for name, (old, _) in plan.installs.items() if old]
    versions += list(plan.configures.items())
    for name, version in versions:
        if not valid_debian_version(version):
            problems.append(f"invalid version for {name}: {version[:40]}")
    for name, (old, new) in plan.installs.items():
        if old and valid_debian_version(old) and valid_debian_version(new):
            try:
                if compare_debian_versions(new, old) < 0:
                    problems.append(f"downgrades {name} {old} -> {new}")
            except ValueError:
                problems.append(f"cannot compare versions for {name} ({old} -> {new})")
    touched = list(plan.installs) + [n for n in plan.configures if n not in plan.installs]
    for name in touched:
        bare = name.split(":", 1)[0]
        tier = tier_for(name) if tier_for(name) != "routine" else tier_for(bare)
        if tier != "routine":
            problems.append(f"touches {tier} package {name}")
        elif is_held_name(name, config, system_holds):
            problems.append(f"touches held package {name}")
    return problems


def _simulate_install(names: list[str], config: BeornConfig, system_holds: set[str]):
    """Simulate an only-upgrade, no-remove install.

    Returns (safe, problems, plan, stdout, stderr)."""
    cmd = ["sudo", "apt-get", "install", "--simulate", "-y", "--only-upgrade", "--no-remove", "--"] + names
    stdout, stderr, rc = _run(cmd, timeout=120)
    problems = assess_simulation(stdout, config, system_holds)
    if rc != 0:
        problems.insert(0, f"simulate rc={rc}: {stderr.strip()[:160]}")
    return not problems, problems, parse_simulation(stdout), stdout, stderr


def dpkg_audit() -> tuple[bool, str]:
    """dpkg --audit must exit 0 with no output. Returns (ok, message)."""
    stdout, stderr, rc = _run(["dpkg", "--audit"], timeout=60)
    detail = (stdout.strip() or stderr.strip())[:200]
    if rc != 0 or stdout.strip() or stderr.strip():
        return False, f"dpkg --audit reported problems (rc={rc}): {detail or 'no detail'}"
    return True, "dpkg --audit clean"


def _unit_state(unit: str) -> tuple[str, str, str]:
    """(LoadState, ActiveState, UnitFileState) from systemctl show. Raises ProbeError."""
    stdout, stderr, rc = _run(
        ["systemctl", "show", "--property=LoadState,ActiveState,UnitFileState", unit], timeout=15,
    )
    if rc != 0:
        raise ProbeError(f"systemctl probe failed for {unit} (rc={rc}): {stderr.strip()[:80]}")
    values = {}
    for line in stdout.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip()] = value.strip()
    load, active = values.get("LoadState"), values.get("ActiveState")
    if load not in _LOAD_STATES or active not in _ACTIVE_STATES or "UnitFileState" not in values:
        raise ProbeError(f"systemctl probe for {unit} returned unrecognized state")
    return load, active, values["UnitFileState"]


def core_unit_states(units: tuple[str, ...] = CORE_UNITS) -> dict[str, tuple[str, str, str]]:
    """Baseline (LoadState, ActiveState, UnitFileState) per core unit. Raises ProbeError."""
    return {unit: _unit_state(unit) for unit in units}


def check_core_units(
    before: dict[str, tuple[str, str, str]],
    attempts: int = 3,
    interval: float = 5.0,
    sleep=time.sleep,
) -> tuple[bool, str]:
    """Compare core units with their pre-install state.

    Degraded when a unit active before is not active now, or when a unit
    that is enabled now (re-read after the install) is failed. Units that
    are absent and stay absent are ignored. A probe error is a failure, not
    a pass. Settling units are re-read a few times first.
    """
    degraded: list[str] = []
    healthy: list[str] = []
    for unit, (_, was_active, _) in before.items():
        try:
            load, active, enabled = _unit_state(unit)
            for _ in range(max(0, attempts - 1)):
                if active not in _SETTLING_STATES:
                    break
                sleep(interval)
                load, active, enabled = _unit_state(unit)
        except ProbeError as e:
            degraded.append(str(e))
            continue
        if (was_active == "active" and active != "active") or (enabled in _ENABLED_STATES and active == "failed"):
            degraded.append(f"{unit} {active}")
        elif active == "active":
            healthy.append(unit)
    if degraded:
        return False, "core units degraded: " + ", ".join(degraded)
    return True, "core units ok" + (f" ({', '.join(healthy)})" if healthy else "")


def post_install_health(before: dict[str, tuple[str, str, str]], sleep=time.sleep) -> tuple[bool, str]:
    """dpkg --audit plus core unit comparison. Returns (ok, concise summary)."""
    audit_ok, audit_msg = dpkg_audit()
    units_ok, units_msg = check_core_units(before, sleep=sleep)
    return audit_ok and units_ok, f"{audit_msg}; {units_msg}"


def apply_routine_apt_packages(
    packages: list[PendingUpdate],
    config: BeornConfig,
    sleep=time.sleep,
    system_holds: Optional[set[str]] = None,
    window_check=None,
) -> UpdateResult:
    """Install already-validated routine apt candidates with unsafe-transaction refusal.

    Callers validate names and tiers first. This re-checks every transaction
    apt would perform (removals, downgrades, non-routine or held packages in
    Inst or Conf lines, unparseable lines). On a failed or unsafe batch,
    packages are tried one at a time and the individually safe subset must
    pass again as one batch. Only targets the final simulation actually
    upgrades are installed. window_check, when given, is re-evaluated just
    before the real install. The real install keeps --no-remove and refuses
    downgrades.
    """
    from beorn.policy import PatchCommandError, fresh_system_holds, tier_for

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
    if system_holds is None:
        try:
            system_holds = fresh_system_holds()
        except PatchCommandError as e:
            result.failed = names
            result.log.append(f"REFUSED: {e}")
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

    safe, problems, plan, sim_stdout, sim_stderr = _simulate_install(names, config, system_holds)
    applicable = names
    if not safe:
        result.log.append("Pre-flight batch refused: " + "; ".join(problems)[:300])
        applicable = []
        for name in names:
            one_safe, one_problems, _, _, _ = _simulate_install([name], config, system_holds)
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
            again_safe, again_problems, plan, _, _ = _simulate_install(applicable, config, system_holds)
            if not again_safe:
                result.log.append("REFUSED: safe subset unsafe as a batch: " + "; ".join(again_problems)[:240])
                result.skipped.extend(applicable)
                applicable = []
        if not applicable:
            result.log.append("REFUSED: no package passed the unsafe-transaction pre-flight")
            return result

    # Install and report only what the simulation shows apt would change.
    # `plan` always comes from simulating exactly `applicable`. When dropping
    # unchanged targets shrinks the list, the smaller batch is a different
    # transaction: re-simulate it and repeat until the simulated batch is the
    # installed batch, or fail closed after a bounded number of passes.
    for _ in range(_MAX_SIMULATION_PASSES):
        changing = plan.changed_targets()
        unchanged = [n for n in applicable if n not in changing]
        if not unchanged:
            break
        result.skipped.extend(unchanged)
        result.log.append(f"Pre-flight: no change simulated, skipped: {', '.join(unchanged)}")
        applicable = [n for n in applicable if n in changing]
        if not applicable:
            result.success = True
            result.log.append("No-op: simulation shows no package change")
            return result
        again_safe, again_problems, plan, _, _ = _simulate_install(applicable, config, system_holds)
        if not again_safe:
            result.log.append("REFUSED: reduced batch unsafe: " + "; ".join(again_problems)[:240])
            result.skipped.extend(applicable)
            return result
    else:
        result.log.append("REFUSED: simulated batch did not converge on the install list")
        result.skipped.extend(applicable)
        return result

    try:
        before = core_unit_states()
    except ProbeError as e:
        result.failed = applicable
        result.log.append(f"REFUSED: baseline health probe failed: {e}")
        return result

    if window_check is not None:
        try:
            still_open = bool(window_check())
        except Exception as e:  # unreadable window source fails closed
            still_open = False
            result.log.append(f"Window recheck failed: {str(e)[:120]}")
        if not still_open:
            result.skipped.extend(applicable)
            result.log.append("REFUSED: patch window closed before install")
            return result

    cmd = [
        "sudo", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y",
        "--only-upgrade", "--no-remove", *_NO_DOWNGRADES, "-o", "Dpkg::Options::=--force-confold", "--",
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
    from beorn.policy import fresh_system_holds

    system_holds = fresh_system_holds()
    stdout, stderr, rc = _run(
        ["sudo", "apt-get", "install", "--simulate", "-y", "--no-remove", "-f"], timeout=120,
    )
    if rc != 0:
        raise RuntimeError(f"apt-fix-broken refused: simulation failed (rc={rc}): {stderr.strip()[:200]}")
    problems = assess_simulation(stdout, config, system_holds)
    if problems:
        raise RuntimeError("apt-fix-broken refused: " + "; ".join(problems)[:260])
    plan = parse_simulation(stdout)
    if not plan.installs and not plan.configures:
        if not plan.zero_change:
            raise RuntimeError("apt-fix-broken refused: simulation shows no recognized change or zero-change summary")
        ok, msg = dpkg_audit()
        if not ok:
            raise RuntimeError(f"apt-fix-broken no-op but {msg}")
        return f"apt-fix-broken no-op: simulation shows nothing to repair; {msg}"
    _, stderr, rc = _run(
        ["sudo", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-remove",
         *_NO_DOWNGRADES, "-o", "Dpkg::Options::=--force-confold", "-f"],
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
