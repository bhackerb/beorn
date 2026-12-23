"""Apply updates with pre/post checks and safety guards."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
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

    def summary(self) -> str:
        parts = []
        if self.applied:
            parts.append(f"{len(self.applied)} applied")
        if self.failed:
            parts.append(f"{len(self.failed)} FAILED")
        if self.skipped:
            parts.append(f"{len(self.skipped)} skipped")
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
