"""Routine installs and remediations on an Arch/CachyOS host (Sentinel, protocol 2).

Arch does not support partial upgrades, and pacman only notices one when the
broken dependency carries a version. So a requested name is not installed on
its own: it brings every pending package it is linked to by dependencies, in
either direction, and the whole group is skipped when any member is held or
not routine.

The real sync database is never refreshed. The scan, graph, simulation and
download all use a private database made by checkupdates, and the install is
`pacman -U` on exactly the files that were simulated. That last step uses a
private configuration that requires a trusted signature on every file (stock
pacman accepts unsigned local files) and has no repositories, so pacman cannot
add a package that is not on the command line.
"""

from __future__ import annotations

import ctypes
import os
import re
import shutil
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator, Optional

from beorn import updater
from beorn.config import BeornConfig
from beorn.scanner import PendingUpdate
from beorn.updater import ProbeError, UpdateResult, check_core_units, core_unit_states

PACMAN_DBPATH = "/var/lib/pacman"
DISK_MARGIN_MB = 1024
_MAX_PLAN_PASSES = 8
_SETTLE_SECONDS = 5.0
# Arch assumes the `base` group is installed, so compiled packages often use
# these without declaring them. libstdc++ needs no entry: it depends on libgcc
# and is built with it, so the two are always in one group.
BASE_RUNTIMES = ("glibc", "libgcc")

_NAME = r"[A-Za-z0-9@_+][A-Za-z0-9@._+-]*"
_VERSION = r"[A-Za-z0-9][A-Za-z0-9:._+~^-]*"
_PENDING_LINE = re.compile(rf"({_NAME}) ({_VERSION}) -> ({_VERSION})( \[ignored\])?")
_REPO_LINE = re.compile(rf"(\S+) ({_NAME}) ({_VERSION})(?: \[installed(?:: \S+)?\])?")
_INSTALLED_LINE = re.compile(rf"({_NAME}) ({_VERSION})")
_SIM_FORMAT = "beorn|%r|%n|%v|%f"
_SIM_LINE = re.compile(rf"beorn\|([^|\s]+)\|({_NAME})\|({_VERSION})\|([^|\s/]+)")
_DEPENDENCY_FINDING = re.compile(r"error: missing '[^']+' dependency for '[^']+'")
_NO_FINDINGS = "No database errors have been found!"
_FIELD_LINE = re.compile(r"([A-Z][A-Za-z ]*?)\s*: ?(.*)")
_RELEASE = re.compile(r"(?:([0-9]+):)?([0-9]+)\.([0-9]+)(?:[.+-].*)?")
_DEPENDENCY = re.compile(r"([^<>=\s]+)(?:(<=|>=|=|<|>)(\S+))?")
_SIZE = re.compile(r"([0-9]+(?:\.[0-9]+)?) (B|KiB|MiB|GiB)")
_UNITS = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3}


class PacmanError(RuntimeError):
    """Something pacman said cannot be trusted; callers refuse and change nothing."""


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    repository: str = ""
    architecture: str = ""
    depends: tuple[str, ...] = ()
    provides: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    replaces: tuple[str, ...] = ()
    groups: tuple[str, ...] = ()
    download_bytes: int = 0
    installed_bytes: int = 0

    def offers(self) -> set[str]:
        """Every name another package can use to depend on this one."""
        return {self.name} | {_base(p) for p in self.provides}


@dataclass
class HostState:
    installed: dict[str, Package]
    pending: dict[str, Package]  # candidates, including ignored ones
    detached: set[str]  # installed packages no repository offers at their version
    ignored: set[str] = field(default_factory=set)  # pending packages pacman itself marks [ignored]
    ignore_packages: tuple[str, ...] = ()
    ignore_groups: tuple[str, ...] = ()


@dataclass
class SimulatedPackage:
    repository: str
    version: str
    filename: str


@dataclass
class Plan:
    packages: dict[str, Package] = field(default_factory=dict)  # final install set
    files: dict[str, str] = field(default_factory=dict)  # name -> package file name
    group_count: int = 0
    skipped_groups: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Reading pacman
# ---------------------------------------------------------------------------

def _query(cmd: list[str], what: str, timeout: int = 120) -> str:
    stdout, stderr, rc = updater._run(cmd, timeout=timeout)
    if rc != 0:
        raise PacmanError(f"{what} failed (rc={rc}): {stderr.strip()[:160]}")
    return stdout


def _base(dependency: str) -> str:
    """'libfoo.so=1-64' -> 'libfoo.so'."""
    return re.split(r"[<>=]", dependency, maxsplit=1)[0]


def _size(text: str) -> int:
    match = _SIZE.fullmatch(text.strip())
    if not match:
        raise PacmanError(f"unrecognized package size: {text[:40]!r}")
    return int(float(match.group(1)) * _UNITS[match.group(2)])


def parse_package_info(stdout: str, sync: bool) -> list[Package]:
    """Parse `pacman -Qi` or `pacman -Si` output (LC_ALL=C). Raises PacmanError."""
    needed = {"Name", "Version", "Depends On", "Provides", "Conflicts With", "Replaces", "Groups", "Installed Size"}
    if sync:
        needed |= {"Repository", "Download Size"}
    packages = []
    for block in re.split(r"\n\s*\n", stdout.strip("\n")):
        if not block.strip():
            continue
        fields: dict[str, str] = {}
        current = ""
        for line in block.splitlines():
            if line[:1].isspace():
                if not current:
                    raise PacmanError("unrecognized package information")
                fields[current] += " " + line.strip()
                continue
            match = _FIELD_LINE.fullmatch(line)
            if not match or match.group(1) in fields:
                raise PacmanError(f"unrecognized package information: {line[:80]!r}")
            current = match.group(1)
            fields[current] = match.group(2)
        missing = needed - fields.keys()
        if missing:
            raise PacmanError(f"package information without {', '.join(sorted(missing))}")

        def listed(key: str) -> tuple[str, ...]:
            return () if fields[key].strip() == "None" else tuple(fields[key].split())

        name, version = fields["Name"].strip(), fields["Version"].strip()
        if not re.fullmatch(_NAME, name) or not re.fullmatch(_VERSION, version):
            raise PacmanError(f"unrecognized package name or version: {name[:40]!r} {version[:40]!r}")
        packages.append(Package(
            name=name, version=version, repository=fields["Repository"].strip() if sync else "",
            architecture=fields.get("Architecture", "").strip(),
            depends=listed("Depends On"), provides=listed("Provides"), conflicts=listed("Conflicts With"),
            replaces=listed("Replaces"), groups=listed("Groups"),
            download_bytes=_size(fields["Download Size"]) if sync else 0,
            installed_bytes=_size(fields["Installed Size"]),
        ))
    return packages


@contextmanager
def private_database() -> Iterator[str]:
    """A fresh sync database that shares only the real local database.

    checkupdates builds it, so the system copy in /var/lib/pacman/sync is
    never ahead of what is installed.
    """
    with tempfile.TemporaryDirectory(prefix="beorn-pacman-", ignore_cleanup_errors=True) as directory:
        database = os.path.join(directory, "db")
        _, stderr, rc = updater._run(["env", f"CHECKUPDATES_DB={database}", "checkupdates"], timeout=300)
        if rc not in (0, 2):  # 2 = no updates
            raise PacmanError(f"private database refresh failed (rc={rc}): {stderr.strip()[:160]}")
        yield database


def installed_versions() -> dict[str, str]:
    versions = {}
    for line in _query(["pacman", "-Q", "--color", "never"], "pacman -Q").splitlines():
        match = _INSTALLED_LINE.fullmatch(line.strip())
        if not match:
            raise PacmanError(f"unrecognized installed package line: {line[:80]!r}")
        versions[match.group(1)] = match.group(2)
    if not versions:
        raise PacmanError("pacman -Q listed no installed package")
    return versions


def candidate_info(names: Iterable[str], database: str) -> dict[str, Package]:
    """Candidate metadata by name; the first configured repository wins, as in pacman."""
    names = sorted(names)
    if not names:
        return {}
    stdout = _query(["pacman", "--dbpath", database, "--color", "never", "-Si", "--", *names], "pacman -Si")
    found: dict[str, Package] = {}
    for package in parse_package_info(stdout, sync=True):
        found.setdefault(package.name, package)
    missing = [n for n in names if n not in found]
    if missing:
        raise PacmanError(f"no candidate information for {', '.join(missing[:5])}")
    return found


def read_host_state(database: str) -> HostState:
    installed = {p.name: p for p in parse_package_info(
        _query(["pacman", "-Qi", "--color", "never"], "pacman -Qi"), sync=False)}
    if not installed:
        raise PacmanError("pacman -Qi listed no installed package")

    offered: dict[str, str] = {}
    for line in _query(["pacman", "--dbpath", database, "--color", "never", "-Sl"], "pacman -Sl").splitlines():
        match = _REPO_LINE.fullmatch(line.strip())
        if not match:
            raise PacmanError(f"unrecognized repository line: {line[:80]!r}")
        offered.setdefault(match.group(2), match.group(3))
    if not offered:
        raise PacmanError("the private database lists no package")

    stdout, stderr, rc = updater._run(["pacman", "--dbpath", database, "--color", "never", "-Qu"], timeout=120)
    if rc not in (0, 1) or (rc == 1 and (stdout.strip() or stderr.strip())):  # 1 with no output = none pending
        raise PacmanError(f"pacman -Qu failed (rc={rc}): {stderr.strip()[:160]}")
    versions: dict[str, str] = {}
    ignored: set[str] = set()
    for line in stdout.splitlines():
        match = _PENDING_LINE.fullmatch(line.strip())
        if not match:
            raise PacmanError(f"unrecognized pending line: {line[:80]!r}")
        versions[match.group(1)] = match.group(3)
        if match.group(4):
            ignored.add(match.group(1))
    pending = candidate_info(versions, database)
    for name, package in pending.items():
        if name not in installed or package.version != versions[name]:
            raise PacmanError(f"candidate information for {name} does not match the pending list")

    return HostState(
        installed=installed,
        pending=pending,
        detached={n for n, p in installed.items() if n not in pending and offered.get(n) != p.version},
        ignored=ignored,
        ignore_packages=_config_patterns("IgnorePkg"),
        ignore_groups=_config_patterns("IgnoreGroup"),
    )


def _config_patterns(option: str) -> tuple[str, ...]:
    patterns = tuple(line for line in _query(["pacman-conf", option], f"pacman-conf {option}").splitlines() if line)
    for pattern in patterns:
        if not pattern.isascii() or not pattern.isprintable():
            raise PacmanError(f"cannot evaluate {option} pattern {pattern[:60]!r}")
    return patterns


def pacman_match(pattern: str, name: str) -> bool:
    """libc fnmatch with no flags, the call libalpm makes for IgnorePkg and IgnoreGroup.

    Python's fnmatch reads patterns such as [[:alpha:]] and [^a] differently.
    """
    try:
        function = ctypes.CDLL(None).fnmatch
        function.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]
        function.restype = ctypes.c_int
        answer = function(pattern.encode("ascii"), name.encode("ascii"), 0)
    except (OSError, AttributeError, ValueError) as e:
        raise PacmanError(f"cannot evaluate pattern {pattern[:60]!r}: {type(e).__name__}") from e
    if answer not in (0, 1):  # 1 = FNM_NOMATCH, anything else is an error
        raise PacmanError(f"cannot evaluate pattern {pattern[:60]!r} (fnmatch returned {answer})")
    return answer == 0


def vercmp(a: str, b: str) -> int:
    stdout = _query(["vercmp", a, b], "vercmp", timeout=15).strip()
    if not re.fullmatch(r"-?[0-9]+", stdout):
        raise PacmanError(f"vercmp gave no answer for {a} and {b}")
    return int(stdout)


# ---------------------------------------------------------------------------
# Groups and what blocks them
# ---------------------------------------------------------------------------

def dependency_groups(state: HostState, new: dict[str, Package]) -> dict[str, frozenset[str]]:
    """Map each pending or newly needed package to its whole connected group.

    Links use the installed and the candidate version of both ends and ignore
    version constraints, so an unversioned dependency counts too. Optional
    dependencies do not link.
    """
    versions = {name: [state.installed[name], package] for name, package in state.pending.items()}
    versions.update({name: [package] for name, package in new.items()})
    owners: dict[str, set[str]] = {}
    for name, both in versions.items():
        for package in both:
            for offered in package.offers():
                owners.setdefault(offered, set()).add(name)
    links: dict[str, set[str]] = {name: set() for name in versions}
    for name, both in versions.items():
        for package in both:
            for dependency in package.depends:
                for owner in owners.get(_base(dependency), ()):
                    links[name].add(owner)
                    links[owner].add(name)
    groups: dict[str, frozenset[str]] = {}
    for start in versions:
        if start in groups:
            continue
        seen, queue = {start}, [start]
        while queue:
            for other in links[queue.pop()] - seen:
                seen.add(other)
                queue.append(other)
        group = frozenset(seen)
        groups.update({name: group for name in group})
    return groups


def block_reason(package: Package, state: HostState, config: BeornConfig) -> Optional[str]:
    """Why this package must not be changed, or None."""
    from beorn.policy import is_held_name, tier_for

    tier = tier_for(package.name)
    if tier != "routine":
        return tier
    if is_held_name(package.name, config, set()):
        return "held"
    return pacman_hold(package, state)


def pacman_hold(package: Package, state: HostState) -> Optional[str]:
    """How pacman's own configuration holds this package, or None."""
    if any(pacman_match(p, package.name) for p in state.ignore_packages):
        return "held by IgnorePkg"
    installed = state.installed.get(package.name)
    groups = set(package.groups) | set(installed.groups if installed else ())
    if any(pacman_match(p, g) for g in groups for p in state.ignore_groups):
        return "held by IgnoreGroup"
    if package.name in state.ignored:
        return "ignored by pacman"
    return None


def _release(version: str) -> Optional[tuple[int, int, int]]:
    """(epoch, major, minor), or None. '2.44+r98+gdbfe61f146a2-2' -> (0, 2, 44)."""
    match = _RELEASE.fullmatch(version)
    return (int(match.group(1) or 0), int(match.group(2)), int(match.group(3))) if match else None


def new_runtime_releases(state: HostState) -> dict[str, str]:
    """Base runtimes with a new release pending, held or not: name -> 'old -> new'.

    A program built against the new release can need symbols the old one lacks
    and then does not start. A version that cannot be read counts as new.
    """
    found = {}
    for name in BASE_RUNTIMES:
        if name not in state.pending:
            continue
        old, new = state.installed[name].version, state.pending[name].version
        before, after = _release(old), _release(new)
        if before is None or after is None or after > before:
            found[name] = f"{old} -> {new}"
    return found


def held_pending(database: str) -> list[str]:
    """Pending packages pacman holds, for the report. Raises PacmanError when unsure."""
    state = read_host_state(database)
    return sorted(name for name, package in state.pending.items() if pacman_hold(package, state))


def library_break(group: Iterable[str], state: HostState) -> Optional[tuple[str, str]]:
    """(foreign package, member) when a member's shared library changes under it."""
    for name in sorted(group):
        old, new = state.installed.get(name), state.pending.get(name)
        if old is None or new is None:
            continue
        if not {p for p in old.provides if ".so" in _base(p)} - set(new.provides):
            continue
        for foreign in sorted(state.detached):
            if any(_base(d) in old.offers() for d in state.installed[foreign].depends):
                return foreign, name
    return None


def _satisfies(package: Package, dependency: str) -> bool:
    """libalpm's rule: an unversioned provide only satisfies an unversioned request."""
    match = _DEPENDENCY.fullmatch(dependency)
    if not match:
        raise PacmanError(f"unrecognized dependency: {dependency[:60]!r}")
    name, operator, wanted = match.groups()
    versions = [package.version] if package.name == name else []
    for provide in package.provides:
        base, _, version = provide.partition("=")
        if base == name:
            versions.append(version)
    if operator is None:
        return bool(versions)
    for version in filter(None, versions):
        order = vercmp(version, wanted)
        if {"=": order == 0, "<": order < 0, ">": order > 0, "<=": order <= 0, ">=": order >= 0}[operator]:
            return True
    return False


def removal_conflicts(chosen: dict[str, Package], state: HostState) -> dict[str, str]:
    """Chosen packages that would need another package removed or replaced.

    `pacman -S --print` skips the conflict check, so it is repeated here
    against the system as it would be after the install.
    """
    after = {**state.installed, **chosen}
    owners: dict[str, list[Package]] = {}
    for package in after.values():
        for offered in package.offers():
            owners.setdefault(offered, []).append(package)
    problems: dict[str, str] = {}
    for name, package in after.items():
        for conflict in package.conflicts:
            for other in owners.get(_base(conflict), ()):
                if other.name == name or not {name, other.name} & chosen.keys():
                    continue
                if _satisfies(other, conflict):
                    problems.setdefault(name if name in chosen else other.name, f"{name} conflicts with {other.name}")
    for name, package in chosen.items():
        for replaced in package.replaces:
            other = after.get(_base(replaced))
            if other is not None and other.name != name and _satisfies(other, replaced):
                problems.setdefault(name, f"{name} replaces {other.name}")
    return problems


# ---------------------------------------------------------------------------
# Simulation and plan
# ---------------------------------------------------------------------------

def simulate(names: Iterable[str], database: str) -> tuple[dict[str, SimulatedPackage], str]:
    """Resolve an install without changing anything. Returns (packages, error text).

    Any output line that is not one of our own is a refusal.
    """
    stdout, stderr, rc = updater._run(
        ["pacman", "--dbpath", database, "--color", "never", "--noconfirm", "--needed", "-S",
         "--print", "--print-format", _SIM_FORMAT, "--", *sorted(names)], timeout=120)
    if rc != 0:
        return {}, f"rc={rc}: {(stdout.strip() + ' ' + stderr.strip()).strip()[:200]}"
    found: dict[str, SimulatedPackage] = {}
    for line in stdout.splitlines():
        if not line.strip():
            continue
        match = _SIM_LINE.fullmatch(line.strip())
        if not match or match.group(2) in found:
            raise PacmanError(f"unrecognized transaction line: {line[:100]!r}")
        found[match.group(2)] = SimulatedPackage(match.group(1), match.group(3), match.group(4))
    return found, ""


def plan_install(requested: list[str], state: HostState, database: str, config: BeornConfig) -> Plan:
    """Grow the request to whole groups and simulate until nothing changes.

    The returned packages are exactly the last simulated set. Raises
    PacmanError when a simulation cannot be trusted.
    """
    plan = Plan()
    new: dict[str, Package] = {}
    active = [n for n in requested if n in state.pending]
    runtimes = new_runtime_releases(state)

    def skip(group: frozenset[str], reason: str) -> None:
        nonlocal active
        asked = [n for n in active if n in group]
        active = [n for n in active if n not in group]
        shown = ", ".join(asked[:3]) + (", ..." if len(asked) > 3 else "")
        plan.skipped_groups.append(f"{shown} (group of {len(group)}): {reason}")

    for _ in range(_MAX_PLAN_PASSES):
        groups = dependency_groups(state, new)
        for group in {groups[n]: None for n in active}:
            reasons = {}
            for name in sorted(group):
                reason = block_reason(new.get(name) or state.pending[name], state, config)
                if reason:
                    reasons[name] = reason
            if reasons:
                plan.blockers.extend(n for n in reasons if n not in plan.blockers)
                shown = ", ".join(f"{n} ({r})" for n, r in list(reasons.items())[:3])
                skip(group, f"blocked by {shown}" + (f" and {len(reasons) - 3} more" if len(reasons) > 3 else ""))
                continue
            broken = library_break(group, state)
            if broken:
                skip(group, f"foreign package {broken[0]} uses a library that changes in {broken[1]}")
        # Compiled packages must not get ahead of a base runtime that stays behind.
        staying = [n for n in runtimes if n not in frozenset().union(*(groups[a] for a in active))]
        if staying:
            for group in {groups[n]: None for n in active}:
                compiled = [n for n in sorted(group) if (new.get(n) or state.pending[n]).architecture != "any"]
                if compiled:
                    plan.blockers.extend(n for n in staying if n not in plan.blockers)
                    skip(group, f"{compiled[0]} is compiled and may need the new release of "
                                + ", ".join(f"{n} ({runtimes[n]})" for n in staying) + ", which is not in this install")
        if not active:
            return plan

        chosen_groups = list({groups[n]: None for n in active})
        targets = frozenset().union(*chosen_groups)
        simulated, error = simulate(targets, database)
        if error:
            failing = [(g, e) for g in chosen_groups if (e := simulate(g, database)[1])]
            if not failing:
                raise PacmanError(f"groups cannot be installed together: {error}")
            for group, reason in failing:
                skip(group, f"simulation failed, {reason}")
            continue

        absent = targets - simulated.keys()
        if absent:
            raise PacmanError(f"simulation left out {', '.join(sorted(absent)[:5])}")
        extra = simulated.keys() - targets
        if extra:
            # A package that has to be newly installed joins the graph, because
            # what it depends on may be pending too. Anything else is outside
            # the computed set.
            unseen = {n for n in extra if n not in state.installed and n not in new}
            if not unseen:
                raise PacmanError(f"simulation adds packages outside the group: {', '.join(sorted(extra)[:5])}")
            new.update(candidate_info(unseen, database))
            continue

        chosen = {name: new.get(name) or state.pending[name] for name in sorted(targets)}
        for name, package in chosen.items():
            entry = simulated[name]
            if (entry.version, entry.repository) != (package.version, package.repository):
                raise PacmanError(f"simulation picks another build of {name}")
            if name in state.installed and vercmp(package.version, state.installed[name].version) <= 0:
                raise PacmanError(f"simulation does not upgrade {name}: "
                                  f"{state.installed[name].version} -> {package.version}")
        conflicts = removal_conflicts(chosen, state)
        if conflicts:
            for group in {groups[n]: None for n in conflicts}:
                skip(group, "; ".join(why for n, why in conflicts.items() if n in group)[:200])
            continue

        plan.packages = chosen
        plan.files = {name: simulated[name].filename for name in chosen}
        plan.group_count = len(chosen_groups)
        return plan
    raise PacmanError("simulated set did not settle on the install list")


# ---------------------------------------------------------------------------
# Guards
# ---------------------------------------------------------------------------

def lock_path() -> str:
    return os.path.join(PACMAN_DBPATH, "db.lck")


def _refuse_if_locked() -> None:
    """pacman's lock is the file itself. It is never deleted here."""
    if os.path.lexists(lock_path()):
        raise PacmanError(f"pacman database is locked ({lock_path()})")


def check_space(packages: Iterable[Package], cache_dirs: list[str]) -> str:
    """Room for every download plus every installed size. Old files stay in the snapshot."""
    wanted = sum(p.download_bytes + p.installed_bytes for p in packages) // (1024 * 1024) + DISK_MARGIN_MB
    lowest = None
    for path in ["/", *cache_dirs]:
        try:
            free = shutil.disk_usage(path).free // (1024 * 1024)
        except OSError as e:
            raise PacmanError(f"cannot check disk space on {path}: {type(e).__name__}") from e
        if free < wanted:
            raise PacmanError(f"only {free}MB free on {path} (need {wanted}MB)")
        lowest = free if lowest is None else min(lowest, free)
    return f"{lowest}MB free (need {wanted}MB)"


def private_options(overrides: dict[str, list[str]]) -> tuple[str, dict[str, list[str]]]:
    """The host's own [options], without repositories and with some keys replaced.

    Returns (config text, original options).
    """
    lines = _query(["pacman-conf"], "pacman-conf", timeout=30).splitlines()
    if not lines or lines[0].strip() != "[options]":
        raise PacmanError("pacman-conf output has no [options] section")
    options: dict[str, list[str]] = {}
    kept = ["[options]"]
    for line in lines[1:]:
        if line.startswith("["):
            break
        key, separator, value = line.partition("=")
        key = key.strip()
        if separator:
            options.setdefault(key, []).append(value.strip())
        if key and key not in overrides:
            kept.append(line)
    if options.get("RootDir") != ["/"] or [os.path.normpath(p) for p in options.get("DBPath", [])] != [PACMAN_DBPATH]:
        raise PacmanError("pacman uses a non-standard RootDir or DBPath")
    if not options.get("CacheDir"):
        raise PacmanError("pacman-conf lists no CacheDir")
    kept += [f"{key} = {value}" for key, values in overrides.items() for value in values]
    return "\n".join(kept) + "\n", options


def _write_private(directory: str, name: str, text: str) -> str:
    path = os.path.join(directory, name)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(text)
    return path


def _downloaded(filename: str, cache_dirs: list[str]) -> str:
    for directory in cache_dirs:
        path = os.path.join(directory, filename)
        if os.path.isabs(path) and os.path.isfile(path):
            return path
    raise PacmanError(f"downloaded file missing: {filename[:100]}")


def verify_files(config_path: str, files: list[str], plan: Plan) -> None:
    """Load the files with signatures required; they must be exactly the plan."""
    stdout, stderr, rc = updater._run(
        ["sudo", "pacman", "--config", config_path, "--color", "never", "--noconfirm", "-U",
         "--print", "--print-format", "%n %v", "--", *files], timeout=600)
    if rc != 0:
        raise PacmanError(f"downloaded files refused (rc={rc}): {(stderr.strip() or stdout.strip())[:200]}")
    listed = sorted(line.strip() for line in stdout.splitlines() if line.strip())
    if listed != sorted(f"{p.name} {p.version}" for p in plan.packages.values()):
        raise PacmanError("downloaded files are not the simulated packages")


# ---------------------------------------------------------------------------
# Snapshot
# ---------------------------------------------------------------------------

def _pre_snapshots(config: str) -> set[int]:
    stdout = _query(["sudo", "snapper", "--csvout", "--no-headers", "-c", config, "list",
                     "--disable-used-space", "--columns", "number,type"], "snapper list")
    numbers = set()
    for line in stdout.splitlines():
        match = re.fullmatch(r"(\d+),(single|pre|post)", line.strip())
        if not match:
            raise PacmanError(f"unrecognized snapper line: {line[:60]!r}")
        if match.group(2) == "pre":
            numbers.add(int(match.group(1)))
    return numbers


def take_snapshot() -> str:
    """Take a pre snapshot of / and see it listed, or refuse. Returns how to name it.

    snap-pac's own hook cannot stand in for this: it exits 0 even when snapper
    fails, so pacman would carry on without a snapshot.
    """
    stdout = _query(["sudo", "snapper", "--csvout", "--no-headers", "list-configs",
                     "--columns", "config,subvolume"], "snapper list-configs")
    configs = [name for name, _, volume in (line.strip().partition(",") for line in stdout.splitlines())
               if volume == "/"]
    if not configs:
        raise PacmanError("no rollback point: snapper has no config for /")
    config = "root" if "root" in configs else configs[0]
    before = _pre_snapshots(config)
    stdout = _query(["sudo", "snapper", "-c", config, "create", "--type", "pre", "--cleanup-algorithm", "number",
                     "--print-number", "--description", "beorn install-packages"], "snapper create", timeout=300)
    if not re.fullmatch(r"\d+", stdout.strip()):
        raise PacmanError("no rollback point: snapper printed no snapshot number")
    number = int(stdout.strip())
    if number in before or number not in _pre_snapshots(config):
        raise PacmanError(f"no rollback point: snapshot {number} is not listed")
    return f"rollback snapshot {number} ({config})"


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@dataclass
class HealthBaseline:
    dependency_errors: set[str]
    failed_units: set[str]
    core_units: dict[str, tuple[str, str, str]]


def dependency_errors() -> set[str]:
    """Missing dependencies `pacman -Dk` reports. Raises ProbeError.

    pacman stops early when its database is incomplete and still exits 1, so
    any line that is not a dependency finding means the check did not finish.
    """
    stdout, stderr, rc = updater._run(["pacman", "-Dk", "--color", "never"], timeout=120)
    lines = [line.strip() for line in (stdout + "\n" + stderr).splitlines() if line.strip()]
    if rc == 0 and lines == [_NO_FINDINGS]:
        return set()
    unknown = [line for line in lines if not _DEPENDENCY_FINDING.fullmatch(line)]
    if rc != 1 or not lines or unknown:
        raise ProbeError(f"pacman -Dk gave no complete answer (rc={rc}): {(unknown or ['no findings'])[0][:100]}")
    return set(lines)


def failed_units() -> set[str]:
    stdout, stderr, rc = updater._run(
        ["systemctl", "list-units", "--state=failed", "--plain", "--no-legend", "--no-pager"], timeout=30)
    if rc != 0:
        raise ProbeError(f"systemctl failed-unit probe failed (rc={rc}): {stderr.strip()[:80]}")
    units = set()
    for line in filter(str.strip, stdout.splitlines()):
        fields = line.split()  # UNIT LOAD ACTIVE SUB DESCRIPTION
        if len(fields) < 4 or "." not in fields[0] or fields[2] != "failed":
            raise ProbeError(f"systemctl failed-unit probe returned an unrecognized line: {line.strip()[:80]}")
        units.add(fields[0])
    return units


def health_baseline() -> HealthBaseline:
    return HealthBaseline(dependency_errors(), failed_units(), core_unit_states())


def health_after(before: HealthBaseline, sleep: Callable[[float], None]) -> tuple[bool, str]:
    """Compare with the baseline. A probe that fails now is a failure."""
    problems = []
    sleep(_SETTLE_SECONDS)
    try:
        broken = sorted(dependency_errors() - before.dependency_errors)
        if broken:
            problems.append(f"{len(broken)} new dependency problem(s): {broken[0][:100]}")
    except ProbeError as e:
        problems.append(str(e))
    units_ok, units_message = check_core_units(before.core_units, sleep=sleep)
    if not units_ok:
        problems.append(units_message)
    try:
        failed = sorted(failed_units() - before.failed_units)
        if failed:
            problems.append(f"newly failed units: {', '.join(failed[:5])}")
    except ProbeError as e:
        problems.append(str(e))
    if problems:
        return False, "; ".join(problems)
    return True, f"no new dependency problems or failed units; {units_message}"


# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------

def apply_routine_pacman_packages(
    packages: list[PendingUpdate],
    config: BeornConfig,
    sleep: Callable[[float], None] = time.sleep,
    window_check: Optional[Callable[[], bool]] = None,
) -> UpdateResult:
    """Install the whole dependency groups of already-validated routine names.

    Refuses before any change when a guard, simulation, signature, snapshot or
    baseline probe is not clean. Nothing is rolled back automatically; the
    result names the snapshot.
    """
    from beorn.policy import tier_for

    result = UpdateResult()
    names = [u.package for u in packages if u.source == "pacman"]
    result.skipped = [u.package for u in packages if u.source != "pacman"]
    if not names:
        result.success = True
        result.log.append("No routine pacman candidates")
        return result
    unsafe = [n for n in names if tier_for(n) != "routine"]
    if unsafe:
        result.failed = names
        result.log.append("REFUSED: non-routine package in batch: " + ", ".join(unsafe))
        return result
    try:
        with private_database() as database:
            _install(names, database, config, result, sleep, window_check)
    except (PacmanError, ProbeError, OSError) as e:
        result.success = False
        result.failed = [n for n in names if n not in result.applied and n not in result.skipped]
        result.log.append(f"REFUSED: {str(e)[:260]}")
    return result


def _install(names, database, config, result, sleep, window_check) -> None:
    """The steps of one install. Raises only before the package change starts."""
    _refuse_if_locked()
    state = read_host_state(database)
    plan = plan_install(names, state, database, config)
    result.skipped.extend(n for n in names if n not in plan.packages)
    if plan.blockers:
        result.log.append(f"Pre-flight: blocked by held dependency [{', '.join(plan.blockers[:10])}]")
    summary = (f"Groups: {plan.group_count} to install ({len(plan.packages)} packages), "
               f"{len(plan.skipped_groups)} skipped")
    result.log.append("; ".join([summary, *plan.skipped_groups]))
    if not plan.packages:
        if plan.skipped_groups:
            result.log.append(f"REFUSED: every requested group was skipped: {plan.skipped_groups[0]}")
        else:
            result.success = True
            result.log.append("No-op: nothing requested is still pending")
        return

    directory = os.path.dirname(database)
    options_text, options = private_options({"LocalFileSigLevel": ["PackageRequired", "PackageTrustedOnly"]})
    install_config = _write_private(directory, "install.conf", options_text)
    cache_dirs = options["CacheDir"]
    result.log.append("Disk check: " + check_space(plan.packages.values(), cache_dirs))

    _query(["sudo", "pacman", "--dbpath", database, "--logfile", "/dev/null", "--color", "never",
            "--noconfirm", "--needed", "-S", "--downloadonly", "--", *plan.packages], "package download", timeout=3600)
    files = [_downloaded(plan.files[name], cache_dirs) for name in plan.packages]
    verify_files(install_config, files, plan)

    before = health_baseline()
    snapshot = take_snapshot()
    result.log.append(f"Took {snapshot}")
    if installed_versions() != {n: p.version for n, p in state.installed.items()}:
        raise PacmanError("installed packages changed while the install was being prepared")
    _refuse_if_locked()
    if window_check is not None:
        try:
            still_open = bool(window_check())
        except Exception as e:  # an unreadable window source fails closed
            raise PacmanError(f"window recheck failed: {str(e)[:120]}") from e
        if not still_open:
            raise PacmanError("patch window closed before install")

    stdout, stderr, rc = updater._run(
        ["sudo", "pacman", "--config", install_config, "--color", "never", "--noconfirm", "-U", "--", *files],
        timeout=3600)

    # The system may have changed from here on: report, never raise.
    try:
        now = installed_versions()
        unreadable = ""
    except PacmanError as e:
        now, unreadable = {}, str(e)[:120]
    result.applied = [n for n, p in plan.packages.items() if now.get(n) == p.version]
    result.failed = [n for n in plan.packages if n not in result.applied]
    if rc == 0 and not result.failed:
        result.success = True
        result.log.append(f"Installed {len(result.applied)}: {', '.join(result.applied)}")
    else:
        detail = unreadable or stderr.strip()[-200:]
        result.log.append(f"ABORT: pacman -U failed (rc={rc}), {len(result.applied)} of {len(plan.packages)} "
                          f"installed: {detail}")
    new = [n for n in result.applied if n not in state.installed]
    if new:
        # -U marks what it adds as explicitly installed; -S would not.
        _, _, mark_rc = updater._run(["sudo", "pacman", "-D", "--asdeps", "--", *new], timeout=60)
        if mark_rc != 0:
            snapshot += f"; {len(new)} new package(s) left marked as explicitly installed: {', '.join(new)[:80]}"

    healthy, health = health_after(before, sleep)
    complaints = [line.strip() for line in (stdout + "\n" + stderr).splitlines() if line.startswith("error:")]
    if rc == 0 and complaints:
        healthy, health = False, f"pacman reported {complaints[0][:100]}; {health}"
    result.healthy = healthy
    result.health = f"{snapshot}; {health}"
    result.log.append(f"Post-install health: {result.health}")
    if not result.healthy:
        result.success = False


# ---------------------------------------------------------------------------
# Remediations
# ---------------------------------------------------------------------------

def wait_for_lock(
    timeout: float = 90.0,
    interval: float = 5.0,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> str:
    """Bounded wait until pacman's lock file is gone. Never deletes it."""
    deadline = clock() + timeout
    while os.path.lexists(lock_path()):
        if clock() >= deadline:
            raise RuntimeError(f"package locks still held after {timeout:.0f}s: {lock_path()}")
        sleep(interval)
    return "package locks free"


def clean_package_cache() -> str:
    """Drop cached packages except the installed versions.

    `pacman -Sc` also deletes sync databases of repositories it does not know,
    so it gets a private, empty database directory linked to the real local one.
    """
    _refuse_if_locked()
    text, _ = private_options({"CleanMethod": ["KeepInstalled"]})
    with tempfile.TemporaryDirectory(prefix="beorn-pacman-", ignore_cleanup_errors=True) as directory:
        database = os.path.join(directory, "db")
        os.makedirs(os.path.join(database, "sync"))
        os.symlink(os.path.join(PACMAN_DBPATH, "local"), os.path.join(database, "local"))
        path = _write_private(directory, "clean.conf", text)
        _query(["sudo", "pacman", "--config", path, "--dbpath", database, "--logfile", "/dev/null",
                "--color", "never", "--noconfirm", "-S", "--clean"], "pacman cache clean")
    _, message = updater.check_disk_space()
    return f"pacman cache cleaned, installed versions kept; {message}"
