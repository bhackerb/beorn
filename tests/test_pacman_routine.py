"""Hermetic tests for routine installs and remediations on a pacman host.

FakeHost is a scripted stand-in for updater._run: it answers pacman, snapper,
vercmp and systemctl from a small made-up package set and records every argv.
HermeticCase blocks subprocess and HTTP, so nothing real is reached.
"""

from __future__ import annotations

import os
import re
import subprocess
import unittest
from collections import namedtuple
from datetime import datetime
from pathlib import Path
from unittest import mock

from beorn import cli, pacman, policy, reporter, scanner, updater
from beorn.scanner import PendingUpdate, ScanResult
from tests.test_phase2_patch import HermeticCase

Usage = namedtuple("Usage", "total used free")
GIB = 1024 ** 3


def package(name, version, depends=(), provides=(), conflicts=(), replaces=(), groups=(), repo="extra",
            size="1.00 MiB", arch="x86_64_v3"):
    return {"name": name, "version": version, "depends": list(depends), "provides": list(provides),
            "conflicts": list(conflicts), "replaces": list(replaces), "groups": list(groups), "repo": repo, "size": size,
            "arch": arch}


def info(p, sync):
    def shown(values):
        return "  ".join(values) or "None"
    lines = [f"Repository      : {p['repo']}"] if sync else ["Installed From  : extra"]
    lines += [f"Name            : {p['name']}", f"Version         : {p['version']}",
              "Description     : Made-up package: for tests", f"Groups          : {shown(p['groups'])}",
              f"Provides        : {shown(p['provides'])}", f"Depends On      : {shown(p['depends'])}",
              "Optional Deps   : opt-one: first thing", "                  opt-two: second thing",
              f"Conflicts With  : {shown(p['conflicts'])}", f"Replaces        : {shown(p['replaces'])}"]
    if p["arch"] is not None:
        lines.append(f"Architecture    : {p['arch']}")
    if sync:
        lines.append(f"Download Size   : {p['size']}")
    return "\n".join(lines + [f"Installed Size  : {p['size']}"]) + "\n\n"


def simple_vercmp(a, b):
    def key(v):
        epoch, _, rest = v.rpartition(":")
        return [int(epoch or 0)] + [int(x) for x in re.findall(r"[0-9]+", rest)]
    return (key(a) > key(b)) - (key(a) < key(b))


class FakeHost:
    def __init__(self, root: Path):
        self.root = root
        self.calls: list[list[str]] = []
        self.configs: dict[str, str] = {}      # operation -> private config text it ran with
        self.installed: dict[str, dict] = {}
        self.repos: dict[str, dict] = {}
        self.ignored: set[str] = set()
        self.options: dict[str, str] = {"IgnorePkg": "", "IgnoreGroup": ""}
        self.pulls: dict[str, list[str]] = {}  # target -> extra packages pacman would add
        self.sim = None                        # hook(names) -> (stdout, stderr, rc) or None
        self.verify = None
        self.install_result = ("", "", 0)
        self.install_only = None               # names a failing install still changed
        self.on_download = lambda: None
        self.on_install = lambda: None
        self.fail: dict[str, tuple[str, str, int]] = {}
        self.dk = [""]                          # -Dk error text, before then after
        self.failed_units = [""]
        self.snapshots = {0: "single", 7: "pre", 8: "post"}
        self.create_registers = True
        self.changed = False

    def add(self, name, old, new=None, old_kw=None, foreign=False, **kw):
        self.installed[name] = package(name, old, **{**kw, **(old_kw or {})})
        if not foreign:
            self.repos[name] = package(name, new or old, **kw)

    def offer(self, name, version, **kw):
        self.repos[name] = package(name, version, **kw)

    def pending(self):
        return [n for n, p in self.installed.items()
                if n in self.repos and simple_vercmp(self.repos[n]["version"], p["version"]) > 0]

    def filename(self, name):
        return f"{name}-{self.repos[name]['version']}-x86_64.pkg.tar.zst"

    def sim_lines(self, names):
        out, queue = [], list(names)
        while queue:
            name = queue.pop(0)
            if name in out:
                continue
            out.append(name)
            queue.extend(self.pulls.get(name, []))
        return "".join(f"beorn|{self.repos[n]['repo']}|{n}|{self.repos[n]['version']}|{self.filename(n)}\n" for n in out)

    def conf(self):
        return (f"[options]\nRootDir = /\nDBPath = {pacman.PACMAN_DBPATH}/\nCacheDir = {self.root}/cache/\n"
                f"HookDir = {self.root}/hooks/\nCleanMethod = KeepCurrent\nNoUpgrade = etc/made-up.conf\n"
                "SigLevel = PackageRequired\nLocalFileSigLevel = PackageOptional\n"
                "LocalFileSigLevel = PackageTrustedOnly\n[extra]\nServer = https://example.invalid\n")

    def phase(self, values):
        return values[-1] if self.changed else values[0]

    def __call__(self, cmd, timeout=300):
        cmd = list(cmd)
        self.calls.append(cmd)
        op = self.operation(cmd)
        if (op, "after" if self.changed else "before") in self.fail:
            return self.fail[(op, "after" if self.changed else "before")]
        if op in self.fail:
            return self.fail[op]
        if "--config" in cmd:
            self.configs[op] = Path(cmd[cmd.index("--config") + 1]).read_text()
        return getattr(self, "do_" + op)(cmd)

    @staticmethod
    def operation(cmd):
        words = cmd[1:] if cmd[0] == "sudo" else cmd
        if words[0] == "env" and words[2:] == ["checkupdates"]:
            return "refresh"
        if words[0] == "pacman":
            for flag, op in (("--downloadonly", "download"), ("--clean", "clean"), ("-Dk", "dk"), ("--asdeps", "asdeps"),
                             ("-Qi", "qi"), ("-Qu", "qu"), ("-Q", "q"), ("-Sl", "sl"), ("-Si", "si")):
                if flag in words:
                    return op
            if "-S" in words and "--print" in words:
                return "simulate"
            if "-U" in words:
                return "verify" if "--print" in words else "install"
        if words[0] == "snapper":
            return "configs" if "list-configs" in words else "create" if "create" in words else "snapshots"
        if words[0] == "systemctl":
            return "failed" if "list-units" in words else "unit"
        if words[0] in ("vercmp", "pacman-conf"):
            return words[0].replace("-", "_")
        raise AssertionError(f"unexpected command: {cmd}")

    def do_refresh(self, cmd):
        return ("", "", 0) if self.pending() else ("", "", 2)

    def do_qi(self, cmd):
        return "".join(info(p, False) for p in self.installed.values()), "", 0

    def do_q(self, cmd):
        return "".join(f"{n} {p['version']}\n" for n, p in self.installed.items()), "", 0

    def do_sl(self, cmd):
        return "".join(f"{p['repo']} {n} {p['version']}" + (" [installed]" if n in self.installed else "") + "\n"
                       for n, p in self.repos.items()), "", 0

    def do_qu(self, cmd):
        lines = [f"{n} {self.installed[n]['version']} -> {self.repos[n]['version']}"
                 + (" [ignored]" if n in self.ignored else "") + "\n" for n in self.pending()]
        return "".join(lines), "", 0 if lines else 1

    def do_si(self, cmd):
        return "".join(info(self.repos[n], True) for n in cmd[cmd.index("--") + 1:]), "", 0

    def do_simulate(self, cmd):
        names = cmd[cmd.index("--") + 1:]
        answer = self.sim(names) if self.sim else None
        return answer or (self.sim_lines(names), "", 0)

    def do_vercmp(self, cmd):
        return f"{simple_vercmp(cmd[1], cmd[2])}\n", "", 0

    def do_pacman_conf(self, cmd):
        return (self.conf() if len(cmd) == 1 else self.options[cmd[1]] + "\n"), "", 0

    def do_download(self, cmd):
        for name in cmd[cmd.index("--") + 1:]:
            (self.root / "cache" / self.filename(name)).write_text("package")
        self.on_download()
        return "", "", 0

    def names_of(self, cmd):
        files = {self.filename(n): n for n in self.repos}
        return [files[os.path.basename(f)] for f in cmd[cmd.index("--") + 1:]]

    def do_verify(self, cmd):
        return self.verify or ("".join(f"{n} {self.repos[n]['version']}\n" for n in self.names_of(cmd)), "", 0)

    def do_install(self, cmd):
        self.on_install()
        names = self.names_of(cmd)
        for name in names if self.install_only is None else self.install_only:
            self.installed[name] = dict(self.repos[name])
        self.changed = True
        return self.install_result

    def do_asdeps(self, cmd):
        return "", "", 0

    def do_dk(self, cmd):
        text = self.phase(self.dk)
        return ("", text, 1) if text else ("No database errors have been found!\n", "", 0)

    def do_failed(self, cmd):
        return self.phase(self.failed_units), "", 0

    def do_unit(self, cmd):
        return "LoadState=not-found\nActiveState=inactive\nUnitFileState=\n", "", 0

    def do_configs(self, cmd):
        return "root,/\nhome,/home\n", "", 0

    def do_snapshots(self, cmd):
        return "".join(f"{n},{t}\n" for n, t in self.snapshots.items()), "", 0

    def do_create(self, cmd):
        number = max(self.snapshots) + 1
        if self.create_registers:
            self.snapshots[number] = "pre"
        return f"{number}\n", "", 0

    def do_clean(self, cmd):
        database = Path(cmd[cmd.index("--dbpath") + 1])
        self.clean_view = (os.readlink(database / "local"), list((database / "sync").iterdir()))
        return "", "", 0

    def ran(self, op):
        return [c for c in self.calls if self.operation(c) == op]


class PacmanCase(HermeticCase):
    def setUp(self):
        super().setUp()
        root = Path(self.tmp.name) / "host"
        for name in ("cache", "db/local", "db/sync"):
            (root / name).mkdir(parents=True)
        self.root = root
        self.free = 100 * GIB
        for p in (
            mock.patch.object(pacman, "PACMAN_DBPATH", str(root / "db")),
            mock.patch.object(pacman.shutil, "disk_usage", side_effect=lambda path: Usage(0, 0, self.free)),
            mock.patch("beorn.scanner.native_manager", return_value="pacman"),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.host = FakeHost(root)
        p = mock.patch.object(updater, "_run", self.host)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(self.check_command_lines)
        # Two linked routine packages, one unrelated one, and one that is current.
        self.host.add("base-lib", "1.0-1")
        self.host.add("libfoo", "1.0-1", "2.0-1", depends=["base-lib"])
        self.host.add("foo-app", "1.0-1", "1.1-1", depends=["libfoo"])
        self.host.add("lone", "3.0-1", "3.1-1")

    def check_command_lines(self):
        """No test may ever produce a check-skipping or system-refreshing command."""
        for cmd in self.host.calls:
            words = [w for w in cmd if w != "sudo"]
            if words[0] != "pacman":
                continue
            before_targets = words[:words.index("--")] if "--" in words else words
            for word in before_targets:
                self.assertFalse(word.startswith("-S") and "y" in word, cmd)
                self.assertFalse(word.startswith("-d") or word in ("-Rdd", "-Sdd", "-Udd"), cmd)
                self.assertNotIn(word.split("=")[0], (
                    "--refresh", "--sysupgrade", "--nodeps", "--overwrite", "--assume-installed", "--dbonly",
                    "--noscriptlet", "--force", "--disable-sandbox"), cmd)
            if any(w in words for w in ("-S", "-Si", "-Sl", "-Qu")):
                self.assertIn("--dbpath", words, cmd)
                self.assertNotEqual(os.path.normpath(words[words.index("--dbpath") + 1]), pacman.PACMAN_DBPATH, cmd)

    def apply(self, *names, window_check=None):
        updates = [PendingUpdate(n, "1", "2", "pacman") for n in names]
        return pacman.apply_routine_pacman_packages(updates, self.config, sleep=lambda s: None, window_check=window_check)

    def assertRefused(self, result, pattern):
        self.assertFalse(result.success)
        self.assertEqual(result.applied, [])
        self.assertEqual(self.host.ran("install"), [], "nothing may be installed")
        self.assertRegex("\n".join(result.log), pattern)

    def assertInstalled(self, result, names):
        self.assertTrue(result.success, result.log)
        self.assertEqual(sorted(result.applied), sorted(names))
        self.assertEqual(sorted(self.host.names_of(self.host.ran("install")[0])), sorted(names))


class GroupTests(PacmanCase):
    def test_dependency_brings_its_dependent(self):
        self.assertInstalled(self.apply("libfoo"), ["libfoo", "foo-app"])

    def test_dependent_brings_its_dependency(self):
        self.assertInstalled(self.apply("foo-app"), ["libfoo", "foo-app"])

    def test_dependent_brings_every_dependency(self):
        self.host.add("a-app", "1.0-1", "2.0-1", depends=["b-lib", "z-lib"])
        self.host.add("b-lib", "1.0-1", "2.0-1")
        self.host.add("z-lib", "1.0-1", "2.0-1")
        self.assertInstalled(self.apply("a-app"), ["a-app", "b-lib", "z-lib"])

    def test_unrelated_group_is_left_alone(self):
        self.assertInstalled(self.apply("lone"), ["lone"])
        self.assertEqual(self.host.installed["libfoo"]["version"], "1.0-1")

    def test_link_through_installed_version_only(self):
        self.host.add("old-user", "1.0-1", "2.0-1", old_kw={"depends": ["lone"]})
        self.assertInstalled(self.apply("lone"), ["lone", "old-user"])

    def test_link_through_candidate_version_only(self):
        self.host.add("new-user", "1.0-1", "2.0-1", depends=["lone"], old_kw={"depends": []})
        self.assertInstalled(self.apply("lone"), ["lone", "new-user"])

    def test_link_through_provided_name(self):
        self.host.add("libbar", "1.0-1", "2.0-1", provides=["libbar.so=2-64"], old_kw={"provides": ["libbar.so=1-64"]})
        self.host.add("bar-app", "1.0-1", "2.0-1", depends=["libbar.so=2-64"], old_kw={"depends": ["libbar.so=1-64"]})
        self.assertInstalled(self.apply("bar-app"), ["libbar", "bar-app"])

    def test_optional_dependency_does_not_link(self):
        self.host.add("opt-one", "1.0-1", "2.0-1")  # every fake package lists it as optional
        self.assertInstalled(self.apply("lone"), ["lone"])

    def test_non_routine_member_blocks_the_group(self):
        self.host.add("nvidia-made-up", "1.0-1", "2.0-1", depends=["libfoo"])
        result = self.apply("foo-app", "lone")
        self.assertInstalled(result, ["lone"])
        self.assertIn("foo-app", result.skipped)
        self.assertRegex("\n".join(result.log), r"blocked by nvidia-made-up \(boot-critical\)")
        self.assertRegex("\n".join(result.log), r"Groups: 1 to install \(1 packages\), 1 skipped")

    def test_held_member_blocks_the_group(self):
        self.host.add("held-by-config-tool", "1.0-1", "2.0-1", depends=["libfoo"])
        self.assertRefused(self.apply("foo-app"), r"blocked by held-by-config-tool \(held\)")

    def test_ignorepkg_member_blocks_the_group(self):
        self.host.add("pinned", "1.0-1", "2.0-1", depends=["libfoo"])
        self.host.ignored = {"pinned"}
        self.host.options["IgnorePkg"] = "pin*"
        self.assertRefused(self.apply("foo-app"), r"pinned \(held by IgnorePkg\)")

    def test_pacman_marker_alone_blocks_the_group(self):
        self.host.add("pinned", "1.0-1", "2.0-1", depends=["libfoo"])
        self.host.ignored = {"pinned"}
        self.assertRefused(self.apply("foo-app"), r"pinned \(ignored by pacman\)")

    def test_ignore_patterns_match_as_in_pacman(self):
        # Checked against pacman -Qu on a real host; Python's fnmatch gets the first three wrong.
        for pattern, name, expected in (("lone[[:alpha:]]*", "lonely", True), ("[^a]one", "lone", True),
                                        ("lo\\ne", "lone", True), ("lon?", "lone", True), ("lone[", "lone", False),
                                        ("LONE", "lone", False)):
            with self.subTest(pattern=pattern):
                self.assertIs(pacman.pacman_match(pattern, name), expected)

    def test_ignoregroup_uses_pacman_matching(self):
        self.host.add("desk-tool", "1.0-1", "2.0-1", depends=["libfoo"], groups=["desk"])
        self.host.options["IgnoreGroup"] = "des[[:alpha:]]"
        self.assertRefused(self.apply("foo-app"), r"desk-tool \(held by IgnoreGroup\)")

    def test_pattern_that_cannot_be_evaluated_refuses(self):
        for option in ("IgnorePkg", "IgnoreGroup"):
            self.host.options = {"IgnorePkg": "", "IgnoreGroup": "", option: "caf\u00e9*"}
            with self.subTest(option=option):
                self.assertRefused(self.apply("lone"), f"cannot evaluate {option} pattern")
        self.host.options = {"IgnorePkg": "other", "IgnoreGroup": ""}
        library = mock.Mock()
        library.fnmatch.return_value = 2
        for loader in ({"return_value": library}, {"side_effect": OSError("no libc")}):
            with self.subTest(loader=loader), mock.patch.object(pacman.ctypes, "CDLL", **loader):
                self.assertRefused(self.apply("lone"), "cannot evaluate pattern 'other'")

    def test_ignoregroup_member_blocks_the_group(self):
        self.host.add("desk-tool", "1.0-1", "2.0-1", depends=["libfoo"], groups=["desk"])
        self.host.options["IgnoreGroup"] = "desk"
        self.assertRefused(self.apply("foo-app"), r"desk-tool \(held by IgnoreGroup\)")

    def test_systemd_libs_blocked_through_systemd(self):
        self.host.add("systemd-libs", "1.0-1", "2.0-1")
        self.host.add("systemd", "1.0-1", "2.0-1", depends=["systemd-libs=2.0"], old_kw={"depends": ["systemd-libs=1.0"]})
        self.assertRefused(self.apply("systemd-libs"), r"systemd-libs \(group of 2\): blocked by systemd \(restart-sensitive\)")
        self.assertEqual(self.host.ran("simulate"), [])

    def test_foreign_package_on_changed_library(self):
        self.host.add("libbar", "1.0-1", "2.0-1", provides=["libbar.so=2-64"], old_kw={"provides": ["libbar.so=1-64"]})
        self.host.add("aur-tool", "1.0-1", foreign=True, depends=["libbar"])
        self.assertRefused(self.apply("libbar"), "foreign package aur-tool uses a library that changes in libbar")

    def test_foreign_package_on_unchanged_library(self):
        self.host.add("libbar", "1.0-1", "1.1-1", provides=["libbar.so=1-64"])
        self.host.add("aur-tool", "1.0-1", foreign=True, depends=["libbar"])
        self.assertInstalled(self.apply("libbar"), ["libbar"])

    def test_non_routine_request_refused_even_if_caller_forgot(self):
        self.assertRefused(self.apply("lone", "systemd"), "non-routine package in batch: systemd")
        self.assertEqual(self.host.calls, [])

    def test_nothing_pending_any_more_is_a_noop(self):
        result = self.apply("base-lib")
        self.assertTrue(result.success)
        self.assertEqual((result.applied, result.skipped), ([], ["base-lib"]))
        self.assertEqual(self.host.ran("download"), [])


class NewDependencyTests(PacmanCase):
    def setUp(self):
        super().setUp()
        self.host.offer("new-dep", "1.0-1", depends=["base-lib"])
        self.host.repos["lone"]["depends"] = ["new-dep"]
        self.host.pulls["lone"] = ["new-dep"]

    def test_routine_new_dependency_installed_as_dependency(self):
        result = self.apply("lone")
        self.assertInstalled(result, ["lone", "new-dep"])
        self.assertEqual(self.host.ran("asdeps"), [["sudo", "pacman", "-D", "--asdeps", "--", "new-dep"]])

    def test_new_dependency_pulls_pending_packages_it_uses(self):
        # new-dep was built against libfoo 2.0, but its dependency carries no version.
        self.host.repos["new-dep"]["depends"] = ["libfoo"]
        self.assertInstalled(self.apply("lone"), ["lone", "new-dep", "libfoo", "foo-app"])

    def test_non_routine_new_dependency_blocks(self):
        self.host.offer("docker-made-up", "1.0-1")
        self.host.repos["lone"]["depends"] = ["docker-made-up"]
        self.host.pulls["lone"] = ["docker-made-up"]
        self.assertRefused(self.apply("lone"), r"docker-made-up \(restart-sensitive\)")

    def test_ignored_new_dependency_blocks(self):
        self.host.options["IgnorePkg"] = "new-dep"
        self.assertRefused(self.apply("lone"), r"new-dep \(held by IgnorePkg\)")

    def test_new_dependency_ignored_by_a_posix_class(self):
        self.host.options["IgnorePkg"] = "new-[[:alpha:]]*"
        self.assertRefused(self.apply("lone"), r"new-dep \(held by IgnorePkg\)")

    def test_failed_dependency_mark_is_in_the_receipt_text(self):
        self.host.fail = {"asdeps": ("", "error: could not lock database", 1)}
        result = self.apply("lone")
        self.assertInstalled(result, ["lone", "new-dep"])
        self.assertIn("1 new package(s) left marked as explicitly installed: new-dep", result.health)

    def test_new_dependency_conflicting_with_installed_package(self):
        self.host.repos["new-dep"]["conflicts"] = ["base-lib"]
        self.assertRefused(self.apply("lone"), "new-dep conflicts with base-lib")

    def test_new_dependency_replacing_installed_package(self):
        self.host.repos["new-dep"]["replaces"] = ["base-lib"]
        self.assertRefused(self.apply("lone"), "new-dep replaces base-lib")

    def test_installed_package_conflicting_with_new_dependency(self):
        self.host.installed["base-lib"]["conflicts"] = ["new-dep"]
        self.assertRefused(self.apply("lone"), "base-lib conflicts with new-dep")

    def test_versioned_conflict_that_does_not_apply(self):
        self.host.repos["new-dep"]["conflicts"] = ["base-lib<1.0"]
        self.assertInstalled(self.apply("lone"), ["lone", "new-dep"])


class BaseRuntimeTests(PacmanCase):
    """glibc and libgcc are used by compiled packages that do not declare them."""

    def setUp(self):
        super().setUp()
        self.host.add("words", "1.0-1", "1.1-1", arch="any")

    def runtime(self, old, new, name="glibc"):
        self.host.add(name, old, new)

    def test_new_release_skips_compiled_and_allows_any(self):
        for name in ("glibc", "libgcc"):
            for old, new in (("2.44+r98+gdbfe61f-2", "2.45-1"), ("2.44-1", "3.0+r1+gabc-1"), ("2.44-1", "1:2.44-1")):
                self.host.installed.pop("glibc", None)
                self.runtime(old, new, name)
                self.host.calls.clear()
                self.host.installed["words"]["version"] = "1.0-1"
                with self.subTest(name=name, old=old, new=new):
                    result = self.apply("lone", "words")
                    self.assertInstalled(result, ["words"])
                    self.assertIn("lone", result.skipped)
                    self.assertIn(f"lone is compiled and may need the new release of {name} ({old} -> {new})",
                                  "\n".join(result.log))

    def test_same_release_is_allowed(self):
        for old, new in (("2.44+r95+ga19add984c22-2", "2.44+r98+gdbfe61f146a2-2"), ("2.44-1", "2.44.1-1"),
                         ("2.44-1", "2.44-2")):
            self.runtime(old, new)
            self.host.calls.clear()
            self.host.installed["lone"]["version"] = "3.0-1"
            with self.subTest(old=old, new=new):
                self.assertInstalled(self.apply("lone"), ["lone"])

    def test_unparseable_version_counts_as_new(self):
        for old, new in (("r1-1", "2.44-1"), ("2.44-1", "20261230-1"), ("2.44-1", "2.44rc9-1")):
            self.runtime(old, new)
            with self.subTest(old=old, new=new):
                self.assertRefused(self.apply("lone"), "new release of glibc")

    def test_unknown_architecture_counts_as_compiled(self):
        self.runtime("2.44-1", "2.45-1")
        for arch in (None, "None", "riscv64"):
            self.host.repos["words"]["arch"] = arch
            with self.subTest(arch=arch):
                self.assertRefused(self.apply("words"), "words is compiled")

    def test_glibc_ignored_by_pacman_still_counts(self):
        self.runtime("2.44-1", "2.45-1")
        self.host.ignored = {"glibc"}  # checkupdates leaves it out of the scan
        self.host.options["IgnorePkg"] = "glibc"
        self.assertRefused(self.apply("lone"), "new release of glibc")

    def test_glibc_held_by_config_still_counts(self):
        self.runtime("2.44-1", "2.45-1")
        self.config.policy.hold_packages = ["glibc"]
        self.assertRefused(self.apply("lone"), "new release of glibc")

    def test_allowed_when_the_runtime_is_in_the_install(self):
        self.host.repos["libfoo"]["depends"] = ["base-lib", "glibc>=2.45"]
        self.runtime("2.44-1", "2.45-1")
        self.assertInstalled(self.apply("foo-app", "lone"), ["foo-app", "libfoo", "glibc", "lone"])

    def test_one_runtime_in_the_install_does_not_excuse_the_other(self):
        self.runtime("2.44-1", "2.45-1")
        self.runtime("16.2-1", "17.1-1", "libgcc")
        self.assertRefused(self.apply("glibc", "lone"), r"glibc \(group of 1\): glibc is compiled .* libgcc")

    def test_checked_again_when_the_group_with_glibc_drops_out(self):
        self.host.repos["libfoo"]["depends"] = ["base-lib", "glibc>=2.45"]
        self.runtime("2.44-1", "2.45-1")
        self.host.sim = lambda names: ("", "error: no", 1) if "glibc" in names else None
        self.assertInstalled(self.apply("foo-app", "lone", "words"), ["words"])

    def test_compiled_new_dependency_of_an_any_package(self):
        self.runtime("2.44-1", "2.45-1")
        self.host.offer("new-dep", "1.0-1")
        self.host.repos["words"]["depends"] = ["new-dep"]
        self.host.pulls["words"] = ["new-dep"]
        self.assertRefused(self.apply("words"), r"words \(group of 2\): new-dep is compiled")


class SimulationTests(PacmanCase):
    def test_extra_pending_package_refused(self):
        self.host.pulls["lone"] = ["libfoo"]  # pacman wants it, no dependency link explains it
        self.assertRefused(self.apply("lone"), "adds packages outside the group: libfoo")

    def test_unlinked_new_package_refused(self):
        self.host.offer("stranger", "1.0-1")
        self.host.pulls["lone"] = ["stranger"]
        self.assertRefused(self.apply("lone"), "adds packages outside the group: stranger")

    def test_unparseable_line_refused(self):
        for line in (":: removing base-lib", "beorn|extra|lone|3.1-1", "beorn|extra|lone|3.1-1|../x.pkg.tar.zst"):
            self.host.sim = lambda names: (self.host.sim_lines(names) + line + "\n", "", 0)
            with self.subTest(line=line):
                self.assertRefused(self.apply("lone"), "unrecognized transaction line")

    def test_downgrade_refused(self):
        with mock.patch.object(pacman, "vercmp", return_value=-1):
            self.assertRefused(self.apply("lone"), "does not upgrade lone")

    def test_other_version_or_repository_refused(self):
        for line in ("beorn|extra|lone|2.9-1|lone.pkg.tar.zst\n", "beorn|other|lone|3.1-1|lone.pkg.tar.zst\n"):
            self.host.sim = lambda names: (line, "", 0)
            with self.subTest(line=line):
                self.assertRefused(self.apply("lone"), "picks another build of lone")

    def test_left_out_package_refused(self):
        self.host.sim = lambda names: (self.host.sim_lines(["libfoo"]), "", 0)
        self.assertRefused(self.apply("libfoo"), "left out foo-app")

    def test_failing_group_dropped_and_rest_simulated_again(self):
        self.host.sim = lambda names: ("", "error: could not satisfy dependencies", 1) if "libfoo" in names else None
        result = self.apply("foo-app", "lone")
        self.assertInstalled(result, ["lone"])
        self.assertEqual(self.host.ran("simulate")[-1][-2:], ["--", "lone"])

    def test_groups_that_only_fail_together_refused(self):
        self.host.sim = lambda names: ("", "error: no", 1) if len(names) == 3 else None
        self.assertRefused(self.apply("foo-app", "lone"), "cannot be installed together")

    def test_install_set_equals_last_simulated_set(self):
        self.apply("foo-app", "lone")
        simulated = self.host.ran("simulate")[-1]
        self.assertEqual(sorted(self.host.names_of(self.host.ran("install")[0])), simulated[simulated.index("--") + 1:])

    def test_non_convergence_refused(self):
        for i in range(12):
            self.host.offer(f"chain{i}", "1.0-1", depends=[f"chain{i + 1}"])
        self.host.offer("chain12", "1.0-1")
        self.host.repos["lone"]["depends"] = ["chain0"]

        def one_more(names):
            known = [n for n in names if n.startswith("chain")]
            return self.host.sim_lines([*names, f"chain{len(known)}"]), "", 0
        self.host.sim = one_more
        self.assertRefused(self.apply("lone"), "did not settle")

    def test_unreadable_pacman_output_refused(self):
        for op in ("refresh", "qi", "sl", "qu", "si", "pacman_conf", "vercmp", "q"):
            self.host.fail = {op: ("garbage\n", "error: broken", 1)}
            with self.subTest(op=op, how="rc"):
                self.assertRefused(self.apply("lone"), "REFUSED")
        for op in ("qi", "sl", "qu", "si", "vercmp", "q"):
            self.host.fail = {op: ("garbage\n", "", 0)}
            with self.subTest(op=op, how="text"):
                self.assertRefused(self.apply("lone"), "REFUSED")


class SignatureTests(PacmanCase):
    def test_install_config_requires_trusted_signatures_and_has_no_repository(self):
        self.assertInstalled(self.apply("lone"), ["lone"])
        for op in ("verify", "install"):
            text = self.host.configs[op]
            levels = [line for line in text.splitlines() if line.startswith("LocalFileSigLevel")]
            self.assertEqual(levels, ["LocalFileSigLevel = PackageRequired", "LocalFileSigLevel = PackageTrustedOnly"])
            self.assertEqual([line for line in text.splitlines() if line.startswith("[")], ["[options]"])
            self.assertIn("NoUpgrade = etc/made-up.conf", text)

    def test_refused_file_stops_the_install(self):
        self.host.verify = ("", "error: 'lone': package missing required signature", 1)
        self.assertRefused(self.apply("lone"), "downloaded files refused .*missing required signature")

    def test_files_must_be_the_simulated_packages(self):
        self.host.verify = ("lone 9.9-1\n", "", 0)
        self.assertRefused(self.apply("lone"), "not the simulated packages")

    def test_failed_download_or_missing_file_refused(self):
        self.host.fail = {"download": ("", "error: failed retrieving file", 1)}
        self.assertRefused(self.apply("lone"), "package download failed")
        self.host.fail = {}
        self.host.on_download = lambda: [f.unlink() for f in (self.root / "cache").iterdir()]
        self.assertRefused(self.apply("lone"), "downloaded file missing")

    def test_non_standard_database_refused(self):
        for root, database in (("/", "/elsewhere/"), ("/mnt/", pacman.PACMAN_DBPATH)):
            text = f"[options]\nRootDir = {root}\nDBPath = {database}\nCacheDir = /c/\n"
            with self.subTest(root=root), mock.patch.object(self.host, "conf", return_value=text):
                self.assertRefused(self.apply("lone"), "non-standard RootDir or DBPath")


class GuardTests(PacmanCase):
    def lock(self):
        Path(pacman.lock_path()).write_text("")

    def test_lock_present_refused_and_kept(self):
        self.lock()
        self.assertRefused(self.apply("lone"), "database is locked")
        self.assertTrue(Path(pacman.lock_path()).exists())
        self.assertEqual(self.host.ran("simulate"), [])

    def test_lock_taken_during_download_refused(self):
        self.host.on_download = self.lock
        self.assertRefused(self.apply("lone"), "database is locked")

    def test_low_disk_refused_before_download(self):
        self.host.repos["lone"]["size"] = "3.00 GiB"
        self.free = 6 * GIB  # download plus installed size fit, the margin does not
        self.assertRefused(self.apply("lone"), "only 6144MB free")
        self.assertEqual(self.host.ran("download"), [])
        self.free = 8 * GIB
        self.assertInstalled(self.apply("lone"), ["lone"])

    def test_window_closing_during_download_refused(self):
        still_open = [True]
        self.host.on_download = lambda: still_open.__setitem__(0, False)
        self.assertRefused(self.apply("lone", window_check=lambda: still_open[0]), "patch window closed before install")

    def test_unreadable_window_refused(self):
        def broken():
            raise policy.PatchCommandError("patch window unreadable")
        self.assertRefused(self.apply("lone", window_check=broken), "window recheck failed: patch window unreadable")

    def test_host_changed_during_preparation_refused(self):
        self.host.on_download = lambda: self.host.installed.pop("base-lib")
        self.assertRefused(self.apply("lone"), "installed packages changed")


class SnapshotTests(PacmanCase):
    def test_own_snapshot_is_listed_before_the_install(self):
        self.host.on_install = lambda: self.assertEqual(self.host.snapshots.get(9), "pre")
        result = self.apply("lone")
        self.assertInstalled(result, ["lone"])
        self.assertEqual(len(self.host.ran("create")), 1)
        self.assertIn("rollback snapshot 9 (root)", result.health)
        self.assertIn("Took rollback snapshot 9 (root)", result.log)

    def test_missing_snapshot_refuses_the_install(self):
        self.host.create_registers = False  # snapper answers, but nothing was recorded
        self.assertRefused(self.apply("lone"), "no rollback point: snapshot 9 is not listed")

    def test_no_snapshot_means_refusal(self):
        for fail, message in (
            ({"configs": ("home,/home\n", "", 0)}, "no rollback point: snapper has no config for /"),
            ({"configs": ("", "snapper: not found", 127)}, "snapper list-configs failed"),
            ({"snapshots": ("", "No permissions.", 1)}, "snapper list failed"),
            ({"snapshots": ("garbage\n", "", 0)}, "unrecognized snapper line"),
            ({"create": ("", "failed", 1)}, "snapper create failed"),
            ({"create": ("\n", "", 0)}, "snapper printed no snapshot number"),
            ({"create": ("7\n", "", 0)}, "snapshot 7 is not listed"),  # an old one is not ours
        ):
            self.host.fail = fail
            with self.subTest(message=message):
                self.assertRefused(self.apply("lone"), message)


class HealthTests(PacmanCase):
    def degraded(self, pattern):
        result = self.apply("lone")
        self.assertEqual(result.applied, ["lone"])
        self.assertFalse(result.success)
        self.assertFalse(result.healthy)
        self.assertRegex(result.health, pattern)
        self.assertIn("rollback snapshot 9", result.health)

    def test_old_problems_are_not_blamed_on_the_install(self):
        self.host.dk = ["error: missing 'gone' dependency for 'base-lib'\n"]
        self.host.failed_units = ["old.service loaded failed failed Old\n"]
        self.assertInstalled(self.apply("lone"), ["lone"])

    def test_new_dependency_problem(self):
        self.host.dk = ["", "error: missing 'gone' dependency for 'lone'\n"]
        self.degraded("1 new dependency problem")

    INCOMPLETE = ("error: 'jq-1.0-1': file list is missing\n", "error: 'jq-1.0-1': description file is missing\n",
                  "error: something new\n", "warning: something new\n")

    def test_incomplete_dependency_check_before_refuses(self):
        finding = "error: missing 'gone' dependency for 'lone'\n"
        for text in (*self.INCOMPLETE, *(finding + line for line in self.INCOMPLETE)):
            self.host.dk = [text]
            with self.subTest(text=text):
                self.assertRefused(self.apply("lone"), "REFUSED: pacman -Dk gave no complete answer")
        for answer in (("", "", 0), ("", "", 1), ("", finding, -9), ("No database errors have been found!\n", finding, 0)):
            self.host.fail = {"dk": answer}
            with self.subTest(answer=answer):
                self.assertRefused(self.apply("lone"), "REFUSED: pacman -Dk gave no complete answer")

    def test_incomplete_dependency_check_after_fails_health(self):
        for text in self.INCOMPLETE:
            self.host.changed = False
            self.host.installed["lone"]["version"] = "3.0-1"
            self.host.dk = ["", text]
            with self.subTest(text=text):
                result = self.apply("lone")
                self.assertFalse(result.success)
                self.assertIn("pacman -Dk gave no complete answer", result.health)

    def test_unrecognized_failed_unit_line_refuses(self):
        self.host.failed_units = ["Failed to list units\n"]
        self.assertRefused(self.apply("lone"), "failed-unit probe returned an unrecognized line")

    def test_newly_failed_unit(self):
        self.host.failed_units = ["", "made-up.service loaded failed failed Made up\n"]
        self.degraded("newly failed units: made-up.service")

    def test_core_unit_stopped(self):
        states = iter(["active"] * 3 + ["inactive"] * 9)
        self.host.do_unit = lambda cmd: (f"LoadState=loaded\nActiveState={next(states)}\nUnitFileState=enabled\n", "", 0)
        self.degraded("core units degraded")

    def test_probe_failing_before_refuses(self):
        for op in ("dk", "failed", "unit"):
            self.host.fail = {op: ("", "timed out", 124)}
            with self.subTest(op=op):
                self.assertRefused(self.apply("lone"), "REFUSED: (pacman -Dk|systemctl)")

    def test_probe_failing_after_fails_health(self):
        for op, message in (("dk", "pacman -Dk gave no complete answer"), ("failed", "failed-unit probe failed"),
                            ("unit", "systemctl probe failed")):
            self.host.changed = False
            self.host.installed["lone"]["version"] = "3.0-1"
            self.host.fail = {(op, "after"): ("", "timed out", 124)}
            with self.subTest(op=op):
                result = self.apply("lone")
                self.assertFalse(result.success)
                self.assertIn(message, result.health)

    def test_failed_install_reports_what_changed(self):
        self.host.install_result = ("", "error: failed to commit transaction", 1)
        self.host.install_only = ["libfoo"]
        result = self.apply("foo-app")
        self.assertFalse(result.success)
        self.assertEqual((result.applied, result.failed), (["libfoo"], ["foo-app"]))
        self.assertRegex("\n".join(result.log), r"ABORT: pacman -U failed \(rc=1\), 1 of 2 installed")

    def test_failing_exit_with_every_package_changed_is_a_failure(self):
        self.host.install_result = ("", "pacman: timed out after 3600s", 124)
        result = self.apply("lone")
        self.assertEqual(result.applied, ["lone"])
        self.assertFalse(result.success)

    def test_clean_exit_without_the_packages_is_a_failure(self):
        self.host.install_only = []
        result = self.apply("lone")
        self.assertFalse(result.success)
        self.assertEqual(result.failed, ["lone"])

    def test_unreadable_result_is_a_failure(self):
        self.host.fail = {("q", "after"): ("", "error", 1)}
        result = self.apply("lone")
        self.assertFalse(result.success)
        self.assertEqual(result.applied, [])

    def test_error_line_with_clean_exit_fails_health(self):
        self.host.install_result = ("", "error: command failed to execute correctly\n", 0)
        self.degraded("pacman reported error: command failed")


class HandlerTests(PacmanCase):
    def setUp(self):
        super().setUp()
        self.reports, self.persisted = [], []
        for p in (
            mock.patch("beorn.security.full_security_scan", return_value=None),
            mock.patch("beorn.reporter.send_report", side_effect=lambda *a: self.reports.append(a) or []),
            mock.patch.object(cli, "_persist_apply_result", side_effect=lambda *a: self.persisted.append(a)),
            mock.patch.object(pacman, "_SETTLE_SECONDS", 0),
            mock.patch("beorn.scanner.full_scan", side_effect=self.scan),
        ):
            p.start()
            self.addCleanup(p.stop)

    def scan(self):
        result = ScanResult(updates=[PendingUpdate(n, "1", "2", "pacman") for n in self.host.pending()])
        result.native_manager = "pacman"
        return result

    def install(self, *names, clock=datetime.now, window_only=False):
        return cli._run_install_packages(
            self.claimed("install-packages", packages=list(names), windowOnly=window_only), self.config, clock=clock)

    def test_install_reports_whole_group(self):
        summary = self.install("foo-app", "not-there")
        self.assertRegex(summary, r"^install-packages: 2 applied \| 1 skipped; rollback snapshot 9")
        self.assertLessEqual(len(summary), 300)
        command, result, applicable = self.persisted[0]
        self.assertEqual((command, [u.package for u in applicable]), ("install-packages", ["foo-app"]))
        self.assertEqual(sorted(result.applied), ["foo-app", "libfoo"])
        self.assertEqual(result.skipped, ["not-there"])
        self.assertEqual(len(self.reports), 1)

    def test_blocked_request_fails_the_receipt(self):
        self.host.add("systemd-libs", "1.0-1", "2.0-1")
        self.host.add("systemd", "1.0-1", "2.0-1", depends=["systemd-libs"])
        with self.assertRaisesRegex(RuntimeError, "every requested group was skipped: systemd-libs .*systemd"):
            self.install("systemd-libs")
        self.assertIn("blocked by held dependency [systemd]", "\n".join(self.persisted[0][1].log))

    def test_health_failure_fails_the_receipt(self):
        self.host.failed_units = ["", "made-up.service loaded failed failed Made up\n"]
        with self.assertRaisesRegex(RuntimeError, "rollback snapshot 9.*newly failed units"):
            self.install("lone")

    def test_window_checked_at_start_and_before_install(self):
        with self.assertRaisesRegex(RuntimeError, "outside host window"):
            self.install("lone", clock=lambda: datetime(2026, 12, 30, 9), window_only=True)
        self.assertEqual(self.host.calls, [])
        hours = iter([5, 6])
        with self.assertRaisesRegex(RuntimeError, "patch window closed before install"):
            self.install("lone", clock=lambda: datetime(2026, 12, 30, next(hours)), window_only=True)
        self.assertEqual(self.host.ran("install"), [])

    def test_config_hold_on_request_is_skipped(self):
        self.host.add("held-by-config-x", "1.0-1", "2.0-1")
        self.assertIn("no-op", self.install("held-by-config-x"))
        self.assertEqual(self.host.calls, [])


class RemediationTests(PacmanCase):
    def setUp(self):
        super().setUp()
        self.scans = []

        def scan():
            self.scans.append(1)
            result = ScanResult(updates=[PendingUpdate("lone", "1", "2", "pacman")])
            result.native_manager = "pacman"
            return result
        for p in (
            mock.patch("beorn.scanner.full_scan", side_effect=scan),
            mock.patch("beorn.security.full_security_scan", return_value=None),
            mock.patch("beorn.reporter.send_report", return_value=[]),
        ):
            p.start()
            self.addCleanup(p.stop)

    def execute(self, command):
        return cli._execute_command(self.claimed(command), self.config)

    def test_apt_repairs_refused(self):
        for command in ("dpkg-configure", "apt-fix-broken"):
            with self.subTest(command=command), self.assertRaisesRegex(RuntimeError, "uses pacman, not apt"):
                self.execute(command)
        self.assertEqual(self.host.calls, [])

    def test_refresh_uses_only_the_private_scan(self):
        self.assertIn("private package database refreshed; 1 updates", self.execute("refresh-package-lists"))
        self.assertEqual((self.host.calls, len(self.scans)), ([], 1))

    def test_clean_cache_keeps_installed_and_spares_sync_databases(self):
        self.assertIn("installed versions kept; 9000MB free", self.execute("clean-package-cache"))
        text = self.host.configs["clean"]
        self.assertEqual([line for line in text.splitlines() if line.startswith("CleanMethod")], ["CleanMethod = KeepInstalled"])
        self.assertEqual(self.host.clean_view, (os.path.join(pacman.PACMAN_DBPATH, "local"), []))
        self.host.fail = {"clean": ("", "error", 1)}
        with self.assertRaisesRegex(RuntimeError, "cache clean failed"):
            self.execute("clean-package-cache")

    def test_clean_cache_refused_while_locked(self):
        Path(pacman.lock_path()).write_text("")
        with self.assertRaisesRegex(RuntimeError, "database is locked"):
            self.execute("clean-package-cache")
        self.assertEqual(self.host.ran("clean"), [])

    def test_wait_for_lock(self):
        self.assertEqual(self.execute("wait-for-lock"), "package locks free")
        lock = Path(pacman.lock_path())
        lock.write_text("")
        now = [0.0]

        def sleep(seconds):
            now[0] += seconds
        with self.assertRaisesRegex(RuntimeError, "still held after 90s"):
            pacman.wait_for_lock(sleep=sleep, clock=lambda: now[0])
        self.assertTrue(lock.exists())
        self.assertEqual(pacman.wait_for_lock(sleep=lambda s: lock.unlink(), clock=lambda: 0.0), "package locks free")

    def test_apt_host_never_reaches_pacman_code(self):
        reached = AssertionError("pacman code ran on an apt host")
        with mock.patch("beorn.scanner.native_manager", return_value="apt"), \
                mock.patch.object(updater, "_run", self.runner), \
                mock.patch.object(updater, "wait_for_package_locks", return_value="apt locks"), \
                mock.patch.object(pacman, "wait_for_lock", side_effect=reached), \
                mock.patch.object(pacman, "clean_package_cache", side_effect=reached):
            self.assertEqual(self.execute("wait-for-lock"), "apt locks")
            self.assertIn("apt-get clean", self.execute("clean-package-cache"))
            self.assertIn("apt-get update", self.execute("refresh-package-lists"))
            self.execute("dpkg-configure")
        self.assertEqual(self.host.calls, [])


class HoldReportTests(PacmanCase):
    def setUp(self):
        super().setUp()
        self.refreshes = 0
        for p in (
            mock.patch.object(scanner.subprocess, "run", side_effect=self.checkupdates),
            mock.patch.object(scanner.shutil, "which", return_value="/usr/bin/made-up"),
            mock.patch.object(scanner, "scan_snap", return_value=([], [])),
            mock.patch.object(scanner, "scan_flatpak", return_value=([], [])),
            mock.patch.object(scanner, "check_reboot_required", return_value=False),
            mock.patch.object(scanner, "check_restart_services", return_value=[]),
            mock.patch.object(scanner, "print", create=True),
            mock.patch.object(reporter, "STATE_DIR", Path(self.tmp.name) / "report-state"),
        ):
            p.start()
            self.addCleanup(p.stop)

    def checkupdates(self, cmd, **kwargs):
        """Like the real one: ignored packages are left out, exit 2 when none remain."""
        self.assertEqual(cmd, ["checkupdates"])
        self.refreshes += 1
        self.database = kwargs["env"]["CHECKUPDATES_DB"]
        shown = [f"{n} {self.host.installed[n]['version']} -> {self.host.repos[n]['version']}\n"
                 for n in self.host.pending() if n not in self.host.ignored]
        return subprocess.CompletedProcess(cmd, 0 if shown else 2, "".join(shown), "")

    def updates(self):
        self.scan = scanner.full_scan()
        self.assertEqual(self.scan.errors, [])
        self.assertEqual(self.scan.native_inventory, "complete")
        return reporter._build_report(self.config, self.scan)["updates"]

    def test_held_names_reported(self):
        self.host.add("desk-tool", "1.0-1", "2.0-1", groups=["desk"])
        self.host.add("held-by-config-x", "1.0-1", "2.0-1")  # Beorn's own hold, reported under policy
        self.host.ignored = {"lone", "desk-tool"}
        self.host.options = {"IgnorePkg": "lon[[:alpha:]]\nbase-lib", "IgnoreGroup": "desk"}
        updates = self.updates()
        self.assertEqual(updates["heldPackages"], ["desk-tool", "lone"])  # base-lib is not pending
        self.assertEqual(updates["heldPackagesStatus"], "complete")
        self.assertNotIn("lone", [p["name"] for p in updates["packages"]])

    def test_everything_held_is_still_reported(self):
        self.host.ignored = set(self.host.pending())
        updates = self.updates()
        self.assertEqual((updates["packages"], updates["heldPackages"]), ([], ["foo-app", "libfoo", "lone"]))

    def test_none_held_is_an_empty_list(self):
        updates = self.updates()
        self.assertEqual((updates["heldPackages"], updates["heldPackagesStatus"]), ([], "complete"))

    def test_failed_check_sends_no_list_and_keeps_the_scan(self):
        for fail in ({"qu": ("garbage\n", "", 0)}, {"pacman_conf": ("", "error", 1)}):
            self.host.fail = fail
            with self.subTest(fail=fail):
                updates = self.updates()
                self.assertEqual(updates["heldPackagesStatus"], "failed")
                self.assertNotIn("heldPackages", updates)
                self.assertEqual(len(updates["packages"]), 3)
        with mock.patch.object(pacman, "held_pending", side_effect=KeyError("unexpected")):
            self.assertEqual(self.updates()["heldPackagesStatus"], "failed")

    def test_failed_scan_reports_unknown_holds(self):
        with mock.patch.object(scanner.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "no")):
            updates = reporter._build_report(self.config, scanner.full_scan())["updates"]
        self.assertEqual((updates["nativeInventory"], updates["heldPackagesStatus"]), ("failed", "failed"))
        self.assertNotIn("heldPackages", updates)

    def test_scan_database_reused_without_sudo(self):
        self.updates()
        self.assertEqual((self.refreshes, self.host.ran("refresh")), (1, []))
        self.assertEqual([c for c in self.host.calls if "sudo" in c], [])
        used = {c[c.index("--dbpath") + 1] for c in self.host.calls if "--dbpath" in c}
        self.assertEqual(used, {self.database})

    def test_apt_report_is_unchanged(self):
        apt = ([PendingUpdate("alloy", "1.0", "1.1", "apt")], [])
        with mock.patch("beorn.scanner.native_manager", return_value="apt"), \
                mock.patch.object(scanner, "scan_apt", return_value=apt):
            updates = self.updates()
        self.assertEqual(list(updates.items()), [
            ("scannedAt", self.scan.scanned_at), ("nativeManager", "apt"), ("nativeInventory", "complete"),
            ("securityClassification", "repository-labels"), ("total", 1), ("security", 0),
            ("reboot_required", False), ("restart_services", []),
            ("packages", [{"name": "alloy", "current": "1.0", "new": "1.1", "source": "apt", "type": "unknown"}]),
            ("errors", []),
        ])
        self.assertEqual(self.host.calls, [])


class NativeManagerTests(unittest.TestCase):
    def test_native_manager(self):
        for arch, apt, expected in ((True, True, "pacman"), (False, True, "apt"), (False, False, "unsupported")):
            with self.subTest(expected=expected), mock.patch.object(scanner.Path, "exists", return_value=arch), \
                    mock.patch.object(scanner.shutil, "which", return_value="/usr/bin/apt" if apt else None):
                self.assertEqual(scanner.native_manager(), expected)


if __name__ == "__main__":
    unittest.main()
