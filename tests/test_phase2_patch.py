"""Hermetic tests for Beorn Phase 2: Sentinel install-packages and typed remediations.

No live apt, dpkg, sudo, systemctl or HTTP: subprocess.run and requests are
replaced with guards that fail the test if anything reaches them, and every
command Beorn would run goes through a scripted fake of beorn.updater._run.
"""

from __future__ import annotations

import fcntl
import json
import os
import stat
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import beorn  # noqa: E402
from beorn import cli, policy, updater  # noqa: E402
from beorn.config import BeornConfig  # noqa: E402
from beorn.policy import PatchCommandError  # noqa: E402
from beorn.scanner import PendingUpdate, ScanResult  # noqa: E402

MITHRANDIR_POLICY = Path("/home/ben/testies/Mithrandir/config/patch-policy.json")


def _forbidden(*args, **kwargs):
    raise AssertionError(f"live call attempted: {args[:1]}")


def apt_update(name: str) -> PendingUpdate:
    return PendingUpdate(package=name, current_version="1.0", new_version="1.1", source="apt")


def scan_with(*names: str, errors=None, manager="apt") -> ScanResult:
    result = ScanResult(updates=[apt_update(n) for n in names], errors=list(errors or []))
    result.native_manager = manager
    return result


def inst(name: str) -> str:
    return f"Inst {name} [1.0] (1.1 Debian:13/stable [amd64])\nConf {name} (1.1 Debian:13/stable [amd64])\n"


class FakeRunner:
    """Scripted stand-in for updater._run. Records every argv."""

    def __init__(self):
        self.calls: list[list[str]] = []
        self.simulate: dict[tuple[str, ...], tuple[str, str, int]] = {}
        self.default_simulate = None  # callable(names) -> (stdout, stderr, rc)
        self.fix_simulate = ("", "", 0)
        self.install_result = ("", "", 0)
        self.fix_result = ("", "", 0)
        self.configure_result = ("", "", 0)
        self.update_result = ("", "", 0)
        self.clean_result = ("", "", 0)
        self.audit = ("", "", 0)
        self.units_before = {u: ("active", "enabled") for u in updater.CORE_UNITS}
        self.units_after: dict[str, list[str]] = {}
        self.installed = False

    def __call__(self, cmd, timeout=300):
        cmd = list(cmd)
        self.calls.append(cmd)
        if cmd[:2] == ["systemctl", "is-active"]:
            unit = cmd[2]
            if self.installed and unit in self.units_after and self.units_after[unit]:
                states = self.units_after[unit]
                state = states.pop(0) if len(states) > 1 else states[0]
                return state + "\n", "", 0 if state == "active" else 3
            state = self.units_before[unit][0]
            return state + "\n", "", 0 if state == "active" else 3
        if cmd[:2] == ["systemctl", "is-enabled"]:
            return self.units_before[cmd[2]][1] + "\n", "", 0
        if cmd[:2] == ["dpkg", "--audit"]:
            return self.audit
        if cmd == ["sudo", "apt-get", "update", "-qq"]:
            return self.update_result
        if cmd == ["sudo", "apt-get", "clean"]:
            return self.clean_result
        if cmd[:4] == ["sudo", "apt-get", "install", "--simulate"] and cmd[-1] == "-f":
            return self.fix_simulate
        if cmd[:4] == ["sudo", "apt-get", "install", "--simulate"]:
            names = tuple(cmd[cmd.index("--") + 1:])
            if names in self.simulate:
                return self.simulate[names]
            if self.default_simulate:
                return self.default_simulate(names)
            return "".join(inst(n) for n in names), "", 0
        if cmd[:3] == ["sudo", "DEBIAN_FRONTEND=noninteractive", "apt-get"] and cmd[-1] == "-f":
            self.installed = True
            return self.fix_result
        if cmd[:3] == ["sudo", "DEBIAN_FRONTEND=noninteractive", "apt-get"]:
            self.installed = True
            return self.install_result
        if cmd[:3] == ["sudo", "DEBIAN_FRONTEND=noninteractive", "dpkg"]:
            return self.configure_result
        raise AssertionError(f"unexpected command: {cmd}")

    def real_installs(self) -> list[list[str]]:
        return [c for c in self.calls if c[:3] == ["sudo", "DEBIAN_FRONTEND=noninteractive", "apt-get"]]

    def simulations(self) -> list[list[str]]:
        return [c for c in self.calls if c[:4] == ["sudo", "apt-get", "install", "--simulate"]]


class HermeticCase(unittest.TestCase):
    """Guards every live surface and supplies a scripted runner and config."""

    def setUp(self):
        self.assertTrue(Path(beorn.__file__).resolve().is_relative_to(REPO), "tests must import the repo Beorn")
        self.runner = FakeRunner()
        self.system_holds: set[str] = set()
        self.config = BeornConfig(hostname="testhost")
        self.config.policy.hold_packages = ["held-by-config*"]
        self.config.mithrandir.api_key = ""
        self.config.mithrandir.engram_secret = ""
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patches = [
            mock.patch("subprocess.run", side_effect=_forbidden),
            mock.patch("requests.get", side_effect=_forbidden),
            mock.patch("requests.post", side_effect=_forbidden),
            mock.patch.object(updater, "_run", self.runner),
            mock.patch.object(updater, "check_disk_space", return_value=(True, "9000MB free on /")),
            mock.patch.object(policy, "_system_held_packages", side_effect=lambda: set(self.system_holds)),
            mock.patch.object(cli, "print", create=True),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)


# ---------------------------------------------------------------------------
# Payload validation
# ---------------------------------------------------------------------------

class PayloadValidationTests(unittest.TestCase):
    def cmd(self, packages, **extra):
        return {"id": "c1", "claimToken": "t1", "command": "install-packages",
                "packages": packages, "windowOnly": False, **extra}

    def test_valid_payload_accepted(self):
        self.assertEqual(policy.validate_install_payload(self.cmd(["alloy", "libfoo1.2+git", "g++-14"])),
                         (["alloy", "libfoo1.2+git", "g++-14"], False))

    def test_invalid_names_rejected(self):
        for bad in ["-foo", "foo-", "pip:foo", "foo;rm", "", "Foo", "foo bar", "foo/bar", "a" * 129, 7, None]:
            with self.subTest(name=bad), self.assertRaises(PatchCommandError):
                policy.validate_install_payload(self.cmd(["alloy", bad]))

    def test_trailing_minus_is_never_valid(self):
        self.assertFalse(policy.valid_package_name("alloy-"))
        self.assertTrue(policy.valid_package_name("alloy"))

    def test_duplicates_rejected(self):
        with self.assertRaisesRegex(PatchCommandError, "duplicate"):
            policy.validate_install_payload(self.cmd(["alloy", "alloy"]))

    def test_count_limits(self):
        policy.validate_install_payload(self.cmd([f"pkg{i}" for i in range(40)]))
        for packages in ([], [f"pkg{i}" for i in range(41)], "alloy", None):
            with self.subTest(n=packages if not isinstance(packages, list) else len(packages)):
                with self.assertRaises(PatchCommandError):
                    policy.validate_install_payload(self.cmd(packages))

    def test_args_rejected(self):
        for args in ("alloy", "", None):
            with self.subTest(args=args), self.assertRaisesRegex(PatchCommandError, "args"):
                policy.validate_install_payload(self.cmd(["alloy"], args=args))

    def test_window_only_must_be_bool(self):
        for value in ("true", 1, 0, None):
            cmd = self.cmd(["alloy"])
            cmd["windowOnly"] = value
            with self.subTest(value=value), self.assertRaisesRegex(PatchCommandError, "windowOnly"):
                policy.validate_install_payload(cmd)
        cmd = self.cmd(["alloy"])
        del cmd["windowOnly"]
        with self.assertRaises(PatchCommandError):
            policy.validate_install_payload(cmd)

    def test_direct_non_routine_rejected(self):
        expected = {
            "postgresql-16": "restart-sensitive", "postgresql-18": "major", "linux-image-6.8": "boot-critical",
            "docker-ce": "restart-sensitive", "openssh-server": "restart-sensitive", "systemd": "restart-sensitive",
            "nvidia-driver-550": "boot-critical", "caddy": "restart-sensitive", "ollama": "restart-sensitive",
            "libnvidia-gl-550": "boot-critical", "xserver-xorg-video-nvidia": "boot-critical", "grub-efi-amd64": "boot-critical",
            "libsystemd0": "restart-sensitive", "libpq5": "restart-sensitive", "containerd.io": "restart-sensitive",
        }
        for name, tier in expected.items():
            with self.subTest(name=name):
                self.assertEqual(policy.tier_for(name), tier)
                with self.assertRaisesRegex(PatchCommandError, "non-routine"):
                    policy.validate_install_payload(self.cmd(["alloy", name]))

    def test_routine_names(self):
        for name in ("alloy", "grafana", "systemd-timesyncd", "openssl", "linux-kbuild-6.12", "curl"):
            with self.subTest(name=name):
                self.assertEqual(policy.tier_for(name), "routine")

    @unittest.skipUnless(MITHRANDIR_POLICY.exists(), "Mithrandir checkout not present")
    def test_tiers_match_mithrandir_policy(self):
        tiers = json.loads(MITHRANDIR_POLICY.read_text())["tiers"]
        self.assertEqual([(t["tier"], tuple(t["match"])) for t in tiers], list(policy.NON_ROUTINE_TIERS))

    def test_remediation_rejects_args_and_packages(self):
        for name in policy.REMEDIATION_COMMANDS:
            self.assertEqual(policy.validate_remediation_payload({"command": name}), name)
            for extra in ({"args": "x"}, {"packages": ["alloy"]}, {"args": None}):
                with self.subTest(name=name, extra=extra), self.assertRaises(PatchCommandError):
                    policy.validate_remediation_payload({"command": name, **extra})
        with self.assertRaises(PatchCommandError):
            policy.validate_remediation_payload({"command": "none"})


# ---------------------------------------------------------------------------
# Window
# ---------------------------------------------------------------------------

class WindowTests(HermeticCase):
    def cmd(self, window_only=True):
        return {"id": "c1", "claimToken": "t1", "command": "install-packages",
                "packages": ["alloy"], "windowOnly": window_only}

    def run_at(self, hour, minute=0, window_only=True):
        now = datetime(2026, 12, 22, hour, minute)
        with mock.patch("beorn.scanner.full_scan", return_value=scan_with("alloy")) as scan, \
                mock.patch("beorn.security.full_security_scan", return_value=None), \
                mock.patch("beorn.reporter.send_report", return_value=[]), \
                mock.patch.object(cli, "_persist_apply_result"):
            try:
                return cli._run_install_packages(self.cmd(window_only), self.config, now=now), scan
            except RuntimeError as e:
                return e, scan

    def test_window_only_refused_outside_window(self):
        for hour, minute in ((1, 59), (6, 0), (14, 0), (23, 59)):
            outcome, scan = self.run_at(hour, minute)
            with self.subTest(hour=hour, minute=minute):
                self.assertIsInstance(outcome, RuntimeError)
                self.assertIn("outside host window 02:00-06:00", str(outcome))
                scan.assert_not_called()
        self.assertEqual(self.runner.real_installs(), [])

    def test_window_only_allowed_inside_window(self):
        for hour, minute in ((2, 0), (3, 30), (5, 59)):
            self.runner.installed = False
            outcome, scan = self.run_at(hour, minute)
            with self.subTest(hour=hour):
                self.assertIsInstance(outcome, str, outcome)
                scan.assert_called()
        self.assertEqual(len(self.runner.real_installs()), 3)

    def test_not_window_only_runs_any_time(self):
        outcome, _ = self.run_at(14, window_only=False)
        self.assertIsInstance(outcome, str, outcome)

    def test_reboot_policy_file_window(self):
        path = Path(self.tmp.name) / "reboot-policy.json"
        path.write_text(json.dumps({"window": {"startHour": 3, "endHour": 4}}))
        self.config.policy.reboot_policy_path = str(path)
        self.assertFalse(policy.in_patch_window(self.config, datetime(2026, 1, 1, 2, 30)))
        self.assertTrue(policy.in_patch_window(self.config, datetime(2026, 1, 1, 3, 30)))

    def test_unreadable_or_invalid_window_fails_closed(self):
        self.config.policy.reboot_policy_path = str(Path(self.tmp.name) / "missing.json")
        with self.assertRaises(PatchCommandError):
            policy.in_patch_window(self.config, datetime(2026, 1, 1, 3))
        bad = Path(self.tmp.name) / "bad.json"
        bad.write_text(json.dumps({"window": {"startHour": 6, "endHour": 2}}))
        self.config.policy.reboot_policy_path = str(bad)
        with self.assertRaises(PatchCommandError):
            policy.in_patch_window(self.config, datetime(2026, 1, 1, 3))
        self.config.policy.reboot_policy_path = ""
        self.config.policy.patch_window_start_hour = True
        with self.assertRaises(PatchCommandError):
            policy.in_patch_window(self.config, datetime(2026, 1, 1, 3))


# ---------------------------------------------------------------------------
# Simulation assessment
# ---------------------------------------------------------------------------

class SimulationAssessmentTests(HermeticCase):
    def test_clean_simulation_is_safe(self):
        self.assertEqual(updater.assess_simulation(inst("alloy") + inst("liballoy1"), self.config), [])

    def test_transitive_non_routine_refused(self):
        problems = updater.assess_simulation(inst("alloy") + inst("postgresql-16"), self.config)
        self.assertEqual(problems, ["touches restart-sensitive package postgresql-16"])
        problems = updater.assess_simulation("Inst libsystemd0:amd64 [257] (258 Debian [amd64])\n", self.config)
        self.assertEqual(problems, ["touches restart-sensitive package libsystemd0"])

    def test_removal_refused(self):
        self.assertEqual(updater.assess_simulation(inst("alloy") + "Remv foo [1.0]\n", self.config), ["removes foo"])
        self.assertEqual(updater.assess_simulation("Purg bar [1.0]\n", self.config), ["removes bar"])

    def test_held_transitive_refused(self):
        self.system_holds = {"nodejs"}
        problems = updater.assess_simulation(inst("nodejs") + inst("held-by-config-lib"), self.config)
        self.assertEqual(problems, ["touches held package nodejs", "touches held package held-by-config-lib"])


# ---------------------------------------------------------------------------
# apply_routine_apt_packages
# ---------------------------------------------------------------------------

class ApplyRoutineTests(HermeticCase):
    def apply(self, *names):
        return updater.apply_routine_apt_packages([apt_update(n) for n in names], self.config, sleep=lambda s: None)

    def test_clean_install(self):
        result = self.apply("alloy", "grafana")
        self.assertTrue(result.success, result.log)
        self.assertEqual(result.applied, ["alloy", "grafana"])
        self.assertTrue(result.healthy)
        self.assertIn(["sudo", "apt-get", "update", "-qq"], self.runner.calls)
        self.assertEqual(self.runner.simulations(), [[
            "sudo", "apt-get", "install", "--simulate", "-y", "--only-upgrade", "--no-remove", "--", "alloy", "grafana"]])
        self.assertEqual(self.runner.real_installs(), [[
            "sudo", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--only-upgrade", "--no-remove",
            "-o", "Dpkg::Options::=--force-confold", "--", "alloy", "grafana"]])
        self.assertIn(["dpkg", "--audit"], self.runner.calls)

    def test_transitive_non_routine_partitions_out(self):
        self.runner.simulate[("alloy", "grafana")] = (inst("alloy") + inst("grafana") + inst("postgresql-16"), "", 0)
        self.runner.simulate[("grafana",)] = (inst("grafana") + inst("postgresql-16"), "", 0)
        result = self.apply("alloy", "grafana")
        self.assertTrue(result.success, result.log)
        self.assertEqual(result.applied, ["alloy"])
        self.assertIn("grafana", result.skipped)
        self.assertTrue(any("postgresql-16" in line for line in result.log))
        self.assertEqual(self.runner.real_installs()[0][-2:], ["--", "alloy"])

    def test_removal_partitions_out(self):
        self.runner.simulate[("alloy", "grafana")] = (inst("alloy") + "Remv oldlib [1]\n", "", 0)
        self.runner.simulate[("alloy",)] = (inst("alloy") + "Remv oldlib [1]\n", "", 0)
        result = self.apply("alloy", "grafana")
        self.assertTrue(result.success, result.log)
        self.assertEqual(result.applied, ["grafana"])

    def test_every_package_unsafe_installs_nothing(self):
        self.runner.default_simulate = lambda names: (inst(names[0]) + "Remv foo [1]\n", "", 0)
        result = self.apply("alloy", "grafana")
        self.assertFalse(result.success)
        self.assertEqual(self.runner.real_installs(), [])
        self.assertTrue(any(line.startswith("REFUSED") for line in result.log))

    def test_safe_subset_rechecked_as_batch(self):
        def sim(names):
            if names == ("alloy", "loki"):
                return inst("alloy") + inst("loki") + inst("docker-ce"), "", 0
            if names == ("grafana",):
                return "", "E: broken", 100
            return "".join(inst(n) for n in names), "", 0
        self.runner.simulate[("alloy", "grafana", "loki")] = ("", "E: broken", 100)
        self.runner.default_simulate = sim
        result = self.apply("alloy", "grafana", "loki")
        self.assertFalse(result.success)
        self.assertEqual(self.runner.real_installs(), [])

    def test_individually_safe_but_unsafe_together_refused(self):
        self.runner.simulate[("alloy", "grafana")] = (inst("alloy") + inst("grafana") + "Remv libold [1]\n", "", 0)
        result = self.apply("alloy", "grafana")
        self.assertFalse(result.success)
        self.assertEqual(self.runner.real_installs(), [])
        self.assertTrue(any("safe subset unsafe as a batch" in line for line in result.log))

    def test_held_transitive_refused(self):
        self.system_holds = {"nodejs"}
        self.runner.default_simulate = lambda names: ("".join(inst(n) for n in names) + inst("nodejs"), "", 0)
        result = self.apply("alloy")
        self.assertFalse(result.success)
        self.assertEqual(self.runner.real_installs(), [])

    def test_non_routine_never_installed_even_if_caller_forgot(self):
        result = self.apply("alloy", "openssh-server")
        self.assertFalse(result.success)
        self.assertEqual(self.runner.calls, [])

    def test_low_disk_aborts(self):
        with mock.patch.object(updater, "check_disk_space", return_value=(False, "Only 100MB free")):
            result = self.apply("alloy")
        self.assertFalse(result.success)
        self.assertEqual(self.runner.real_installs(), [])

    def test_install_failure(self):
        self.runner.install_result = ("", "E: dpkg error", 100)
        result = self.apply("alloy")
        self.assertFalse(result.success)
        self.assertEqual(result.failed, ["alloy"])

    def test_dpkg_audit_failure_fails(self):
        self.runner.audit = ("The following packages are only half configured:\n alloy\n", "", 1)
        result = self.apply("alloy")
        self.assertFalse(result.success)
        self.assertFalse(result.healthy)
        self.assertIn("dpkg --audit reported problems", result.health)
        self.assertIn("HEALTH DEGRADED", result.summary())

    def test_dpkg_audit_output_with_rc0_fails(self):
        self.runner.audit = ("half configured: alloy\n", "", 0)
        self.assertFalse(self.apply("alloy").success)

    def test_degraded_core_service_fails(self):
        self.runner.units_after["mithrandir.service"] = ["failed"]
        result = self.apply("alloy")
        self.assertFalse(result.success)
        self.assertIn("mithrandir.service failed", result.health)

    def test_stopped_after_active_fails(self):
        self.runner.units_after["postgresql.service"] = ["inactive"]
        self.assertFalse(self.apply("alloy").success)

    def test_settling_unit_recovers(self):
        self.runner.units_after["engram-http.service"] = ["activating", "active"]
        result = self.apply("alloy")
        self.assertTrue(result.success, result.health)

    def test_stuck_activating_fails(self):
        self.runner.units_after["engram-http.service"] = ["activating"]
        self.assertFalse(self.apply("alloy").success)

    def test_absent_unit_ignored(self):
        self.runner.units_before["postgresql.service"] = ("inactive", "not-found")
        self.runner.units_after["postgresql.service"] = ["inactive"]
        self.assertTrue(self.apply("alloy").success)


# ---------------------------------------------------------------------------
# install-packages handler (host-side candidates, holds, scan gates)
# ---------------------------------------------------------------------------

class InstallHandlerTests(HermeticCase):
    def setUp(self):
        super().setUp()
        self.persisted = []
        self.reports = []
        for p in (
            mock.patch("beorn.security.full_security_scan", return_value=None),
            mock.patch("beorn.reporter.send_report", side_effect=lambda *a: self.reports.append(a) or []),
            mock.patch.object(cli, "_persist_apply_result", side_effect=lambda *a: self.persisted.append(a)),
        ):
            p.start()
            self.addCleanup(p.stop)

    def run_cmd(self, packages, scan):
        cmd = {"id": "c1", "claimToken": "t1", "command": "install-packages", "packages": packages, "windowOnly": False}
        with mock.patch("beorn.scanner.full_scan", return_value=scan):
            return cli._execute_command(cmd, self.config)

    def test_installs_intersection_and_reports(self):
        summary = self.run_cmd(["alloy", "grafana", "not-pending"], scan_with("alloy", "grafana", "loki"))
        self.assertIn("2 applied", summary)
        self.assertEqual(self.runner.real_installs()[0][-3:], ["--", "alloy", "grafana"])
        self.assertEqual(self.persisted[0][0], "install-packages")
        self.assertEqual([u.package for u in self.persisted[0][2]], ["alloy", "grafana"])
        self.assertIn("not-pending", self.persisted[0][1].skipped)
        self.assertEqual(len(self.reports), 1)

    def test_held_packages_skipped(self):
        self.system_holds = {"nodejs"}
        summary = self.run_cmd(["alloy", "nodejs", "held-by-config-x"],
                               scan_with("alloy", "nodejs", "held-by-config-x"))
        self.assertEqual(self.runner.real_installs()[0][-2:], ["--", "alloy"])
        self.assertIn("1 applied", summary)
        self.assertEqual(sorted(self.persisted[0][1].skipped), ["held-by-config-x", "nodejs"])

    def test_all_held_is_clean_noop(self):
        self.system_holds = {"nodejs"}
        summary = self.run_cmd(["nodejs"], scan_with("nodejs"))
        self.assertIn("no-op", summary)
        self.assertEqual(self.runner.calls, [])
        self.assertTrue(self.persisted[0][1].success)
        self.assertEqual(self.persisted[0][2], [])
        self.assertEqual(len(self.reports), 1)

    def test_scan_errors_fail_closed(self):
        with self.assertRaisesRegex(RuntimeError, "scan incomplete"):
            self.run_cmd(["alloy"], scan_with("alloy", errors=["apt refresh failed"]))
        self.assertEqual(self.runner.calls, [])

    def test_non_apt_manager_fails_closed(self):
        with self.assertRaisesRegex(RuntimeError, "pacman is not apt"):
            self.run_cmd(["alloy"], scan_with("alloy", manager="pacman"))
        self.assertEqual(self.runner.calls, [])

    def test_non_routine_refused_before_scan(self):
        with mock.patch("beorn.scanner.full_scan") as scan, self.assertRaises(PatchCommandError):
            cli._execute_command({"command": "install-packages", "packages": ["alloy", "systemd"], "windowOnly": False}, self.config)
        scan.assert_not_called()
        self.assertEqual(self.runner.calls, [])

    def test_health_failure_raises(self):
        self.runner.audit = ("broken\n", "", 1)
        with self.assertRaisesRegex(RuntimeError, "dpkg --audit reported problems"):
            self.run_cmd(["alloy"], scan_with("alloy"))
        self.assertFalse(self.persisted[0][1].success)
        self.assertEqual(len(self.reports), 1)


# ---------------------------------------------------------------------------
# Remediations
# ---------------------------------------------------------------------------

class RemediationTests(HermeticCase):
    def setUp(self):
        super().setUp()
        self.reports = []
        for p in (
            mock.patch("beorn.scanner.full_scan", return_value=scan_with("alloy")),
            mock.patch("beorn.security.full_security_scan", return_value=None),
            mock.patch("beorn.reporter.send_report", side_effect=lambda *a: self.reports.append(a) or []),
        ):
            p.start()
            self.addCleanup(p.stop)

    def execute(self, command, **extra):
        return cli._execute_command({"id": "r1", "claimToken": "t", "command": command, **extra}, self.config)

    def test_dpkg_configure(self):
        self.assertIn("dpkg --audit clean", self.execute("dpkg-configure"))
        self.assertIn(["sudo", "DEBIAN_FRONTEND=noninteractive", "dpkg", "--configure", "-a"], self.runner.calls)
        self.assertEqual(len(self.reports), 1)

    def test_dpkg_configure_failure(self):
        self.runner.configure_result = ("", "dpkg: error", 1)
        with self.assertRaisesRegex(RuntimeError, "dpkg --configure -a failed"):
            self.execute("dpkg-configure")
        self.assertEqual(len(self.reports), 1)

    def test_dpkg_configure_audit_failure(self):
        self.runner.audit = ("half configured\n", "", 1)
        with self.assertRaisesRegex(RuntimeError, "dpkg --audit"):
            self.execute("dpkg-configure")

    def test_fix_broken_refuses_removal(self):
        self.runner.fix_simulate = (inst("libfoo") + "Remv libbar [1]\n", "", 0)
        with self.assertRaisesRegex(RuntimeError, "refused: removes libbar"):
            self.execute("apt-fix-broken")
        self.assertEqual(self.runner.real_installs(), [])
        self.assertEqual(len(self.reports), 1)

    def test_fix_broken_refuses_non_routine(self):
        self.runner.fix_simulate = (inst("libfoo") + inst("postgresql-16"), "", 0)
        with self.assertRaisesRegex(RuntimeError, "postgresql-16"):
            self.execute("apt-fix-broken")
        self.assertEqual(self.runner.real_installs(), [])

    def test_fix_broken_refuses_held(self):
        self.system_holds = {"nodejs"}
        self.runner.fix_simulate = (inst("nodejs"), "", 0)
        with self.assertRaisesRegex(RuntimeError, "held package nodejs"):
            self.execute("apt-fix-broken")
        self.assertEqual(self.runner.real_installs(), [])

    def test_fix_broken_refuses_failed_simulation(self):
        self.runner.fix_simulate = ("", "E: unmet", 100)
        with self.assertRaisesRegex(RuntimeError, "simulation failed"):
            self.execute("apt-fix-broken")
        self.assertEqual(self.runner.real_installs(), [])

    def test_fix_broken_clean_additive_repair(self):
        self.runner.fix_simulate = (inst("libfoo1"), "", 0)
        self.assertIn("apt-get -f completed", self.execute("apt-fix-broken"))
        self.assertEqual(self.runner.simulations(), [["sudo", "apt-get", "install", "--simulate", "-y", "--no-remove", "-f"]])
        self.assertEqual(self.runner.real_installs(), [[
            "sudo", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-remove",
            "-o", "Dpkg::Options::=--force-confold", "-f"]])
        self.assertIn(["dpkg", "--audit"], self.runner.calls)
        self.assertEqual(len(self.reports), 1)

    def test_clean_package_cache(self):
        self.assertIn("9000MB free", self.execute("clean-package-cache"))
        self.assertIn(["sudo", "apt-get", "clean"], self.runner.calls)
        self.runner.clean_result = ("", "E", 1)
        with self.assertRaises(RuntimeError):
            self.execute("clean-package-cache")

    def test_refresh_package_lists(self):
        self.assertIn("1 updates", self.execute("refresh-package-lists"))
        self.assertIn(["sudo", "apt-get", "update", "-qq"], self.runner.calls)
        self.assertEqual(len(self.reports), 1)
        self.runner.update_result = ("", "E: network", 100)
        with self.assertRaisesRegex(RuntimeError, "apt-get update failed"):
            self.execute("refresh-package-lists")

    def test_wait_for_lock_dispatch(self):
        with mock.patch.object(updater, "wait_for_package_locks", return_value="package locks free") as wait:
            self.assertEqual(self.execute("wait-for-lock"), "package locks free")
        wait.assert_called_once_with()

    def test_remediation_rejects_args_and_packages(self):
        with self.assertRaises(PatchCommandError):
            self.execute("dpkg-configure", args="--force")
        with self.assertRaises(PatchCommandError):
            self.execute("apt-fix-broken", packages=["alloy"])
        self.assertEqual(self.runner.calls, [])


class WaitForLockTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.locks = tuple(str(root / name) for name in ("lock-frontend", "lock", "lists-lock"))
        for path in self.locks:
            Path(path).write_text("")
        self.proc = root / "proc-locks"

    def proc_line(self, path, n=1):
        st = os.stat(path)
        return f"{n}: POSIX  ADVISORY  WRITE 4242 {os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino} 0 EOF\n"

    def clock(self):
        t = {"now": 0.0}
        return (lambda: t["now"]), (lambda s: t.__setitem__("now", t["now"] + s))

    def test_free_locks(self):
        self.proc.write_text("1: POSIX  ADVISORY  READ 1 fd:01:99999999 0 EOF\n")
        self.assertEqual(updater.wait_for_package_locks(paths=self.locks, proc_locks=str(self.proc)), "package locks free")

    def test_missing_lock_file_is_free(self):
        self.proc.write_text("")
        self.assertEqual(updater.wait_for_package_locks(paths=(self.locks[0] + ".absent",), proc_locks=str(self.proc)),
                         "package locks free")

    def test_held_lock_times_out(self):
        self.proc.write_text(self.proc_line(self.locks[1]) + "2: -> " + self.proc_line(self.locks[1])[3:])
        clock, sleep = self.clock()
        with self.assertRaisesRegex(RuntimeError, "still held after 90s"):
            updater.wait_for_package_locks(paths=self.locks, proc_locks=str(self.proc), sleep=sleep, clock=clock)

    def test_lock_released_during_wait(self):
        self.proc.write_text(self.proc_line(self.locks[0]))
        clock, advance = self.clock()

        def sleep(seconds):
            advance(seconds)
            self.proc.write_text("")
        self.assertEqual(updater.wait_for_package_locks(timeout=10, interval=1, paths=self.locks,
                                                        proc_locks=str(self.proc), sleep=sleep, clock=clock),
                         "package locks free")

    def test_fallback_probe_without_proc_locks(self):
        missing = str(self.proc) + ".absent"
        self.assertEqual(updater.wait_for_package_locks(paths=self.locks, proc_locks=missing), "package locks free")
        fd = os.open(self.locks[2], os.O_RDWR)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        clock, sleep = self.clock()
        with self.assertRaisesRegex(RuntimeError, "lists-lock"):
            updater.wait_for_package_locks(timeout=5, interval=1, paths=self.locks, proc_locks=missing,
                                           sleep=sleep, clock=clock)

    def test_fallback_fails_closed_when_unopenable(self):
        os.chmod(self.locks[0], 0)
        self.addCleanup(os.chmod, self.locks[0], 0o600)
        if os.access(self.locks[0], os.R_OK):
            self.skipTest("running as root")
        clock, sleep = self.clock()
        with self.assertRaises(RuntimeError):
            updater.wait_for_package_locks(timeout=1, interval=1, paths=self.locks,
                                           proc_locks=str(self.proc) + ".absent", sleep=sleep, clock=clock)


# ---------------------------------------------------------------------------
# Protocol 2 receipts end to end
# ---------------------------------------------------------------------------

class CommandCycleTests(HermeticCase):
    def setUp(self):
        super().setUp()
        state = Path(self.tmp.name) / "state"
        state.mkdir()
        self.state = state
        self.acks = []
        self.ack_ok = True
        for p in (
            mock.patch.object(cli, "MAINTENANCE_STATE_FILE", state / "maintenance_state.json"),
            mock.patch.object(cli, "LAST_APPLY_FILE", state / "last_apply.json"),
            mock.patch.object(cli, "REBOOT_STATE_FILE", state / "reboot_state.json"),
            mock.patch("beorn.scanner.full_scan", return_value=scan_with("alloy", "grafana")),
            mock.patch("beorn.security.full_security_scan", return_value=None),
            mock.patch("beorn.reporter.send_report", return_value=[]),
            mock.patch("beorn.reporter.acknowledge_command", side_effect=self.ack),
        ):
            p.start()
            self.addCleanup(p.stop)

    def ack(self, config, cmd, success, summary):
        self.acks.append((cmd["id"], success, summary))
        return self.ack_ok

    def install(self, packages, **extra):
        return {"id": "cmd-1", "claimToken": "claim-1", "command": "install-packages", "state": "claimed",
                "hostname": "testhost", "packages": packages, "windowOnly": False, **extra}

    def outbox(self):
        return sorted((self.state / "command-receipts").glob("*.json"))

    def test_install_success_acknowledged(self):
        cli._handle_command_cycle_unlocked(self.install(["alloy"]), self.config)
        self.assertEqual(len(self.acks), 1)
        cmd_id, success, summary = self.acks[0]
        self.assertEqual(cmd_id, "cmd-1")
        self.assertTrue(success, summary)
        self.assertIn("1 applied", summary)
        self.assertEqual(self.outbox(), [])
        snapshot = json.loads((self.state / "last_apply.json").read_text())
        self.assertEqual(snapshot["command"], "install-packages")
        self.assertEqual(snapshot["applied"], ["alloy"])
        self.assertTrue(snapshot["success"])

    def test_install_non_routine_fails_receipt(self):
        cli._handle_command_cycle_unlocked(self.install(["alloy", "postgresql-16"]), self.config)
        self.assertEqual(self.acks[0][1], False)
        self.assertIn("non-routine", self.acks[0][2])
        self.assertEqual(self.runner.calls, [])

    def test_install_args_fails_receipt(self):
        cli._handle_command_cycle_unlocked(self.install(["alloy"], args="alloy-"), self.config)
        self.assertFalse(self.acks[0][1])
        self.assertEqual(self.runner.calls, [])

    def test_health_failure_fails_receipt(self):
        self.runner.units_after["mithrandir.service"] = ["failed"]
        cli._handle_command_cycle_unlocked(self.install(["alloy"]), self.config)
        self.assertFalse(self.acks[0][1])
        self.assertIn("mithrandir.service failed", self.acks[0][2])
        self.assertLessEqual(len(self.acks[0][2]), 300)
        self.assertFalse(json.loads((self.state / "last_apply.json").read_text())["success"])

    def test_unacknowledged_receipt_persisted_and_retried_without_replay(self):
        self.ack_ok = False
        cmd = self.install(["alloy"])
        cli._handle_command_cycle_unlocked(cmd, self.config)
        [path] = self.outbox()
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.state / "command-receipts").stat().st_mode), 0o700)
        self.assertTrue(json.loads(path.read_text())["success"])
        self.assertEqual(len(self.runner.real_installs()), 1)

        # Server redelivers the same claimed command: retry the ack, never re-execute.
        self.ack_ok = True
        cli._handle_command_cycle_unlocked(cmd, self.config)
        self.assertEqual(self.outbox(), [])
        self.assertEqual(len(self.runner.real_installs()), 1)
        self.assertEqual([a[1] for a in self.acks], [True, True])

    def test_remediation_success_and_failure_receipts(self):
        cmd = {"id": "cmd-2", "claimToken": "claim-2", "command": "dpkg-configure", "state": "claimed", "hostname": "testhost"}
        cli._handle_command_cycle_unlocked(cmd, self.config)
        self.assertTrue(self.acks[-1][1])
        self.runner.fix_simulate = ("Remv libbar [1]\n", "", 0)
        cmd = {"id": "cmd-3", "claimToken": "claim-3", "command": "apt-fix-broken", "state": "claimed", "hostname": "testhost"}
        cli._handle_command_cycle_unlocked(cmd, self.config)
        self.assertEqual(self.acks[-1][:2], ("cmd-3", False))
        self.assertIn("removes libbar", self.acks[-1][2])
        cmd = {"id": "cmd-4", "claimToken": "claim-4", "command": "refresh-package-lists", "packages": ["alloy"]}
        cli._handle_command_cycle_unlocked(cmd, self.config)
        self.assertEqual(self.acks[-1][:2], ("cmd-4", False))
        self.assertEqual(self.outbox(), [])


if __name__ == "__main__":
    unittest.main()
