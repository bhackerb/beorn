# Beorn

Lightweight security and update agent for Linux machines. Scans for pending updates (apt, pacman, snap, flatpak), audits security posture (firewall, SSH, open ports, file permissions), applies security patches on schedule, and reports everything back to Mithrandir.

## Quick Install

```bash
pip install git+https://github.com/bhackerb/beorn.git
beorn init
beorn scan
```

Or one-line:

```bash
curl -sSL https://raw.githubusercontent.com/bhackerb/beorn/main/scripts/install.sh | bash
```

## Upgrading from Heimdall

If you are already running the legacy Heimdall agent, you can upgrade to Beorn using the automated migration script. This will migrate your configuration, identity, and systemd services.

```bash
git clone https://github.com/bhackerb/beorn.git beorn_temp && \
cd beorn_temp && \
chmod +x scripts/migrate.sh && \
./scripts/migrate.sh && \
cd .. && rm -rf beorn_temp
```

## Configuration

Config lives at `~/.config/beorn/config.yaml`. Created by `beorn init` or copy from `config.example.yaml`.

Key settings:

| Setting | Default | Description |
|---------|---------|-------------|
| `hostname` | system hostname | Friendly name for this machine |
| `role` | workstation | workstation, server, or nas |
| `policy.auto_security` | true | Auto-apply security updates |
| `policy.maintenance_hour` | 3 | Hour (local) to apply updates |
| `policy.hold_packages` | nvidia, kernel, pg, docker | Never auto-update these. On a pacman host a held package also blocks every pending package linked to it |
| `policy.patch_window_start_hour` | 2 | Start (local hour) of the Sentinel window-only install window |
| `policy.patch_window_end_hour` | 6 | End (exclusive) of that window |
| `policy.reboot_policy_path` | "" | Optional path to Mithrandir `config/reboot-policy.json`; its `window` wins, and an unreadable or invalid file refuses window-only installs |
| `schedule.update_scan_hours` | 6 | Update scan interval |
| `schedule.security_scan_hours` | 12 | Security audit interval |

Environment overrides: `BEORN_API_KEY`, `BEORN_ENGRAM_SECRET`.

## Commands

| Command | Description |
|---------|-------------|
| `beorn scan` | One-shot update + security scan, print results |
| `beorn status` | Quick summary of pending updates and security posture |
| `beorn apply` | Apply security updates (prompts for confirmation) |
| `beorn apply -y` | Apply without confirmation |
| `beorn report` | Scan and send full report to Mithrandir + Engram |
| `beorn daemon` | Run continuously on schedule |
| `beorn init` | Create config file interactively |

## Daemon (systemd)

```bash
sudo cp beorn.service /etc/systemd/system/beorn@.service
sudo systemctl enable beorn@$USER
sudo systemctl start beorn@$USER
```

## Mithrandir Integration

Beorn reports to two endpoints:

1. **Gwaihir API** (`POST /api/beorn/report`) — structured JSON with updates, security findings, and machine metadata. Requires `mithrandir.api_key` in config.

2. **Engram** (`brain_ingest` via HTTP MCP) — human-readable summary logged as episodic memory with tags `[beorn, security, <hostname>]`. Requires `mithrandir.engram_secret` in config.

On a pacman host the report's `updates` also carries `heldPackagesStatus` and
`heldPackages`: the pending packages that `IgnorePkg` or `IgnoreGroup` holds,
read with the installer's own check from the scan's private database. An empty
list with `complete` means none are held. `failed` means the holds are unknown,
and then there is no list. Held packages are not in `updates.packages`, because
`checkupdates` leaves them out, and Beorn's own `hold_packages` stays in
`policy.holdPackages`.

Reports are always saved locally to `~/.config/beorn/state/reports/` as fallback.

The daemon polls `GET /api/beorn/command/<hostname>?protocol=2` every 5
minutes. A protocol-2 command arrives claimed, with an `id` and `claimToken`;
Beorn holds a host-wide execution lock while it runs, stores the receipt in
`~/.config/beorn/state/command-receipts/` (mode 0600) and acknowledges it with
`POST /api/beorn/command/<hostname>/ack`. An unacknowledged receipt is retried
on later cycles and the command is never executed again.

## Sentinel patch commands (protocol 2)

Mithrandir's Sentinel pilot queues typed commands only; they carry no `args`
and no model text. Every outcome is acknowledged on `/ack` with a receipt
(`success: false` and a concise summary on any refusal or failure). See
Mithrandir `docs/plans/sentinel-patch-autonomy.md` for the server side.

These commands run only from a protocol-2 claim for this host: a non-empty
string `id` and `claimToken`, `state: "claimed"` and `hostname` equal to the
configured hostname. Anything else is refused before any package work. All
apt, dpkg, pacman and systemctl calls run with `LC_ALL=C` so their output parses the
same way on every host; the update scanner does the same.

**`install-packages`** (`packages`: 1-40 unique package names, `windowOnly`: bool).
The host's own package manager decides what happens next: apt as described
here, pacman as described in [Pacman hosts](#pacman-hosts). Name, window and
hold checks on the requested names are the same on both. Beorn re-checks
everything on the host before installing:

- Names must match `^[a-z0-9][a-z0-9.+-]{0,127}$` and must not end in `-`
  (apt reads a trailing minus as "remove"). Any invalid, duplicate or
  non-routine name refuses the whole batch. The non-routine tiers in
  `beorn/policy.py` mirror Mithrandir `config/patch-policy.json`.
- `windowOnly: true` runs only inside the host-local patch window (02:00-06:00
  by default, see the policy settings above). The window is checked when the
  command starts and again just before the real install; if it closed during
  the scan or simulation, nothing is installed.
- A fresh scan must be complete. Requested names are intersected
  with the pending candidates of the native package manager; held packages and names that are not pending are
  skipped. Holds come from config `hold_packages` and a fresh, uncached
  `apt-mark showhold`; if that query fails, the command is refused. A hold on
  any architecture of a package (`libfoo:i386`) blocks every form of its name.
  Nothing eligible is a clean no-op.
- `apt-get install --simulate --only-upgrade --no-remove --` must show no
  `Remv`/`Purg` line, no downgrade (Debian version order), no version that
  fails dpkg's syntax rules (checked on every `Inst` and `Conf` version,
  including new dependencies), no unparseable transaction line, and no `Inst`
  or `Conf` of a non-routine or held package, including transitive
  dependencies. Markers are matched on any whitespace. On a failed or unsafe
  batch, packages are simulated one at a time and the safe subset must pass
  again as one batch.
- Only targets the simulation actually upgrades are installed and reported as
  applied. When dropping unchanged targets shrinks the batch, the smaller
  batch is simulated again (up to 4 passes) until the simulated batch is
  exactly the batch to install; otherwise the command is refused. A
  simulation with no change is a no-op.
- The install keeps `--only-upgrade --no-remove`,
  `APT::Get::Allow-Downgrades=false` and `--force-confold`.
- Core units (`mithrandir.service`, `engram-http.service`,
  `postgresql.service`) are read with `systemctl show` before the install; if
  that probe fails, nothing is installed. Afterwards `dpkg --audit` must be
  clean, each unit that was active must still be active, and a unit that is
  enabled now must not be `failed`. A probe that fails after the install
  fails the health check. The result goes to `last_apply.json` and a fresh
  report.

### Pacman hosts

Arch and CachyOS do not support partial upgrades, and pacman only notices one
when the broken dependency carries a version. So on a pacman host the
requested names are requests, and whole groups are what gets installed
(`beorn/pacman.py`). Nothing is sent to such a host until Mithrandir's
`config/patch-policy.json` lists it.

- **Groups.** Pending packages are linked when either one depends on the other,
  by name or by something it provides, in the installed or the candidate
  version. Optional dependencies do not link. A requested name brings its whole
  group, so `applied` can list more than was asked for.
- **Skipped groups.** One member that is held (`hold_packages`, `IgnorePkg`,
  `IgnoreGroup`) or not routine skips the whole group, and the log names it.
  `systemd-libs`, for example, is blocked through `systemd`. Pacman decides what
  `IgnorePkg` and `IgnoreGroup` cover: its `[ignored]` marker is a hold, and
  Beorn matches the patterns with the same C library call. A pattern that cannot
  be evaluated refuses the batch. A dependency that
  has to be newly installed joins the graph and follows the same rules. A group
  is also skipped when a package from outside the repositories (AUR, manual)
  depends on a member whose provided shared-library version changes. A library
  that does not list its `.so` version in `Provides` is not caught by that check.
- **Base runtimes.** Arch packages often use `glibc` and `libgcc` without declaring
  them, so the graph does not see that link. When a new release (major.minor) of
  either is pending, held or not, every group with a compiled package
  (architecture other than `any`) is skipped unless that runtime is in the same
  install. A version that cannot be read counts as a new release. In practice
  most routine installs then wait for a full upgrade. A rebuild of the same
  release does not trigger this. Other undeclared libraries are not covered.
- **Private database.** `checkupdates` fills a temporary sync database that is
  used for the graph, the simulation and the download. `/var/lib/pacman/sync` is
  never refreshed, because the next `pacman -S something` would then be a
  partial upgrade.
- **Simulation.** `pacman -S --print` must list exactly the computed set, at the
  expected version and repository, each newer than what is installed
  (`vercmp`). Pacman skips its conflict check with `--print`, so Beorn repeats
  it and refuses anything that would remove or replace a package. After a group
  is dropped or grows, the rest is simulated again, up to 8 times.
- **Signatures.** Files are downloaded into the package cache and installed with
  `pacman -U` on exactly those files. Stock pacman accepts unsigned local files,
  so Beorn uses a private copy of the host's `[options]` with
  `LocalFileSigLevel = PackageRequired PackageTrustedOnly` and no repositories:
  an unsigned, untrusted or altered file is refused, and pacman cannot add a
  package. The files are loaded once with `--print` to check this before
  anything changes.
- **Rollback point.** Beorn takes its own snapper pre snapshot of `/` and checks
  that it is listed before it runs the install; otherwise the install is refused.
  snap-pac's hook does not count, because it exits 0 even when snapper fails. On
  a host with snap-pac its own pair is taken as well, and both follow snapper's
  `number` cleanup. Beorn never rolls back by itself; the result names its
  snapshot number.
- **Guards.** `/var/lib/pacman/db.lck` must be absent at the start and just before
  the install, and is never deleted. Free space must cover the download, the
  installed size and 1 GiB. The install is refused if the installed packages
  changed while it was being prepared.
- **Health.** Missing dependencies from `pacman -Dk` and failed system units are
  compared with before, and core units are checked as on apt. Any other line from
  `pacman -Dk`, such as a missing file list, means the check did not finish: it
  refuses the install before, and fails the result after. The installed versions must match
  the plan, and an `error:` line from pacman fails the result.

### Remediations

These take no `args` and no `packages`.

| Command | Action on an apt host |
|---------|--------|
| `dpkg-configure` | `dpkg --configure -a`, then `dpkg --audit` must be clean; fresh report |
| `apt-fix-broken` | `apt-get -f --no-remove` only when its simulation (checked like an install, with fresh holds) shows recognized `Inst`/`Conf` lines and removes, downgrades or touches nothing non-routine or held; then `dpkg --audit`; fresh report. A confirmed `0 upgraded, 0 newly installed, 0 to remove` summary is a no-op that only runs `dpkg --audit`. Empty or unrecognized simulation output is refused |
| `wait-for-lock` | Waits up to 90 s (5 s polls) for `/var/lib/dpkg/lock-frontend`, `/var/lib/dpkg/lock` and `/var/lib/apt/lists/lock`. Reads `/proc/locks` by inode, because dpkg and apt use POSIX locks that `flock` cannot see and the lock files are root-only, so this never takes the locks. If `/proc/locks` is unreadable it tries a non-blocking `lockf` and `flock` on each file and releases them at once; a file it cannot open counts as locked |
| `clean-package-cache` | `apt-get clean`, then logs free disk space |
| `refresh-package-lists` | `apt-get update`, fresh scan and report |

| Command | Action on a pacman host |
|---------|--------|
| `dpkg-configure`, `apt-fix-broken` | Refused |
| `wait-for-lock` | Waits up to 90 s (5 s polls) until `/var/lib/pacman/db.lck` is gone; never deletes it |
| `clean-package-cache` | `pacman -Sc` with `CleanMethod = KeepInstalled`, so the installed versions stay available for a downgrade. It runs on an empty private database so that no real sync database is removed. Refused while pacman is locked |
| `refresh-package-lists` | Fresh scan on a private database and report; never `pacman -Sy` |

Tests: `python3 -m unittest discover -s tests -v` (hermetic; no apt, dpkg,
pacman, snapper, sudo, systemctl or HTTP).

## Architecture

```
                          +-------------------+
                          |    Mithrandir      |
                          |  (Gwaihir API)     |
                          +--------+----------+
                                   ^
                                   | HTTP POST
             +---------------------+---------------------+
             |                     |                      |
     +-------+-------+   +--------+--------+   +---------+-------+
     |   bhbserv      |   |    laptop       |   |    NAS          |
     |   beorn     |   |    beorn     |   |    beorn     |
     |   role: server |   |   role: wkst    |   |   role: nas     |
     +----------------+   +-----------------+   +-----------------+

Each Beorn instance:
  cli.py -----> scanner.py -----> apt/pacman/snap/flatpak
       |------> security.py ----> ufw/fail2ban/ssh/ports
       |------> policy.py ------> hold/auto-apply rules
       |------> updater.py -----> sudo apt install (security, routine)
       |------> pacman.py ------> pacman -U on verified files (routine)
       |------> reporter.py ----> Mithrandir + Engram + local file
       |------> config.py ------> ~/.config/beorn/config.yaml
```

## Security Checks

- **UFW**: active/inactive, rule count
- **fail2ban**: running, jail count, banned IPs
- **SSH**: root login, password auth, port
- **Open ports**: listening TCP, alerts on new ports since last scan
- **File permissions**: ~/.ssh, /etc/shadow
- **Unattended upgrades**: configured or not

## Update Policy

- Security updates auto-applied during maintenance window (default 3 AM)
- Held packages (nvidia, kernel, postgresql, docker) never auto-updated
- Non-security updates reported but not auto-applied
- Disk space checked before applying

## License

MIT
