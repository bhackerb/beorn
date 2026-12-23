# Beorn

Lightweight security and update agent for Linux machines. Scans for pending updates (apt, snap, flatpak), audits security posture (firewall, SSH, open ports, file permissions), applies security patches on schedule, and reports everything back to Mithrandir.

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
| `policy.hold_packages` | nvidia, kernel, pg, docker | Never auto-update these |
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
apt, dpkg and systemctl calls run with `LC_ALL=C` so their output parses the
same way on every host; the update scanner does the same.

**`install-packages`** (`packages`: 1-40 unique apt names, `windowOnly`: bool).
Beorn re-checks everything on the host before installing:

- Names must match `^[a-z0-9][a-z0-9.+-]{0,127}$` and must not end in `-`
  (apt reads a trailing minus as "remove"). Any invalid, duplicate or
  non-routine name refuses the whole batch. The non-routine tiers in
  `beorn/policy.py` mirror Mithrandir `config/patch-policy.json`.
- `windowOnly: true` runs only inside the host-local patch window (02:00-06:00
  by default, see the policy settings above). The window is checked when the
  command starts and again just before the real install; if it closed during
  the scan or simulation, nothing is installed.
- A fresh scan must be complete and apt-based. Requested names are intersected
  with pending apt candidates; held packages and names that are not pending are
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

**Remediations** (no `args`, no `packages`):

| Command | Action |
|---------|--------|
| `dpkg-configure` | `dpkg --configure -a`, then `dpkg --audit` must be clean; fresh report |
| `apt-fix-broken` | `apt-get -f --no-remove` only when its simulation (checked like an install, with fresh holds) shows recognized `Inst`/`Conf` lines and removes, downgrades or touches nothing non-routine or held; then `dpkg --audit`; fresh report. A confirmed `0 upgraded, 0 newly installed, 0 to remove` summary is a no-op that only runs `dpkg --audit`. Empty or unrecognized simulation output is refused |
| `wait-for-lock` | Waits up to 90 s (5 s polls) for `/var/lib/dpkg/lock-frontend`, `/var/lib/dpkg/lock` and `/var/lib/apt/lists/lock`. Reads `/proc/locks` by inode, because dpkg and apt use POSIX locks that `flock` cannot see and the lock files are root-only, so this never takes the locks. If `/proc/locks` is unreadable it tries a non-blocking `lockf` and `flock` on each file and releases them at once; a file it cannot open counts as locked |
| `clean-package-cache` | `apt-get clean`, then logs free disk space |
| `refresh-package-lists` | `apt-get update`, fresh scan and report |

Tests: `python3 -m unittest discover -s tests -v` (hermetic; no apt, dpkg,
sudo, systemctl or HTTP).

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
  cli.py -----> scanner.py -----> apt/snap/flatpak
       |------> security.py ----> ufw/fail2ban/ssh/ports
       |------> policy.py ------> hold/auto-apply rules
       |------> updater.py -----> sudo apt install (security only)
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
