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

When command polling is enabled, Beorn uses the transitional
`/api/heimdall/command` compatibility endpoint until Mithrandir completes its
endpoint migration.

## Sentinel patch commands (protocol 2)

Mithrandir's Sentinel pilot queues typed commands only; they carry no `args`
and no model text. Every outcome is acknowledged on `/ack` with a receipt
(`success: false` and a concise summary on any refusal or failure). See
Mithrandir `docs/plans/sentinel-patch-autonomy.md` for the server side.

**`install-packages`** (`packages`: 1-40 unique apt names, `windowOnly`: bool).
Beorn re-checks everything on the host before installing:

- Names must match `^[a-z0-9][a-z0-9.+-]{0,127}$` and must not end in `-`
  (apt reads a trailing minus as "remove"). Any invalid, duplicate or
  non-routine name refuses the whole batch. The non-routine tiers in
  `beorn/policy.py` mirror Mithrandir `config/patch-policy.json`.
- `windowOnly: true` runs only inside the host-local patch window (02:00-06:00
  by default, see the policy settings above).
- A fresh scan must be complete and apt-based. Requested names are intersected
  with pending apt candidates; held packages (config `hold_packages` or
  `apt-mark showhold`) and names that are not pending are skipped. Nothing
  eligible is a clean no-op.
- `apt-get install --simulate --only-upgrade --no-remove --` must show no
  `Remv`/`Purg` line and no `Inst` of a non-routine or held package, including
  transitive dependencies. On a failed or unsafe batch, packages are simulated
  one at a time and the safe subset must pass again as one batch.
- The install keeps `--only-upgrade --no-remove` and `--force-confold`.
- Afterwards `dpkg --audit` must be clean, and `mithrandir.service`,
  `engram-http.service` and `postgresql.service` must still be active if they
  were active before (an enabled unit that is now `failed` also counts as
  degraded). The result goes to `last_apply.json` and a fresh report.

**Remediations** (no `args`, no `packages`):

| Command | Action |
|---------|--------|
| `dpkg-configure` | `dpkg --configure -a`, then `dpkg --audit` must be clean; fresh report |
| `apt-fix-broken` | `apt-get -f --no-remove` only when its simulation removes nothing and touches no non-routine or held package; then `dpkg --audit`; fresh report |
| `wait-for-lock` | Waits up to 90 s for the dpkg and apt list locks. Reads `/proc/locks` (dpkg/apt use POSIX locks that `flock` cannot see, and the lock files are root-only) and never takes the locks itself |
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
