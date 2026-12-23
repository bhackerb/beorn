"""Fold audit evidence into Beorn's report without replacing patch/reboot state."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "beorn.fettle-pilot/1"
MAX_BYTES = 2 * 1024 * 1024
STALE_HOURS = 36


def fold_report(report: dict, state_dir: Path, now: datetime | None = None) -> None:
    """Installed as beorn.fettle_pilot; never runs audits or applies fixes."""
    now = now or datetime.now(timezone.utc)
    path = state_dir / "fettle-pilot.json"
    problems = []
    findings = []
    try:
        if path.stat().st_size > MAX_BYTES:
            raise ValueError("snapshot exceeds size limit")
        snapshot = json.loads(path.read_text())
        if snapshot.get("schema") != SCHEMA or snapshot.get("hostname") != report["hostname"]:
            raise ValueError("snapshot schema or host mismatch")
        at = datetime.fromisoformat(snapshot["scannedAt"].replace("Z", "+00:00"))
        age = (now - at).total_seconds() / 3600
        if age < -0.1 or age > STALE_HOURS:
            problems.append("Fettle audit evidence is stale or has an invalid timestamp")
        if snapshot.get("status") not in ("complete", "degraded", "failed"):
            raise ValueError("unknown snapshot status")
        if snapshot["status"] != "complete":
            problems.append("Fettle audit coverage is incomplete; this host has not been fully checked")
        raw_findings = snapshot.get("findings")
        if not isinstance(raw_findings, list) or len(raw_findings) > 500:
            raise ValueError("invalid findings")
        for finding in raw_findings:
            if (not isinstance(finding, dict)
                    or not str(finding.get("check", "")).startswith("fettle:")
                    or finding.get("severity") not in ("critical", "high", "warning", "info")
                    or not isinstance(finding.get("message"), str)):
                raise ValueError("invalid finding")
            findings.append({k: str(finding[k])[:2000] for k in ("check", "severity", "message", "detail") if k in finding})
            if finding.get("retained"):
                findings[-1]["detail"] = ("Retained prior evidence from " + str(finding.get("observedAt", "unknown"))[:80] + "; coverage incomplete. " + findings[-1].get("detail", ""))[:2000]
        report["fettlePilot"] = {
            "schema": SCHEMA, "scannedAt": snapshot["scannedAt"],
            "status": "stale" if age < -0.1 or age > STALE_HOURS else snapshot["status"],
            "version": snapshot.get("version"), "revision": snapshot.get("revision"),
            "audits": snapshot.get("audits", {}), "errors": snapshot.get("errors", []),
        }
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        findings = []
        problems.append(f"Fettle pilot evidence unavailable: {str(exc)[:200]}")
        report["fettlePilot"] = {"schema": SCHEMA, "status": "unavailable"}
    for problem in problems:
        findings.append({"check": "fettle:coverage", "severity": "warning", "message": problem})
    sec = report.setdefault("security", {})
    sec.setdefault("findings", []).extend(findings)
    sec["critical"] = sec.get("critical", 0) + sum(f["severity"] in ("critical", "high") for f in findings)
    sec["warnings"] = sec.get("warnings", 0) + sum(f["severity"] == "warning" for f in findings)
    # Coverage failures are actionable operational alerts too, separate from CVEs.
    sec.setdefault("anomalies", []).extend(problems)
