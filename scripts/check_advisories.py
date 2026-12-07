#!/usr/bin/env python3
"""Check that a RustSec report is complete and current, then report its findings.

Findings do not fail this check. People decide what to do about each finding on
the pull request or in an issue; the repository keeps no waiver files. The check
fails only when the evidence itself is missing, stale, filtered, or inconsistent.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

MAX_DATABASE_AGE = dt.timedelta(days=14)


def assess(report: dict, now: dt.datetime) -> dict:
    """Reject incomplete reports or scanner-side filtering; list every finding."""
    database = report["database"]
    revision = database["last-commit"]
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("report must record the advisory database commit")
    updated = dt.datetime.fromisoformat(database["last-updated"])
    if updated.tzinfo is None or not -dt.timedelta(days=1) <= now - updated <= MAX_DATABASE_AGE:
        raise ValueError("advisory database must be current within 14 days")
    if not isinstance(database["advisory-count"], int) or database["advisory-count"] <= 0:
        raise ValueError("advisory database must not be empty")
    settings = report["settings"]
    if any(settings[key] != [] for key in ("ignore", "target_arch", "target_os")):
        raise ValueError("scanner must not ignore advisories or filter platforms")
    if settings["severity"] is not None:
        raise ValueError("scanner must report all advisory severities")
    if set(settings["informational_warnings"]) != {"notice", "unmaintained", "unsound"}:
        raise ValueError("scanner must retain informational warnings")
    vulnerabilities = report["vulnerabilities"]
    findings = vulnerabilities["list"]
    if not isinstance(findings, list) or vulnerabilities["count"] != len(findings):
        raise ValueError("incomplete vulnerability report")
    if vulnerabilities["found"] is not bool(findings):
        raise ValueError("inconsistent vulnerability report")
    for finding in findings:
        if any(not isinstance(value, str) or not value.strip() for value in (
                finding["advisory"]["id"], finding["package"]["name"], finding["package"]["version"])):
            raise ValueError("every finding must name its advisory, package, and version as text")
    warnings = report["warnings"]
    if not isinstance(warnings, dict) or any(not isinstance(v, list) for v in warnings.values()):
        raise ValueError("incomplete informational warning report")
    return {
        "database": database,
        "scannedAt": now.isoformat(),
        "findings": [{
            "advisory": finding["advisory"]["id"],
            "title": finding["advisory"].get("title"),
            "package": finding["package"]["name"],
            "version": finding["package"]["version"],
            "source": finding["package"].get("source"),
        } for finding in findings],
        "informationalWarnings": warnings,
        "policy": "Findings are reported for people to decide on the pull request or in an issue; "
                  "they do not fail this check.",
        "yankedPackageCheck": "Not included; this check reports RustSec advisories.",
    }


def markdown(result: dict) -> str:
    """Render findings for the GitHub job summary."""
    lines = ["## Dependency advisory findings", "",
             f"Advisory database commit `{result['database']['last-commit']}`.", ""]
    if result["findings"]:
        lines += ["| Advisory | Package | Version |", "| --- | --- | --- |"]
        lines += [f"| {item['advisory']} | `{item['package']}` | `{item['version']}` |"
                  for item in result["findings"]]
    else:
        lines.append("No vulnerability advisories were reported.")
    warning_count = sum(len(items) for items in result["informationalWarnings"].values())
    lines += ["", f"Informational warnings: {warning_count} (full list in the retained report).",
              "", "Findings do not fail this check. Decide on them in the pull request or an issue.", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--summary", type=Path, help="append a Markdown summary to this file")
    args = parser.parse_args()
    try:
        result = assess(json.loads(args.report.read_text()), dt.datetime.now(dt.timezone.utc))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"advisory check: invalid evidence: {error}", file=sys.stderr)
        return 2
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    for finding in result["findings"]:
        print(f"finding: {finding['advisory']} {finding['package']} {finding['version']}")
    print(f"advisory findings: {len(result['findings'])}")
    print(f"advisory database: {result['database']['last-commit']}")
    if args.summary:
        with args.summary.open("a") as summary:
            summary.write(markdown(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
