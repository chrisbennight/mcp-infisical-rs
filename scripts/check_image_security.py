#!/usr/bin/env python3
"""Check that an image scan is current and matches the exact image, then report its findings.

Findings do not fail this check. People decide what to do about each finding on
the pull request or in an issue; the repository keeps no waiver files. The check
fails only when the evidence is missing, stale, inconsistent, or for another image.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

MAX_SCAN_AGE = dt.timedelta(hours=24)
MAX_DATABASE_AGE = dt.timedelta(hours=48)
CLOCK_SKEW = dt.timedelta(minutes=5)
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def timestamp(value: object) -> dt.datetime:
    if not isinstance(value, str):
        raise ValueError("scan timestamps must be timezone-aware strings")
    parsed = dt.datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("scan timestamps must include a timezone")
    return parsed


def assess(report: dict, now: dt.datetime, image_id: str | None, digest: str | None,
           scanner: dict) -> dict:
    identity = image_id or digest
    if bool(image_id) == bool(digest) or not re.fullmatch(r"sha256:[0-9a-f]{64}", identity or ""):
        raise ValueError("one exact image ID or published digest is required")
    if report["SchemaVersion"] != 2 or report["ArtifactType"] != "container_image":
        raise ValueError("expected a Trivy container image report")
    scanned = timestamp(report["CreatedAt"])
    if not -CLOCK_SKEW <= now - scanned <= MAX_SCAN_AGE:
        raise ValueError("image scan must be current within 24 hours")
    if scanner["Version"] != "0.70.0" or report["Trivy"]["Version"] != scanner["Version"]:
        raise ValueError("report and database metadata must use the pinned Trivy version")
    database = scanner["VulnerabilityDB"]
    if database["Version"] != 2:
        raise ValueError("unsupported vulnerability database schema")
    updated = timestamp(database["UpdatedAt"])
    downloaded = timestamp(database["DownloadedAt"])
    next_update = timestamp(database["NextUpdate"])
    if not -CLOCK_SKEW <= now - updated <= MAX_DATABASE_AGE:
        raise ValueError("image vulnerability database must be current within 48 hours")
    if updated > downloaded + CLOCK_SKEW or downloaded > scanned + CLOCK_SKEW:
        raise ValueError("database metadata must precede the recorded scan")
    if next_update <= updated or next_update < max(now, scanned):
        raise ValueError("vulnerability database update is due; scan again with a current database")
    metadata = report["Metadata"]
    if image_id and metadata["ImageID"] != image_id:
        raise ValueError("scan does not match the built image ID")
    if digest and not any(value.endswith("@" + digest) for value in metadata["RepoDigests"]):
        raise ValueError("scan does not match the published image digest")
    results = report["Results"]
    if not isinstance(results, list) or not any(item["Class"] == "os-pkgs" and item.get("Packages") for item in results):
        raise ValueError("scan must retain the runtime OS package inventory")
    rust_results = [item for item in results if item["Type"] == "rustbinary"]
    rust_packages = {package["Name"] for item in rust_results for package in item.get("Packages", [])}
    if not {"infisical-server", "infisical-api", "infisical-mcp"} <= rust_packages:
        raise ValueError("scan must include the auditable service binary and its Rust dependencies")
    findings = []
    for item in results:
        for finding in item.get("Vulnerabilities") or []:
            severity = finding["Severity"]
            if severity not in SEVERITIES:
                raise ValueError("unrecognized vulnerability severity")
            if any(not isinstance(finding[key], str) or not finding[key].strip()
                   for key in ("VulnerabilityID", "PkgName", "InstalledVersion")):
                raise ValueError("every finding must name its advisory, package, and version as text")
            findings.append({
                "advisory": finding["VulnerabilityID"], "package": finding["PkgName"],
                "version": finding["InstalledVersion"], "fixedVersion": finding.get("FixedVersion"),
                "severity": severity, "target": item["Target"], "type": item["Type"],
            })
    return {
        "imageId": metadata["ImageID"], "publishedDigest": digest,
        "scannedAt": scanned.isoformat(), "validatedAt": now.isoformat(),
        "scannerVersion": scanner["Version"],
        "database": {key: database[key] for key in ("Version", "UpdatedAt", "DownloadedAt", "NextUpdate")},
        "findings": findings,
        "policy": "Findings of every severity are reported for people to decide on the pull request "
                  "or in an issue; they do not fail this check.",
    }


def markdown(result: dict) -> str:
    """Render findings for the GitHub job summary, most severe first."""
    identity = result["publishedDigest"] or result["imageId"]
    lines = ["## Image scan findings", "", f"Image `{identity}`, scanned {result['scannedAt']}.", ""]
    findings = sorted(result["findings"], key=lambda item: (SEVERITIES.index(item["severity"]),
                                                            item["package"], item["advisory"]))
    if findings:
        lines += ["| Severity | Advisory | Package | Installed | Fixed | Target |",
                  "| --- | --- | --- | --- | --- | --- |"]
        lines += [f"| {item['severity']} | {item['advisory']} | `{item['package']}` | "
                  f"`{item['version']}` | {item['fixedVersion'] or 'none'} | {item['target']} |"
                  for item in findings]
    else:
        lines.append("No vulnerabilities were reported.")
    lines += ["", "Findings do not fail this check. Decide on them in the pull request or an issue.", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--scanner-metadata", type=Path, required=True)
    identity = parser.add_mutually_exclusive_group(required=True)
    identity.add_argument("--image-id")
    identity.add_argument("--digest")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--summary", type=Path, help="append a Markdown summary to this file")
    args = parser.parse_args()
    try:
        result = assess(json.loads(args.report.read_text()), dt.datetime.now(dt.timezone.utc),
                        args.image_id, args.digest, json.loads(args.scanner_metadata.read_text()))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"image check: invalid evidence: {error}", file=sys.stderr)
        return 2
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    for finding in result["findings"]:
        print(f"finding: {finding['severity']} {finding['advisory']} {finding['package']} {finding['version']}")
    print(f"image findings: {len(result['findings'])}")
    if args.summary:
        with args.summary.open("a") as summary:
            summary.write(markdown(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
