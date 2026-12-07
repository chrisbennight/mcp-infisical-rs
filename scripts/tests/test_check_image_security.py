"""Image evidence must identify the artifact and include its runtime packages."""

import datetime as dt
import importlib.util
import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
SPEC = importlib.util.spec_from_file_location("check_image_security", SCRIPTS / "check_image_security.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
NOW = dt.datetime(2026, 9, 25, tzinfo=dt.timezone.utc)
IMAGE_ID = "sha256:" + "a" * 64
DIGEST = "sha256:" + "b" * 64


def scanner():
    return {"Version": "0.70.0", "VulnerabilityDB": {
        "Version": 2,
        "UpdatedAt": (NOW - dt.timedelta(hours=2)).isoformat(),
        "DownloadedAt": (NOW - dt.timedelta(hours=1)).isoformat(),
        "NextUpdate": (NOW + dt.timedelta(hours=4)).isoformat(),
    }}


def report():
    return {
        "SchemaVersion": 2, "ArtifactType": "container_image",
        "CreatedAt": (NOW - dt.timedelta(minutes=10)).isoformat(), "Trivy": {"Version": "0.70.0"},
        "Metadata": {"ImageID": IMAGE_ID, "RepoDigests": ["registry.test/image@" + DIGEST]},
        "Results": [
            {"Class": "os-pkgs", "Type": "debian", "Target": "image (debian 12)",
             "Packages": [{"Name": "libc6"}]},
            {"Class": "lang-pkgs", "Type": "rustbinary", "Target": "mcp-infisical-rs",
             "Packages": [{"Name": name} for name in ("infisical-api", "infisical-mcp", "infisical-server")],
             "Vulnerabilities": []},
        ],
    }


class ImageCheckTests(unittest.TestCase):
    def test_validation_preserves_scan_time_and_database_evidence(self):
        original = report()
        metadata = scanner()
        result = MODULE.assess(original, NOW, IMAGE_ID, None, metadata)
        self.assertEqual(result["scannedAt"], original["CreatedAt"])
        self.assertEqual(result["validatedAt"], NOW.isoformat())
        self.assertNotEqual(result["scannedAt"], result["validatedAt"])
        self.assertEqual(result["database"], metadata["VulnerabilityDB"])

    def test_old_future_missing_and_unqualified_scan_times_fail(self):
        for value in ((NOW - dt.timedelta(days=2)).isoformat(),
                      (NOW + dt.timedelta(hours=1)).isoformat(),
                      "2026-09-25T00:00:00", "not-a-time", None):
            with self.subTest(value=value):
                changed = report()
                changed["CreatedAt"] = value
                with self.assertRaises(ValueError):
                    MODULE.assess(changed, NOW, IMAGE_ID, None, scanner())
        changed = report()
        del changed["CreatedAt"]
        with self.assertRaises(KeyError):
            MODULE.assess(changed, NOW, IMAGE_ID, None, scanner())

    def test_stale_due_or_post_scan_database_is_rejected(self):
        cases = [
            ("UpdatedAt", NOW - dt.timedelta(days=3)),
            ("UpdatedAt", NOW + dt.timedelta(hours=1)),
            ("DownloadedAt", NOW + dt.timedelta(hours=1)),
            ("DownloadedAt", NOW - dt.timedelta(days=1)),
            ("NextUpdate", NOW - dt.timedelta(minutes=1)),
        ]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                metadata = scanner()
                metadata["VulnerabilityDB"][field] = value.isoformat()
                with self.assertRaises(ValueError):
                    MODULE.assess(report(), NOW, IMAGE_ID, None, metadata)
        for field in ("UpdatedAt", "DownloadedAt", "NextUpdate", "Version"):
            metadata = scanner()
            del metadata["VulnerabilityDB"][field]
            with self.assertRaises(KeyError):
                MODULE.assess(report(), NOW, IMAGE_ID, None, metadata)
        with self.assertRaises(KeyError):
            MODULE.assess(report(), NOW, IMAGE_ID, None, {"Version": "0.70.0"})

    def test_report_and_database_scanner_versions_must_match_the_pin(self):
        for report_version, metadata_version in (("0.69.0", "0.70.0"),
                                                 ("0.70.0", "0.69.0")):
            changed, metadata = report(), scanner()
            changed["Trivy"]["Version"] = report_version
            metadata["Version"] = metadata_version
            with self.assertRaises(ValueError):
                MODULE.assess(changed, NOW, IMAGE_ID, None, metadata)

    def test_requires_exact_built_or_published_identity(self):
        self.assertEqual(MODULE.assess(report(), NOW, IMAGE_ID, None, scanner())["imageId"], IMAGE_ID)
        self.assertEqual(MODULE.assess(report(), NOW, None, DIGEST, scanner())["publishedDigest"], DIGEST)
        for image_id, digest in ((DIGEST, None), (None, IMAGE_ID), (IMAGE_ID, DIGEST), (None, None), ("tag", None)):
            with self.assertRaises(ValueError):
                MODULE.assess(report(), NOW, image_id, digest, scanner())

    def test_missing_runtime_inventory_fails_even_without_vulnerabilities(self):
        for index in (0, 1):
            changed = report()
            changed["Results"].pop(index)
            with self.assertRaises(ValueError):
                MODULE.assess(changed, NOW, IMAGE_ID, None, scanner())
        changed = report()
        changed["Results"][1]["Packages"].pop()
        with self.assertRaises(ValueError):
            MODULE.assess(changed, NOW, IMAGE_ID, None, scanner())

    def test_findings_of_every_severity_are_reported_without_failing(self):
        changed = report()
        changed["Results"][0]["Vulnerabilities"] = [{
            "VulnerabilityID": "CVE-2026-54321", "PkgName": "libc6",
            "InstalledVersion": "2.41-1", "Severity": "LOW",
        }]
        changed["Results"][1]["Vulnerabilities"] = [{
            "VulnerabilityID": f"CVE-2026-1000{index}", "PkgName": "example",
            "InstalledVersion": "1.0.0", "FixedVersion": "1.0.1", "Severity": severity,
        } for index, severity in enumerate(("UNKNOWN", "MEDIUM", "CRITICAL", "HIGH"))]
        result = MODULE.assess(changed, NOW, IMAGE_ID, None, scanner())
        self.assertNotIn("passed", result)
        self.assertEqual([item["severity"] for item in result["findings"]],
                         ["LOW", "UNKNOWN", "MEDIUM", "CRITICAL", "HIGH"])
        self.assertEqual(result["findings"][0]["type"], "debian")
        self.assertEqual(result["findings"][1]["fixedVersion"], "1.0.1")
        summary = MODULE.markdown(result)
        rows = [line for line in summary.splitlines() if line.startswith("| ") and "CVE-" in line]
        self.assertEqual([row.split(" | ")[0] for row in rows],
                         ["| CRITICAL", "| HIGH", "| MEDIUM", "| LOW", "| UNKNOWN"])
        self.assertIn("| none |", summary)

    def test_unrecognized_severity_is_invalid_evidence(self):
        changed = report()
        changed["Results"][1]["Vulnerabilities"] = [{
            "VulnerabilityID": "CVE-2026-12345", "PkgName": "example",
            "InstalledVersion": "1.0.0", "Severity": "SEVERE",
        }]
        with self.assertRaises(ValueError):
            MODULE.assess(changed, NOW, IMAGE_ID, None, scanner())

    def test_malformed_finding_fields_are_invalid_evidence(self):
        for key, value in (("VulnerabilityID", ["CVE-2026-12345"]), ("PkgName", ""),
                           ("InstalledVersion", ["1.0.0"]), ("InstalledVersion", None)):
            with self.subTest(key=key, value=value):
                changed = report()
                changed["Results"][0]["Vulnerabilities"] = [{
                    "VulnerabilityID": "CVE-2026-12345", "PkgName": "libc6",
                    "InstalledVersion": "2.41-1", "Severity": "LOW", key: value,
                }]
                with self.assertRaises(ValueError):
                    MODULE.assess(changed, NOW, IMAGE_ID, None, scanner())

    def test_clean_scan_summary_says_nothing_was_found(self):
        result = MODULE.assess(report(), NOW, None, DIGEST, scanner())
        self.assertEqual(result["findings"], [])
        summary = MODULE.markdown(result)
        self.assertIn(DIGEST, summary)
        self.assertIn("No vulnerabilities were reported.", summary)

if __name__ == "__main__":
    unittest.main()
