"""The advisory check validates evidence and reports findings without blocking on them."""

import datetime as dt
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SPEC = importlib.util.spec_from_file_location("check_advisories", Path(__file__).resolve().parents[1] / "check_advisories.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
MODULE_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
NOW = dt.datetime(2026, 9, 25, tzinfo=dt.timezone.utc)


def report():
    return {
        "database": {"last-commit": "a" * 40, "last-updated": NOW.isoformat(), "advisory-count": 1},
        "settings": {"ignore": [], "target_arch": [], "target_os": [], "severity": None,
                     "informational_warnings": ["unmaintained", "unsound", "notice"]},
        "vulnerabilities": {"found": True, "count": 1, "list": [{
            "advisory": {"id": "RUSTSEC-2026-0001"},
            "package": {"name": "example", "version": "1.2.3", "source": MODULE_REGISTRY},
        }]},
        "warnings": {},
    }


class AdvisoryCheckTests(unittest.TestCase):
    def test_findings_are_reported_and_do_not_fail(self):
        result = MODULE.assess(report(), NOW)
        self.assertEqual(result["findings"], [{
            "advisory": "RUSTSEC-2026-0001", "title": None, "package": "example",
            "version": "1.2.3", "source": MODULE_REGISTRY,
        }])
        self.assertNotIn("passed", result)
        summary = MODULE.markdown(result)
        self.assertIn("| RUSTSEC-2026-0001 | `example` | `1.2.3` |", summary)

    def test_stale_unidentified_empty_and_future_database_fail(self):
        for field, value in (("last-commit", None), ("last-commit", "abc"), ("advisory-count", 0),
                             ("last-updated", "2026-09-01T00:00:00Z"),
                             ("last-updated", "2026-09-28T00:00:00Z"),
                             ("last-updated", "2026-09-25T00:00:00")):
            changed = report()
            changed["database"][field] = value
            with self.assertRaises(ValueError):
                MODULE.assess(changed, NOW)

    def test_scanner_filters_and_inconsistent_report_fail(self):
        for field, value in (("ignore", ["RUSTSEC-2026-0001"]), ("target_os", ["linux"]),
                             ("target_arch", ["x86_64"]), ("severity", "high"),
                             ("informational_warnings", [])):
            changed = report()
            changed["settings"][field] = value
            with self.assertRaises(ValueError):
                MODULE.assess(changed, NOW)
        for field, value in (("count", 0), ("found", False)):
            changed = report()
            changed["vulnerabilities"][field] = value
            with self.assertRaises(ValueError):
                MODULE.assess(changed, NOW)

    def test_malformed_finding_fields_are_invalid_evidence(self):
        for path, value in ((("advisory", "id"), ["RUSTSEC-2026-0001"]), (("package", "name"), ""),
                            (("package", "version"), ["1.2.3"]), (("package", "version"), None)):
            with self.subTest(path=path, value=value):
                changed = report()
                changed["vulnerabilities"]["list"][0][path[0]][path[1]] = value
                with self.assertRaises(ValueError):
                    MODULE.assess(changed, NOW)

    def test_clean_report_has_no_findings_and_informational_warnings_are_retained(self):
        changed = report()
        changed["vulnerabilities"] = {"found": False, "count": 0, "list": []}
        changed["warnings"] = {"unmaintained": [{"package": {"name": "example"}}]}
        result = MODULE.assess(changed, NOW)
        self.assertEqual(result["findings"], [])
        self.assertIn("No vulnerability advisories were reported.", MODULE.markdown(result))
        self.assertEqual(result["informationalWarnings"], changed["warnings"])

    def test_command_exits_zero_with_findings_and_appends_job_summary(self):
        fresh = report()
        fresh["database"]["last-updated"] = dt.datetime.now(dt.timezone.utc).isoformat()
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "audit.json").write_text(json.dumps(fresh))
            (folder / "summary.md").write_text("earlier step\n")
            argv = ["check_advisories.py", str(folder / "audit.json"), "--output", str(folder / "out.json"),
                    "--summary", str(folder / "summary.md")]
            with mock.patch("sys.argv", argv), mock.patch("sys.stdout"):
                self.assertEqual(MODULE.main(), 0)
            self.assertEqual(len(json.loads((folder / "out.json").read_text())["findings"]), 1)
            summary = (folder / "summary.md").read_text()
            self.assertTrue(summary.startswith("earlier step\n"))
            self.assertIn("RUSTSEC-2026-0001", summary)
            stale = report()
            (folder / "audit.json").write_text(json.dumps(stale))
            with mock.patch("sys.argv", argv), mock.patch("sys.stderr"):
                self.assertEqual(MODULE.main(), 2)


if __name__ == "__main__":
    unittest.main()
