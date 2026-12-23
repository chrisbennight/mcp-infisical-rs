from __future__ import annotations

import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "prepare_release", Path(__file__).resolve().parents[1] / "prepare_release.py"
)
assert SPEC is not None and SPEC.loader is not None
PREPARE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PREPARE)


class ReleasePreparationTests(unittest.TestCase):
    def test_preparation_does_not_relabel_retained_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / '.release'
            output.mkdir()
            for name in ('dependencies.json', 'qualification.json'):
                (output / name).write_bytes(b'previous attempt evidence')
            before = {path.name: path.read_bytes() for path in output.iterdir()}
            environment = {'GITHUB_REF': 'refs/heads/main', 'GITHUB_SHA': 'a' * 40}
            with patch.object(PREPARE, 'ROOT', root), patch.dict(os.environ, environment), \
                 patch.object(PREPARE, 'git', return_value='a' * 40), \
                 patch('sys.argv', ['prepare_release.py']), \
                 self.assertRaisesRegex(ValueError, 'empty evidence directory'):
                PREPARE.main()
            self.assertEqual({path.name: path.read_bytes() for path in output.iterdir()}, before)

    def test_only_the_checked_out_main_commit_is_accepted(self) -> None:
        for ref, sha in (("refs/tags/v0.1.0", "a" * 40), ("refs/heads/other", "a" * 40), ("refs/heads/main", "b" * 40)):
            with self.subTest(ref=ref, sha=sha), \
                 patch.dict(os.environ, {"GITHUB_REF": ref, "GITHUB_SHA": sha}), \
                 patch.object(PREPARE, "git", return_value="a" * 40), \
                 patch("sys.argv", ["prepare_release.py"]), \
                 self.assertRaisesRegex(ValueError, "run on main|match the event commit"):
                PREPARE.main()

    def test_unknown_or_missing_declared_licenses_block_preparation(self) -> None:
        for license_expression in (None, "LicenseRef-unreviewed"):
            with self.subTest(license=license_expression), self.assertRaises(ValueError):
                PREPARE.dependency_inventory({"packages": [{
                    "name": "example", "version": "1.0.0", "license": license_expression,
                }]}, {"MIT"})

    def test_inventory_excludes_local_paths_and_unrelated_metadata(self) -> None:
        result = PREPARE.dependency_inventory({"packages": [{
            "name": "example", "version": "1.0.0", "license": "MIT",
            "manifest_path": "/private/build/Cargo.toml", "metadata": {"private": "fixture"},
        }]}, {"MIT"})
        self.assertEqual(result, [{"name": "example", "version": "1.0.0", "license": "MIT"}])

    def test_checksums_cover_the_metadata_without_hashing_themselves(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dependencies.json").write_bytes(b"{}")
            (root / "SHA256SUMS").write_text("stale")
            PREPARE.write_checksums(root)
            self.assertEqual((root / "SHA256SUMS").read_text(),
                             f"{hashlib.sha256(b'{}').hexdigest()}  dependencies.json\n")


if __name__ == "__main__":
    unittest.main()
