from __future__ import annotations

import hashlib
import importlib.util
import json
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
    def test_build_attempts_have_distinct_explicit_identity(self) -> None:
        first = PREPARE.build_identity({"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1"})
        second = PREPARE.build_identity({"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2"})
        self.assertEqual(first, {"run_id": 123, "run_attempt": 1})
        self.assertNotEqual(first, second)
        for value in ("", "0", "-1", "1;invalid"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                PREPARE.build_identity({"GITHUB_RUN_ID": value, "GITHUB_RUN_ATTEMPT": "1"})

    def test_digest_recording_refuses_metadata_from_a_previous_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / '.release'
            output.mkdir()
            (output / 'source.json').write_text(json.dumps({
                'repository': 'https://github.com/chrisbennight/mcp-infisical-rs',
                'commit': 'a' * 40, 'platform': 'linux/amd64',
                'run_id': 123, 'run_attempt': 1,
            }))
            environment = {'GITHUB_REF': 'refs/heads/main', 'GITHUB_SHA': 'a' * 40,
                           'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '2',
                           'IMAGE_DIGEST': 'sha256:' + 'b' * 64}
            with patch.object(PREPARE, 'ROOT', root), patch.dict(os.environ, environment), \
                 patch.object(PREPARE, 'git', return_value='a' * 40), \
                 patch('sys.argv', ['prepare_release.py', '--record-digest']), \
                 self.assertRaisesRegex(ValueError, 'current build attempt'):
                PREPARE.main()
            self.assertFalse((output / 'image-digest.txt').exists())

    def test_preparation_does_not_relabel_retained_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / '.release'
            output.mkdir()
            for name in ('source.json', 'image-digest.txt', 'qualification.json'):
                (output / name).write_bytes(b'previous attempt evidence')
            before = {path.name: path.read_bytes() for path in output.iterdir()}
            environment = {'GITHUB_REF': 'refs/heads/main', 'GITHUB_SHA': 'a' * 40,
                           'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '2'}
            with patch.object(PREPARE, 'ROOT', root), patch.dict(os.environ, environment), \
                 patch.object(PREPARE, 'git', return_value='a' * 40), \
                 patch('sys.argv', ['prepare_release.py']), \
                 self.assertRaisesRegex(ValueError, 'empty evidence directory'):
                PREPARE.main()
            self.assertEqual({path.name: path.read_bytes() for path in output.iterdir()}, before)

    def test_only_the_checked_out_main_commit_is_accepted(self) -> None:
        for ref, sha in (("refs/tags/v0.1.0", "a" * 40), ("refs/heads/other", "a" * 40), ("refs/heads/main", "b" * 40)):
            with self.subTest(ref=ref, sha=sha), \
                 patch.dict(os.environ, {"GITHUB_REF": ref, "GITHUB_SHA": sha,
                                         "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1"}), \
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
            (root / "source.json").write_bytes(b"{}")
            (root / "SHA256SUMS").write_text("stale")
            PREPARE.write_checksums(root)
            self.assertEqual((root / "SHA256SUMS").read_text(),
                             f"{hashlib.sha256(b'{}').hexdigest()}  source.json\n")


if __name__ == "__main__":
    unittest.main()
