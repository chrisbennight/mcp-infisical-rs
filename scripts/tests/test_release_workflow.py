"""Run the shell steps that move image tags, with stand-ins for the registry and GitHub."""

import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
COMMIT = "a" * 40
DIGEST = "sha256:" + "1" * 64
OTHER = "sha256:" + "2" * 64

# Each file in $STATE/tags holds the digest that tag names.
DOCKER = """#!/bin/sh
case "$1 $2 $3" in
  "buildx imagetools inspect")
    tag="$STATE/tags/${4##*:}"
    if [ -f "$STATE/registry-down" ]; then echo "connection refused" >&2; exit 1; fi
    if [ -f "$STATE/unreadable/${4##*:}" ]; then
      echo "ERROR: $4: not found" >&2; echo "ERROR: connection refused" >&2; exit 1
    fi
    if [ ! -f "$tag" ]; then echo "ERROR: $4: not found" >&2; exit 1; fi
    cat "$tag" ;;
  "buildx imagetools create")
    echo "$*" >> "$STATE/created"
    echo "${7##*@}" > "$STATE/tags/${6##*:}" ;;
esac
"""
GH = """#!/bin/sh
echo "$*" >> "$STATE/verified"
test -f "$STATE/attested"
"""


def step_script(workflow, name):
    text = (ROOT / ".github/workflows" / workflow).read_text()
    step = text.split("      - name: " + name + "\n", 1)[1].split("\n      - ", 1)[0]
    return textwrap.dedent(step.split("        run: |\n", 1)[1])


class WorkflowStepTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        (self.state / "tags").mkdir()
        (self.state / "bin").mkdir()
        (self.state / "unreadable").mkdir()
        for name, source in {"docker": DOCKER, "gh": GH}.items():
            (self.state / "bin" / name).write_text(source)
            (self.state / "bin" / name).chmod(0o755)

    def run_step(self, workflow, name, **environment):
        # The runner uses these options for a step without an explicit shell.
        # An old bash lacks ${VALUE,,}; the repository name here is already lower case.
        script = step_script(workflow, name).replace("${GITHUB_REPOSITORY,,}", "${GITHUB_REPOSITORY}")
        return subprocess.run(
            ["bash", "-e", "-c", script], cwd=self.state, capture_output=True, text=True, check=False,
            env={"PATH": f"{self.state / 'bin'}:{os.environ['PATH']}", "STATE": str(self.state),
                 "GITHUB_REPOSITORY": "chrisbennight/mcp-infisical-rs", "GITHUB_SHA": COMMIT, "GITHUB_REF_NAME": "v1.2.3",
                 "GITHUB_ACTOR": "synthetic", "GHCR_TOKEN": "synthetic", **environment})

    def created(self):
        log = self.state / "created"
        return log.read_text().splitlines() if log.exists() else []

    def release(self, *, attested=True, image=DIGEST, version=None):
        if attested:
            (self.state / "attested").touch()
        for tag, digest in {"sha-" + COMMIT: image, "v1.2.3": version}.items():
            if digest:
                (self.state / "tags" / tag).write_text(digest)
        return self.run_step("release.yml", "Add the version to the published image")

    def test_a_version_names_the_image_main_published(self):
        for version in (None, DIGEST):
            with self.subTest(version=version):
                result = self.release(version=version)
                self.assertEqual(result.returncode, 0, result.stderr)
                image = "ghcr.io/chrisbennight/mcp-infisical-rs"
                self.assertEqual(self.created().pop(),
                                 f"buildx imagetools create --prefer-index=false --tag {image}:v1.2.3 {image}@{DIGEST}")

    def test_a_version_needs_an_image_main_attested(self):
        self.assertNotEqual(self.release(attested=False).returncode, 0)
        self.assertEqual(self.created(), [])
        self.assertIn(f"@{DIGEST} --repo chrisbennight/mcp-infisical-rs --source-ref refs/heads/main "
                      f"--source-digest {COMMIT}", (self.state / "verified").read_text())

    def test_a_version_needs_a_published_image(self):
        self.assertNotEqual(self.release(image=None).returncode, 0)
        self.assertEqual(self.created(), [])

    def test_a_version_is_not_written_when_the_lookup_is_uncertain(self):
        (self.state / "unreadable/v1.2.3").touch()
        self.assertNotEqual(self.release().returncode, 0)
        self.assertEqual(self.created(), [])

    def test_a_version_never_moves_to_another_image(self):
        self.assertNotEqual(self.release(version=OTHER).returncode, 0)
        self.assertEqual(self.created(), [])

    def test_a_commit_never_gets_a_second_image(self):
        tag = "sha-" + COMMIT
        environment = {"IMAGE": "ghcr.io/chrisbennight/mcp-infisical-rs", "IMAGE_DIGEST": DIGEST,
                       "SCANNED": str(int(time.time()))}
        step = "Promote qualified image without rebuilding"
        (self.state / "unreadable" / tag).touch()
        self.assertNotEqual(self.run_step("publish.yml", step, **environment).returncode, 0)
        (self.state / "unreadable" / tag).unlink()
        for existing, succeeds in ((OTHER, False), (DIGEST, True)):
            with self.subTest(existing=existing):
                (self.state / "tags" / tag).write_text(existing)
                self.assertEqual(self.run_step("publish.yml", step, **environment).returncode == 0, succeeds)
                self.assertEqual(self.created(), [])
        (self.state / "tags" / tag).unlink()
        old = environment | {"SCANNED": str(int(time.time()) - 90000)}
        self.assertNotEqual(self.run_step("publish.yml", step, **old).returncode, 0)
        self.assertEqual(self.created(), [])
        self.assertEqual(self.run_step("publish.yml", step, **environment).returncode, 0)
        self.assertEqual((self.state / "tags" / tag).read_text().strip(), DIGEST)

    def test_a_release_tag_is_the_stable_workspace_version(self):
        for tag, version, valid in (("v1.2.3", "1.2.3", True), ("v1.2.3", "1.2.4", False),
                                    ("v1.2.3-rc.1", "1.2.3-rc.1", False), ("v01.2.3", "01.2.3", False)):
            with self.subTest(tag=tag, version=version):
                (self.state / "Cargo.toml").write_text(f'[workspace.package]\nversion = "{version}"\n')
                result = self.run_step("release.yml", "Validate release tag", GITHUB_REF_NAME=tag)
                self.assertEqual(result.returncode == 0, valid)


if __name__ == "__main__":
    unittest.main()
