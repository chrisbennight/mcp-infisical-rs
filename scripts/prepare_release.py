#!/usr/bin/env python3
"""Validate the main commit being published and collect its release metadata."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def dependency_inventory(metadata: dict, allowed: set[str]) -> list[dict]:
    packages = []
    for package in metadata["packages"]:
        license_expression = package.get("license")
        if license_expression not in allowed:
            raise ValueError(
                f"review the declared license for {package['name']} {package['version']}"
            )
        packages.append({
            "name": package["name"],
            "version": package["version"],
            "license": license_expression,
        })
    return sorted(packages, key=lambda package: (package["name"], package["version"]))


def write_checksums(output: Path) -> None:
    lines = [
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
        for path in sorted(output.iterdir())
        if path.is_file() and path.name != "SHA256SUMS"
    ]
    (output / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checksums", action="store_true",
                        help="write the checksums of the collected metadata")
    args = parser.parse_args()
    if os.environ.get("GITHUB_REF") != "refs/heads/main":
        raise ValueError("publication requires a run on main")
    commit = git("rev-parse", "HEAD")
    if commit != os.environ.get("GITHUB_SHA"):
        raise ValueError("checkout must match the event commit")
    output = ROOT / ".release"
    if not args.checksums and output.exists() and any(output.iterdir()):
        raise ValueError("release preparation requires an empty evidence directory")
    output.mkdir(exist_ok=True)
    if not args.checksums:
        metadata = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--locked", "--format-version", "1"],
            cwd=ROOT, text=True,
        ))
        allowed = set(json.loads((ROOT / "scripts/release-license-expressions.json").read_text()))
        inventory = dependency_inventory(metadata, allowed)
        (output / "dependencies.json").write_text(json.dumps(inventory, indent=2) + "\n")
        for filename in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
            (output / filename).write_bytes((ROOT / filename).read_bytes())
    write_checksums(output)


if __name__ == "__main__":
    main()
