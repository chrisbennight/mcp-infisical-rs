# Dependency and image security evidence

Scans report findings. Decisions about findings are made by people on the pull
request or in an issue; the repository keeps no waiver files. A finding does not
fail CI. The checks fail only when the scan evidence itself is missing, stale,
filtered, inconsistent, or for a different image.

When the dependency graph or the advisory check changes, CI checks the complete
lockfile against a freshly fetched RustSec database. Manual validation and
publication from main select all checks. Ordinary documentation edits check links without
compiling Rust; compiled catalog validation runs separately for catalog inputs.
Runtime and image packaging changes select the native image qualification and
scan. Missing Git history fails selection. Existing check names remain required
even when their costly steps are skipped.

The advisory check
retains the unfiltered report, the database commit and update time, scanner
version, and a list of every reported vulnerability. It prints each finding in
the job log and adds a findings table to the GitHub job summary. A missing
database revision, database older than 14 days, scanner error, or filtered
report fails the check. The check covers all advisory severities and platforms,
including development dependencies. Informational warnings remain in the report
for review. Registry yanking is a separate signal and is not checked here.

The container build uses checksum-pinned `cargo-auditable` to embed its Rust
dependency inventory. Trivy scans both that inventory and runtime OS packages;
the evidence validator fails if either inventory is absent. CI converts the
same complete scan into a CycloneDX runtime SBOM. This does not rely on scanning
the source lockfile as a substitute for inspecting the executable.

The image report must be at most 24 hours old. The check also requires database
metadata from the same explicit scanner cache: its update must be within 48
hours, precede the scan, and not have reached its next scheduled update. Missing,
future, stale, or inconsistent timestamps fail validation. Both report and metadata
must identify the pinned scanner version. Evidence preserves the actual scan time
separately from validation time and retains the database timestamps; revalidating
an old report cannot make it a fresh scan.

Image findings of every severity, including unfixed ones, are listed in the job
log, the job summary, and the retained evidence. A passing check means the
evidence is complete and current; it does not mean the image has no
vulnerabilities.

## Artifact identity and retention

The final image uses a digest-pinned `base-nossl-debian13` runtime with CA
certificates and a non-root user. It copies the required GCC support library,
package records, and copyright notices from a separately pinned official
Distroless image. The application uses Rustls; unused OpenSSL libraries are
excluded after the image scan identified CVE-2026-84782 in the previous base.
Native health checks, hardened image smoke tests, complete runtime inventory,
and fresh vulnerability evidence remain publication requirements.

The runtime follows the [maintained Distroless image family](https://github.com/GoogleContainerTools/distroless#what-images-are-available).
Timezone data and CA certificates come from that pinned base rather than a
separate package overlay. The Rust build stage remains independently pinned;
runtime compatibility is established by the native image qualification checks.

The pull-request scan must match the smoke image's immutable local image ID.
Publication from `main` first builds a uniquely tagged candidate with build
provenance, then scans its registry digest. After the image evidence check
passes, the workflow signs the image attestation and uploads the metadata. Last,
it assigns the commit tag to that same digest, without rebuilding, and verifies
the tag. If a run fails, a candidate image can exist, even a signed one. It is a
release only if the commit tag names it, so check that tag before retrying.

The `security-evidence-*` Actions artifact contains the lockfile scan, advisory
findings, image scan, image findings, scanner versions, and runtime SBOM.
The `release-metadata-*` artifact contains the release image evidence alongside
source, license, digest, and checksum records. Both are retained for 90 days,
including available evidence on failure. Archive successful release evidence
with release notes before Actions retention expires. See [Releases](releases.md).

The validation job's smoke image and the publication job's candidate remain
separate builds. The candidate's security evidence identifies the actual
published digest; it does not claim that the two builds are byte-for-byte equal.

## Tools and reproduction

The workflow pins the cargo-audit release archive by SHA-256, the Trivy action
by its full commit with an explicit scanner version, and the cargo-auditable
archive by Docker's checksum enforcement. The official tools and formats are
documented by [RustSec](https://github.com/rustsec/rustsec),
[cargo-auditable](https://github.com/rust-secure-code/cargo-auditable), and
[Trivy's Rust coverage](https://trivy.dev/docs/latest/guide/coverage/language/rust/).

With the workflow's verified scanner installed, retain the raw JSON before
checking it. A cargo-audit exit of 1 reports findings; other nonzero exits are
scanner failures. The checker validates the JSON and lists the findings:

```sh
mkdir -p .security
cargo audit --json --no-yanked > .security/cargo-audit.json
python3 scripts/check_advisories.py .security/cargo-audit.json \
  --output .security/advisory-findings.json
```

Do not use `--ignore`, platform/severity filters, or `--no-fetch` for this
evidence. The pinned scanner omits database commit metadata on its no-fetch
path, which the validator correctly rejects.
