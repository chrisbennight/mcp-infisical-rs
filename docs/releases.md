# Releases

Each merge to `main` that changes the image publishes a Linux/amd64 OCI image to
`ghcr.io/chrisbennight/mcp-infisical-rs`, with a checksummed, attested Linux x86_64
native archive in the run's release metadata artifact. It does not deploy a service
or update a rolling `latest` tag. Other platforms have not been qualified.

The v0.3.2 source fixes `identities.list`, which failed for any organization
that has an identity created inside a project. Infisical counts those identities
in its reported total but leaves them out of the list, so the result now reports
the difference as `unlistedCount` instead of rejecting the response. The schema
revision changes to `2026-12-19.1`, so regenerate host-client bindings with this
release. Tool names and classifications are unchanged. This release keeps the
identity audience setting, dot-free tool names, HTTP human approval, and input
validation from earlier releases; see [Gateway rollout](gateway-rollout.md).

## Compiler and client qualification

The digest-pinned Rust 1.100.1 builder supplies the bootstrap toolchain and Debian
12 libraries. After copying the source, rustup uses the compiler selected by
`rust-toolchain.toml` (currently 1.100.1). The build asserts that exact
effective version and records `rustc --version --verbose` in the runtime image.
The workspace's Rust 1.96 declaration is a minimum-version declaration, not a
claim that this workflow tests that older compiler. Dependency changes still
require validation with the selected compiler.

CI and publication extract the exact executable from their built image and run
the repository's isolated stdio and Streamable HTTP client fixtures against it.
These exercise initialization, discovery, argument schemas, malformed calls,
metadata reads, delivery capability reporting, and refusal of unavailable file
delivery. They use local fakes, never a real Infisical service. The resulting
record includes the immutable image ID, compiler, runner kernel and libc, and
test exit status. No named desktop application is qualified by these fixtures.

| Artifact or client | Qualification boundary |
|---|---|
| Linux/amd64 OCI image | Debian 13 runtime, hardened container smoke test, exact executable protocol tests |
| Linux x86_64 native archive | Same dynamically linked executable, tested on the recorded Linux runner; requires compatible glibc and runtime libraries |
| Repository stdio JSON-RPC and reqwest HTTP fixtures | MCP 2025-11-25, isolated initialization, discovery, schemas, reads, and delivery checks |
| macOS, Windows, ARM64, named desktop clients | Not qualified or advertised as supported |

Download the `release-metadata-*` Actions artifact of the released commit's
publish run to obtain the native archive, checksums, compiler record, and
qualification evidence. Verify the checksums and GitHub attestation before extracting the archive:

```sh
gh attestation verify mcp-infisical-rs-linux-x86_64.tar.gz \
  --repo chrisbennight/mcp-infisical-rs
```

Native archives share the metadata artifact's 90-day retention. Archive them
with release notes for longer distribution. Source builds remain available.

## Before the first public release

The [forge evidence snapshot](release-controls.json) records the observed
settings on 25 September 2026: public repository, strict current-head `test` and
`pr-review/gate` checks with administrator enforcement, protected version tags
without bypass actors, and enabled private vulnerability reporting.
This dated observation is not continuous verification. Package visibility was not verified: the connected service lacks the user credential required by
the Packages API. Check package visibility before announcing a release; the
repository's public visibility does not prove the package is public.

The maintainer must verify repository and version-tag protection, private
vulnerability reporting, and the reviewed publication candidate. Main must
require the current-head `test` and `pr-review/gate` checks. Protect version tags
against deletion and replacement. Repository visibility and package visibility
are separate settings; verify both deliberately.

## Publish an image

The [publish workflow](../.github/workflows/publish.yml) runs for every merge to
`main` that changes what goes into the image. To retry a failed
publication, re-run its failed jobs; that publishes the same commit. A manual run
on `main` publishes the newest commit instead. A commit that already has its
`sha-` tag keeps its image: a repeated run then builds nothing and succeeds.
Re-running only failed jobs fails if another run has published the commit in the
meantime; the published image stays.

1. It reruns the validation workflow, then checks that it is publishing the
   checked-out main commit and that the declared dependency licenses are reviewed.
2. It builds the validated Dockerfile for Linux/amd64 under a unique candidate
   tag with build provenance, scans that candidate by digest, and produces a
   runtime SBOM. It then qualifies the exact executable and prepares the native
   archive.
3. After those checks pass, it attaches a GitHub-signed image attestation and
   uploads the metadata. Last, it assigns `sha-` plus the full commit to that same
   digest without rebuilding and verifies the tag. The registry digest identifies the immutable artifact; tags are
   convenient references, not an immutability guarantee.

## Publish a version

1. Update the workspace version and lockfile through a reviewed PR. Run the
   [contributor checks](../CONTRIBUTING.md), including the container smoke test
   in CI, and merge after both required checks succeed. Wait for the publish run
   of that merge to succeed.
2. Create a new `vMAJOR.MINOR.PATCH` tag on that main commit. The tag must match
   the workspace version. Pre-release suffixes are not supported by this
   workflow. Never move an existing release tag.
3. The [release workflow](../.github/workflows/release.yml) adds the version to
   the image already published for that commit. It does not build. It fails unless
   `main` has published and attested the image.
4. Review the publish run, its image attestation, and the `release-metadata-*`
   artifact before announcing availability. Archive that metadata with the
   release notes before its 90-day Actions retention expires.

The publication job has repository-read, package-write, OIDC, and attestation
permissions. It uses GitHub's job token, with no external secret provider or
deployment webhook. Actions are pinned to full commits. The Dockerfile retains
locked Cargo builds and digest-pinned non-root runtime bases. The validation
job smoke-tests a build of that recipe; the publication job rebuilds it, tests
that candidate's exact executable, and promotes the qualified digest. It does
not claim byte-for-byte reproducibility with the earlier smoke image.

## Integrity and dependencies

Release metadata contains the declared dependency licenses, runtime SBOM, image
vulnerability scan and findings, scanner version, the native archive with its
qualification evidence, and the project and upstream-documentation notices. On
successful publication, `SHA256SUMS` covers those files. They contain no
deployment settings or credentials.

The image itself identifies its source: the `sha-` tag and the
`org.opencontainers.image.revision` label name the full commit. The artifact name
includes the commit, the run and the attempt, so a failed attempt's evidence
remains separate from a later rerun. Use the evidence whose `publishedDigest` in
`image-findings.json` equals the digest of the commit's `sha-` tag; another
attempt or run can have tested an image that was never released.

Initial preparation requires an empty evidence directory and preserves existing
files on refusal. Retain a previous attempt's evidence separately before starting
a new preparation; rerunning preparation cannot relabel old qualification files.
See [Security evidence](security-evidence.md) for how scan findings are reported and decided.
Verify the checksums after extraction:

```sh
sha256sum --check SHA256SUMS
```

Verify the signed image attestation with GitHub's CLI. The first command shows the
digest of the published commit's image; use it in the second:

```sh
docker buildx imagetools inspect ghcr.io/chrisbennight/mcp-infisical-rs:sha-FULL_COMMIT
gh attestation verify oci://ghcr.io/chrisbennight/mcp-infisical-rs@sha256:YOUR_DIGEST \
  --repo chrisbennight/mcp-infisical-rs
```

See GitHub's [attestation verification documentation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds).
Attestations establish origin; they do not certify that software is free of
vulnerabilities.

The license check compares Cargo's declared expressions with an explicitly
reviewed list. Missing or new expressions stop publication for review. The
license inventory includes locked development and platform-specific dependencies;
the runtime SBOM and vulnerability report are separate artifacts. None proves
that every dependency's source notice has been audited. Preserve applicable dependency notices when
redistributing binaries. Do not regenerate the expression list blindly to make
a failing check pass. The bundled endpoint documentation's pinned upstream
notice is in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## Recovery

If attestation or metadata upload fails, the candidate image may exist but the
commit's `sha-` tag does not move. Inspect the run and registry state before retrying; a failed run
does not prove publication was rolled back. Do not announce an unverified
artifact. Roll deployments back by selecting a previously verified digest in
your own deployment configuration. This repository does not operate deployments.
