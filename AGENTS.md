# Repository instructions

This repository owns the Rust implementation and container image for the
Infisical MCP server. Deployment configuration belongs in the operator’s own deployment repository.

## Architecture boundaries

- `infisical-api` is the only crate that talks to the Infisical REST API.
- `infisical-mcp` owns MCP schemas, tool dispatch, and tool metadata.
- `infisical-server` owns configuration, authentication middleware, HTTP
  transport, health checks, and process lifecycle.
- Infisical enforces its own license and plan limits. Do not probe licenses or
  restrict operations or fields based on the edition of a deployment.
- Do not expose an arbitrary HTTP request tool. Every operation must have a
  typed input, typed output, explicit validation, and a gateway risk class.
- Secret-bearing values must use a type whose `Debug` and `Display`
  implementations redact the value. Never log request or response bodies.
- Mutations must validate all preconditions before their first upstream call.
  Never automatically replay a mutation after an authentication or transport
  failure.

## MCP contract

- Implement MCP Streamable HTTP at `/mcp` with protocol version `2025-11-25`.
- Derive JSON schemas from the Rust types that handlers actually consume and
  return. Return `structuredContent` plus the JSON text compatibility form.
- Give every field a useful description and constraint. Errors must explain
  how the caller can correct the request without disclosing secret material.
- Treat tool annotations and confirmation fields as hints and intent safeguards,
  not authorization. Infisical enforces the configured machine identity's authority;
  an optional upstream gateway may enforce caller policy. Do not implement local roles.
- Gateway HTTP requires the shared key or, when configured, a verified Authentik
  access token as the bearer token on every request. When
  signed tokens are configured, any `X-MCP-Identity` JWT sent with the shared key
  must be valid.
  Standalone HTTP requires the bearer on every request, with no gateway JWT.
  Sessions, source addresses, and network membership never replace credentials.
- Stdio uses the local process boundary, opens no HTTP listener, and emits only
  protocol messages on stdout. Keep diagnostics on stderr and never log SDK payloads.
- Keep `/healthz` independent of MCP authentication, concurrency, and upstream
  Infisical availability. Its response must not disclose configuration.
- Add a wire-level test through the Streamable HTTP transport for every tool
  family, in addition to handler tests.

## Required checks

Before a commit or push, run each command and verify its explicit zero exit
status:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo doc --workspace --no-deps --locked
python3 scripts/check_docs.py
python3 scripts/catalog_summary.py
python3 scripts/check_api_coverage.py
python3 -m unittest discover -s scripts/tests
```

Use isolated in-process HTTP fakes in tests. Tests must never contact the real
Infisical service, gateway, registry, or any shared infrastructure.

After changing GitHub workflows, run actionlint 1.7.12. Image and release changes
also require the existing native CI qualification of the exact image. Workflow
spelling and indentation are not substitutes for that qualification.

## Automated pull-request review

Every pull request is reviewed by the Automated Engineering Review Board
(`AERB`). A merge requires the repository test context and `pr-review/gate` to
be successful on the current head. A missing AERB status is a repository
enrollment failure, never a reason to waive the review.

AERB's repository-managed review and security policy lives under
`.gitea/pr-review/` (the path currently read by AERB on both forges). A current-head
`RECOMMEND MERGE` or `RECOMMEND REVIEW` satisfies the review gate; `DO NOT MERGE` blocks.
Every finding needs a recorded outcome before merging, whatever the recommendation.

Request an AERB GitHub review after each pushed PR head. When addressing a
finding, post the reasoning comment before pushing the fix so the next review
sees both.
The pull-request description is immutable after creation; corrections belong in
comments.
