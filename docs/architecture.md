# Architecture

## Trust boundaries

Local stdio and standalone stateless HTTP use the configured Infisical machine
identity's authority. Stdio trusts the process owner and opens no listener.
Standalone HTTP authenticates a shared bearer on every request, checks Host and
Origin, and defaults to a loopback listener. It does not verify gateway JWTs or
provide user roles. See [standalone connections](standalone.md) for configuration,
secret delivery, and transport limits. The topology below is the optional gateway
profile, which remains the default for compatibility with existing deployments.

```text
authenticated MCP user
          |
          v
  tool-search gateway
  - user authentication
  - infisical-admin authorization
  - tool risk policy
          |
          | private network A
          | Authorization: Bearer <service secret>
          | X-MCP-Identity: <gateway-signed JWT>
          | or, when configured
          | Authorization: Bearer <exchanged Authentik access token>
          v
  mcp-infisical-rs
  - authenticates every MCP request
  - validates and bounds typed operations
          |
          | private network B or verified HTTPS
          | dedicated Universal Auth access token
          v
  Infisical REST API
```

The gateway profile uses three distinct authorities.

1. The user credential terminates at the gateway.
2. The service bearer and signed identity authenticate the gateway and caller.
   An exchanged Authentik token can carry both identities in one bearer.
3. The Universal Auth credential authenticates this server to Infisical.

Token passthrough is not used. MCP session identifiers are routing state and
never count as authentication. The initial transport is stateless, returning
JSON responses permitted by Streamable HTTP, so no session identifier is
issued or accepted as a credential.

## Crate boundaries

`infisical-api` owns HTTP, Universal Auth, endpoint versions, pagination, API
errors, and secret-bearing data types. `infisical-mcp` owns the catalog, JSON
schemas, validation, dispatch, result types, and gateway classification export.
`infisical-server` composes those crates with configuration, stdio, Streamable HTTP,
bearer and JWT middleware, concurrency limits, tracing, health, and shutdown.

This direction prevents HTTP details from leaking into tool schemas and keeps
the API client usable in isolated contract tests.

Operation identity, description, and risk tier share one process-wide registry.
Lookup and bounded search use that metadata without constructing operation
schemas. Input and output schemas initialize independently on first request and
are then shared; the published tools/list catalog retains its existing cache.

The API response accumulator grows by replacing zeroizing allocations
explicitly, so old buffers are wiped when released. This limits copies owned by
these boundaries; HTTP libraries, JSON conversion, and authorized transport
serialization still handle plaintext. It is not a guarantee of complete
process-memory erasure.

## Authentication details

The shared service bearer is a randomly generated 256-bit opaque value stored
in Infisical. Comparison uses a vetted constant-time primitive.
The server accepts `CURRENT` and optionally `PREVIOUS`; rotation adds the new
server value, switches the gateway, and then removes the old value.

In gateway mode, the service bearer requires an EdDSA identity signed by
the gateway. Its audience defaults to `infisical`. When
[Authentik token exchange](http-configuration.md) is configured, the server
also accepts an RS256 access token from Authentik. Its `sub` identifies the
caller and the outermost `act.sub` must match the configured gateway.

Each verifier has its own issuer, audience and signing key cache. Both reject
expired tokens and unsupported algorithms and refresh keys only through
redirect-free requests that ignore ambient proxies. HTTPS is the default.
Loopback HTTP supports isolated tests. Only the gateway signing key endpoint
allows an explicit private-HTTP opt-in for DNS-pinned container service names
or private IP literals, excluding the IPv6 instance-metadata endpoint. A fresh
unknown key identifier triggers one shared refresh, limited to once every five
seconds per verifier. Failed JWKS fetches also impose a five-second cooldown
for empty and expired caches. A cancelled fetch retains a bounded retry window
through the request timeout plus that cooldown. Still-fresh cached keys remain
usable; expired keys never become an availability fallback. Requests that
require a refresh during its cooldown remain unauthorized and receive a
`Retry-After` hint. Verified claims are attached to the HTTP request
extensions; the server logs the verified user and program of each accepted
request and does not use them to invent local authorization rules.

The MCP path also enforces an exact host-authority allowlist, an explicit
browser-origin allowlist and a 2 MiB default body bound. MCP calls and file
transfers share 32 request slots by default. The approval dashboard has its own
pool of the same size so a busy server can still accept revocations. Both pools
use a 30-second default request deadline. Health checks use neither.

The upstream access token is cached until a conservative pre-expiry deadline.
Concurrent callers share one refresh. A failed login imposes a five-second
cooldown, or thirty seconds for rejected credentials. A valid upstream
`Retry-After` can extend that interval, capped at five minutes. Completion
publishes the failed-refresh state before releasing subsequent callers, and
recovery requires no restart. A failed authenticated idempotent read may
refresh and retry once. An observable read or mutation invalidates the rejected
token for the next call but is never replayed automatically because the first
attempt may already have produced a side effect. The typed client disables
redirects and ambient proxies, bounds request time and response bytes, returns
Infisical's error message, and exposes a validated request ID, a fixed error
category, and bounded retry pacing. Numeric and HTTP-date `Retry-After` values
are accepted; malformed or repeated headers are ignored. Pacing does not
authorize replaying an operation whose effect is uncertain. Resource modules
use sealed operation declarations, so callers cannot supply an arbitrary method
or path.

The pinned `v0.160.12` core routes span API versions: current project and
environment administration uses v1, folders use v2, tags use the v1 project
path, machine identities, groups, and project memberships use v1, secret
metadata and mutation use v4, and identity project additional privileges plus
secret-import mapping management use v2. Dynamic-secret configuration and
lease lifecycle uses v1. API
path versions are per-family
namespaces inside the pinned product release, not a global preference for the
highest number; the v2 project router in this release is deprecated. Dynamic
URL segments are appended through the URL library rather than interpolated into
a path. Project, organization, identity, group, membership, environment, and import
IDs plus bounded lowercase user handles, project-role slugs, environment slugs,
secret-tree paths, and positions are validated before requests. Upstream collection routes without pagination
remain bounded by the response-size limit, and the resource layer exposes a
validated local page honoring the caller's positive count. Native paginated
routes apply their pinned upstream limit and report requested, effective, and
returned counts.

App-connection, secret-sync, and secret-rotation inventory is another
observable-read boundary. The pinned generic routes accept Machine Identity
tokens and write audit events, so each GET is attempted once and never
retried. App-automation results are Infisical's JSON reply unchanged,
including provider configuration, sync options, secret mappings and provider
status messages.

GitHub is the first provider-specific app-automation boundary. Connection
administration accepts only the pinned GitHub App, OAuth, or personal-access
token credential variants and validated GitHub Cloud, optional Enterprise
Cloud host, or Enterprise Server routing. Credential updates perform the
audited exact-connection read, then require the new secret to preserve the
stored authentication method; the pinned PATCH route cannot change that
method. GitHub secret-sync administration accepts only organization,
repository, or repository-environment destinations and the pinned options
contract. The initial sync overwrites destination values. Sync ID operations
perform the audited exact-provider read and check its project before the one
non-replayed mutation. GitHub import is unavailable in the pinned provider
contract. Credential rotation sends the pinned bodyless action exactly once
without replay. Other providers remain unavailable without a generic JSON
escape hatch.

KMS is a separate high-risk boundary. The API layer owns the exact v1 routes,
closed key-usage, key-algorithm, and signing-algorithm enums, and base64
checks of the input. All KMS GETs create upstream audit events and use the
non-replaying observable-read path; all other operations use the
single-attempt mutation path. Key-targeted operations perform an exact audited
read that checks the key's project before a write or reveal. Infisical itself
refuses a disabled key, a wrong key usage, and a signing algorithm of another
key family, and its reply is returned unchanged. Validated import material
retains its algorithm so later request construction cannot reinterpret it.
Plaintext and private key material leave through three declared reveal
operations. Decoded data can reach Infisical's own one-MiB limit, which fits
beneath the default 2 MiB ingress limit; bulk imports return Infisical's
per-key messages. Sign and verify check digest mode before the request. ML-DSA
variants remain exact typed options while Infisical enforces its `kmsPqc` plan
entitlement.

Certificate authorities, policies, profiles, certificates, and requests belong
to one Certificate Manager project. Results are Infisical's JSON reply
unchanged. Operations on one record first read it, without replay because
Infisical audits the read, and check that it belongs to the stated project.
Infisical enforces lifecycle state, ownership of referenced records, and
compatibility, and its refusal is returned with its own message.

Inputs are checked before the first call where the mistake is visible in the
input itself: date order, path length, subject and alternative-name syntax,
contradictory policy rules, the signature on a certificate signing request,
and agreement between an uploaded certificate, chain, and private key. A CA's
`notBefore` requires `notAfter` because Infisical otherwise ignores it.
Installing a first CA certificate requires the `pending-certificate` state
because Infisical would otherwise replace the installed certificate. External
providers take their configuration as a JSON object that Infisical validates;
updates and deletes first read the authority to check its provider.

Profile updates require the stored enrollment type to match the supplied
enrollment settings, because Infisical ignores settings of another type without
an error. Two stored values are named but not returned: the hash of an EST
passphrase in profile lists (`passphraseConfigured`) and the private key
submitted with a certificate import (`privateKeyConfigured`).

Issuance, renewal, latest-bundle, private-key, request-result, and ACME EAB
operations can return secret values, which cross the reveal transfer boundary.
A transfer slot is reserved before the upstream call so a one-time private key
can be staged without a later capacity failure. Every mutation is sent once; an
unknown outcome is reported as such. Infisical's direct route for one
certificate request also returns its private key, so
`certificateRequests.get` finds the request through the project search route.

SSH Access certificate authorities and templates form a distinct trust
boundary from Certificate Manager. The API layer owns UUID-only SSH project,
CA, and template identifiers; closed key algorithms and lifecycle states;
canonical OpenSSH public keys with exact RSA-size or NIST-curve validation;
structurally parsed, unencrypted, bounded zeroizing imported private keys with
matching key families; and complete template policies. CA creation sends the
project ID in its single non-replayed mutation. External key material is
serialized only into that request. Results are Infisical's JSON reply
unchanged. Exact reads, replacements, and deletions first check that the CA
belongs to the stated project.

Project-wide template inventory uses its project-scoped route without a second
project read. Template creation proves an active same-project CA because its
mutation is keyed only by CA ID. Replacement sends one complete policy instead
of depending on stale partial state. Durations use a canonical positive `ms`,
`s`, `m`, `h`, `d`, or `w` form bounded to ten years; user and host allowlists
are bounded and unique. All SSH administration reads are observable and
non-replayed, and no method, URL, key, or arbitrary policy escape hatch is
exposed. Signing and issuance read the CA and the template before one
non-replayed mutation to check the stated scope and, for a requested key ID,
that the template allows one. Infisical replaces a key ID the template does
not allow without an error; it enforces the rest of the policy itself.

Hosts extend that trust boundary with explicit user and host CA IDs, canonical
FQDNs and lifetimes, and bounded direct login mappings. Exact reads and
mutations first check that the host or group belongs to the stated project.
Host and host-group PATCH routes are exposed only as complete replacement
contracts. Membership mutations preflight the exact group and host in parallel
and perform one bodyless write. Host-certificate issuance checks that the CA
linked to the host is active and mutates once. The capability ledger marks the
JWT-only `sshHosts.globalInventory.read` and `sshHosts.userCertificate.issue`
routes explicitly unavailable.

Code signers layer a signing authority over the same Certificate Manager
project. Every operation on a signer first reads it and checks its project.
Results are Infisical's JSON reply unchanged, including member details,
permission conditions, and operation history. Infisical enforces certificate
validity, key-family match, approval policy, and membership rules. Creation
from a CA and reissue first check that the CA is internal, because Infisical
would also order from an external one.

Signing data enters a zeroizing value, must be canonical base64, and is
bounded to 128 decoded bytes. Digest length is checked before the signer read
and the single signing mutation. Signer governance is a separate module.

Dynamic-secret configuration and lease discovery is a separate observable-read
boundary. Infisical writes an audit event for each corresponding GET, so these
operations use the same non-replaying client path as first-page audit-log
discovery rather than the retryable read path. Results are Infisical's JSON
reply unchanged, except that `inputsConfigured` stands for the stored provider
inputs, which hold the provider's credentials and which no operation returns.
Renewal accepts only a bounded whole-second lifetime; revocation validates the
exact scope and lease UUID. SQL-database configuration creation uses an opaque
typed model; every connection, password-policy, template, TLS, and route field
is validated before authentication. Statement templates admit only the pinned
provider's plain placeholders, while the root password is held in the same
zeroizing secret type used elsewhere. SQL lease creation returns Infisical's
reply with the generated username and password in `data`. It first performs
the audited configuration GET to check that the configuration uses the SQL
provider. Unrelated leases are never touched and cleanup errors fail loudly.
Provider inputs can be changed as a JSON object that Infisical merges with the
stored values and validates. Other provider families remain capability-marked
unavailable until their tagged contracts can be exposed without a generic JSON
escape hatch.

Project and environment updates serialize exactly one typed field, preventing
ambiguous mixed-setting changes. Project deletion uses upstream soft deletion
before scheduled cleanup. Environment deletion never sends the `hardDelete`
query parameter, and has a separate restore operation. Every mutation is
attempted once and is not replayed after an authentication failure.

Folder creation and update require exact project, environment, and normalized
parent-path coordinates. Single and batch updates send complete mutable state,
avoiding a read-await-write race; folder IDs in a batch are unique. Folder
deletion defaults recursive deletion off, and exposes it only through a
separate explicit boolean. Tag updates likewise send the complete slug and
color state, and tag deletion requires exact IDs. These folder and tag
mutations are also attempted only once.

Machine-identity operations return Infisical's JSON reply unchanged. Infisical
sends no credentials in it. Creation accepts a built-in or custom organization role slug and defaults to `no-access` plus deletion
protection. Updates serialize one typed field, and deletion is sent once. The
pinned organization routes require a user JWT, so the server records that
family as unavailable rather than weakening the dedicated Universal Auth
boundary.

Project membership administration uses the pinned v1 project route families.
Human-user lists are locally paginated; machine-identity lists use the upstream
bounded page. Results are Infisical's JSON reply unchanged. User invitation accepts
unique lowercase emails or usernames. Create and update mutations send a
complete, non-empty set of permanent built-in or custom role slugs, avoiding a
read-await-write window. A complete replacement removes every omitted
assignment, including temporary roles, so updates are classified as
destructive. Human removals address the opaque membership ID, while
machine-identity operations address the identity ID; both validate the exact
project before deletion. Temporary-role creation and scheduling are
capability-marked unavailable; a complete replacement can remove an omitted
temporary assignment. Every membership mutation is attempted once.

Role discovery uses exact project or authenticated-organization scope and
selects roles by validated stable slug. Results are Infisical's JSON reply
unchanged; lists do not carry permission rules. Infisical generates
built-in project role IDs and timestamps per response, and its built-in
organization IDs are dummy values, so only custom role IDs can be used for
updates and deletion. Each change submits one request through the
existing executor and approval flow. Infisical enforces authority and plan limits.

Group discovery uses the authenticated organization for list and exact group
reads, and validates explicit group and project IDs before project-assignment
or project group-membership requests. Results are Infisical's JSON reply
unchanged. Group and project membership updates submit
only the requested fields or the complete role assignment. The organization
membership routes accept identity tokens for reads and require a user JWT for
writes.

Identity project additional privileges use the pinned v2
identity-token-compatible router for their complete lifecycle. Results are
Infisical's JSON reply unchanged; the pinned serializer leaves the project and
identity fields out of it. Exact reads, update, and delete first find the
resource ID or slug in the collection of the stated project and identity.
Create validates all coordinates, permission bounds, and the
permanent-or-temporary lifetime. Update and delete perform a scoped-list
preflight before their one mutation so a caller cannot use an opaque ID to
affect another project or identity. Mutations are never replayed after
authentication failure. A successful mutation with an undecodable response
reports an unknown outcome and tells the caller to reconcile state before
retrying. User-specific additional privileges are capability-gated because
their pinned route requires a user JWT.

All three authentication methods accept access token IP ranges. Universal
Auth also accepts a separate client secret IP list. The client validates the
addresses and prefix lengths and sends each range as an `ipAddress` object.
A change to one list leaves other fields untouched.

Universal Auth updates replace token lifetimes, the use limit, lockout
settings or a trusted IP list in a single request. Results are Infisical's
JSON reply unchanged; only creation returns the secret. Removal, credential
revocation, and lockout clearing are each attempted once after target
validation.

Token Auth administration follows the same typed boundary on its pinned v1
routes. Attach requires explicit lifetime and use-limit settings. Updates
replace one lifetime pair, use limit or trusted IP list. Results are
Infisical's JSON reply unchanged; only creation returns the token.
Authentication method removal and exact-token revocation are never replayed.

Kubernetes Auth can use a gateway service account for token review or call an
HTTPS Kubernetes endpoint directly or through a gateway. API review requires
explicit TLS settings. A route change sends both selectors together, clearing
the unused gateway or pool. The client omits both selectors for unrelated
changes. Results are Infisical's JSON reply unchanged, except that
`tokenReviewerJwtConfigured` stands for the stored reviewer JWT, which no
operation returns. Removal is attempted once.

All other machine-identity provider and federated authentication families are
closed at the MCP boundary and capability-marked unavailable: AWS IAM, GCP,
Azure, OIDC, JWT, LDAP, OCI, Alibaba Cloud, TLS Certificate, and SPIFFE. Their
upstream routes are not reachable through a generic method, URL, or JSON-body
tool.

Secret lists always send `viewSecretValue=false` and also disable reference
expansion, personal overrides, and imports. Secret lists, secret writes, and
secret-import operations return Infisical's JSON reply under Infisical's own
field names, including fields this server does not know. The only exception is
`secretValue`: when a list or write reply carries one, the MCP layer puts
`"secretValueFrom": "secrets.reveal"` in its place, because that operation is
the audited way to read a value. A value that Infisical omits or masks is
passed on as sent. The raw response buffer is zeroized on drop.

Serving mode validates and constructs the Universal Auth client before the
listener binds. Each stateless MCP service instance receives a clone of the
same bounded client, so access-token caching and refresh single-flight state
are shared across requests. Local discovery tools do not contact Infisical;
resource tools return upstream failures and known-operation argument failures
as MCP tool errors with structured recovery facts and matching JSON text.
Malformed executor envelopes, unknown operations, and incorrect executor
routing remain protocol errors. Error categories come from exhaustive typed
matches, never message parsing. The executor attaches only the resolved
registry name. A transport failure has an unknown effect state; a failed check
before a change records that the final action was not started while
acknowledging possible earlier access events.

## Reveal transfer plane

When `INFISICAL_MCP_FILE_PUBLIC_URL` is configured, reveal-class operations
default to staging their sensitive fields as an in-memory JSON envelope and
returning an opaque `mcp-file://infisical/…` reference in the tool result. A
file-aware gateway resolves the reference by calling `files/authorizeDownload`
over the authenticated `/mcp` channel, receives a descriptor naming this
server's `/files/download/{id}` route (the result also declares
`"sensitivity": "secret"` so a retention-aware gateway shortens its own copy's
lifetime), and streams the envelope with the per-download
`Infisical-Transfer-Credential` header. That credential is a
fourth authority, distinct from the three above: it is minted per
authorization, stored only as a hash, compared in constant time, and it alone
authenticates the download route, because the gateway fetches file transfers
with descriptor headers rather than its MCP bearer. Envelopes are held only in
zeroizing memory, expire on a short TTL, serve exactly one download, and are
padded to a fixed-size bucket with a random pad so the size a staging
intermediary publishes to model context is a coarse bucket count — constant
within a bucket and across repeated reveals — and the digest is salted. Reference delivery reserves its staging slot before the upstream call
runs, so a capacity refusal costs a retry rather than the only copy of a
one-time credential. Staged state is instance-local by design: a reference
resolves only on the instance that minted it, because externalizing
seconds-lived secret envelopes into shared storage would trade a routing
constraint for durable secret state. Without the configured origin the method
answers method-not-found and every reveal keeps its inline behavior.

The same plane carries values inward. `files/authorizeUpload` mints a
single-use ticket naming the credentialed `PUT /files/upload/{id}` route; the
uploaded bytes are verified against their declared size and digest, held in
zeroizing memory under the same ceiling and TTL, and consumed exactly once when
`secrets.create` or `secrets.update` names one through `secretValueFile`, or
`certificates.import` names certificate, optional private-key, and optional
chain uploads. Uploaded values must be UTF-8 and move directly into secret
types. Certificate import validates the leaf, key, and issuer relationship
before its upstream mutation.

## Network topology

For an isolated container deployment, attach only the Infisical application
service to a new external `infisical_api_private` network. Postgres and Redis
remain solely on the existing backend network. The MCP stack joins
`infisical_api_private` and owns `infisical_mcp_private`; the gateway joins only
`infisical_mcp_private`.

If the Infisical application cannot safely accept internal cleartext traffic,
the MCP service should use the existing verified HTTPS endpoint instead of
weakening TLS. In either case, it receives no database or Redis reachability.

## Observability

The typed audit-log client uses Infisical's current organization audit route
with bounded server-side pagination and filters. Metadata-backed environment,
secret-path, and secret-key filters require the project and secret-event scope
where the pinned implementation applies them. The client reads only those
metadata coordinates needed to prove returned records match the request, then
drops the route's arbitrary actor and event metadata while preserving bounded
event, actor, project, network-source, client, and timestamp fields. Offset zero
has an upstream write side effect because Infisical records the audit-log view,
so the MCP catalog marks that operation observable and non-idempotent rather
than calling it read-only. Its sealed observable-read execution path sends the
GET only once, including after an authentication rejection.

The server emits lifecycle and bounded refusal diagnostics on stderr. HTTP
tracing provides transport events; there is no complete per-operation audit
trail containing caller identity, operation name, and affected resources. An
upstream gateway can provide caller attribution and operation auditing.

Server diagnostics exclude authorization headers, MCP arguments and results, secret values,
private keys, certificates, and request/response bodies.

The upstream service sees the shared Machine Identity rather than the human
caller in every transport profile. A gateway's caller audit is separate from
Infisical's machine-identity audit history. Available upstream audit and RBAC
features depend on the deployed Infisical edition.
