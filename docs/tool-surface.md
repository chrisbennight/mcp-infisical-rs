# Tool surface

## Catalog rules

Published tool names use only letters, digits, and underscores (for example
`infisical_read`); operation names use `resource.action`. Each tool has a
narrow typed input, typed output, title, field-level descriptions, corrective
errors, and annotations.
There is no tool that accepts an arbitrary HTTP method, URL, or JSON body.

Collections are paginated and bounded. Writes use the upstream API's exact
resource identity plus human-readable scope fields where ambiguity is possible.
Every input is validated before the first upstream call.

## Planned families

The catalog will cover these resource workflows:

- server information, feature capabilities, and on-demand type descriptions
- organizations, projects, environments, folders, tags, roles, groups,
  memberships, users, identities, and authentication methods
- secret metadata, explicit reveal, versions, create, update, delete, batch,
  import, and rollback
- dynamic-secret configurations and lease lifecycle
- app connections, secret syncs, and secret rotations
- KMS keys and cryptographic operations exposed by Infisical
- PKI certificates, certificate authorities, code signing, and SSH resources
- secret scanning, integrations, webhooks, and audit events

Provider-specific app connection, sync, and rotation mutation models are
represented as tagged Rust variants. `types_describe` returns each implemented
variant's exact configuration schema and constraints on demand, and CRUD tools
reject unknown or mixed fields. Inventory returns Infisical's records
unchanged. The implemented `githubAppConnectionInput`,
`githubSecretSyncConfig`, and `dynamicSecretProviderInput` descriptions expose
the GitHub connection, GitHub secret-sync, and SQL-database contracts. The
implemented `sqlSecretRotationConfig` description exposes the shared SQL
credential-rotation parameter and secret-mapping contract.

## Published catalog

A client sees ten tools. Five provide local discovery: `server_info`,
`server_capabilities`, `operations_list`, `operations_describe`, and
`types_describe`. The local `approval_session` control reports remaining human
permission or closes it without contacting Infisical. Four executors serve the operation tiers:
`infisical_read`, `infisical_readAudited`, `infisical_write`, and
`infisical_destroy`. When `INFISICAL_MCP_FILE_UPLOAD_URL` is set,
`prepare_upload` and `prepare_download` are also listed; see
[client uploads](http-configuration.md#client-uploads) and
[client downloads](http-configuration.md#client-downloads).

Publishing every operation separately is what the executors replace. Each
operation carries a typed input and output schema, and the whole set is charged
against a caller's context before its first message even though any one turn
uses one or two of them.

An executor takes an `operation_id` and that operation's own `arguments`.
`operations_list` gives names, executors, and purposes; `operations_describe`
returns one operation's input and output schema on demand. Names are discovered
there rather than repeated in every connection's initial catalog. Dispatch
rejects unknown names and wrong-tier calls before contacting Infisical.

When [human approval](human-approval.md) is enabled, every executor
additionally requires `approvalToken`. An initial unapproved call returns a
structured `approvalRequired` rejection, public approval URL, and inactive
token before Infisical work. The human approves separately; the client
explicitly retries with that token. `approval_session` accepts `approvalToken`
and optional `action: "status" | "close"`; it remains available while approval
is pending. Tokens supplement the existing authentication and operation
profile.

Describe and executor calls also accept hidden `name`, `operation`, or `tool`
spellings for `operation_id`; executors accept `args` for `arguments`.
Supplying multiple spellings fails before authentication or submission.
Published schemas show the canonical fields, and nested operation inputs keep
their own field names.

Discovery defaults to ten brief results. `operations_list` accepts a `query`
such as `rotate database password`, an exact `namePrefix`, and a `tier`.
Search is local and deterministic: every query word must match the operation
name, description, or a reviewed alias. Aliases match whole words so that
`with` and `without` remain distinct. Exact names and their separate words
rank first, followed by reversed names such as `list projects`. Other matches
favor whole name words over partial names, aliases, then descriptions. Ties
sort by operation name. For example, `list secret names` finds value-free
inventory and `show secret value` finds the audited reveal operation.

Use a positive `limit` and the returned `nextOffset` to continue, retaining the
same filters. `matched` is the filtered count and `total` is the catalog count.
An absent `nextOffset` means the final page. Set `includeInputSchema: true` to
receive each selected operation's exact input schema in the discovery reply. The
default omits schemas. Use `operations_describe` with
`includeOutputSchema: false` for an input-only schema or to inspect execution
and deployment details.

### Collection cost and projections

`operations_describe.pagination` identifies each resource list's upstream cost:

| Value | What a page does | Effect of a smaller `limit` |
| --- | --- | --- |
| `nativeUpstream` | Sends page coordinates to Infisical | Reduces requested records upstream and in MCP output |
| `localSlice` | Fetches the complete scoped collection, then selects a local page | Reduces MCP output only |
| `boundedUnpaged` | Returns a validated collection without page coordinates | No page limit is available |

Offset pages are separate reads of mutable collections, not a stable snapshot.
Use each returned continuation until it is absent or null, and allow for records
moving between pages if the upstream collection changes. The effective upstream
response-byte ceiling is reported by `server_capabilities.runtime.limits` and
applies before local slicing. No cross-caller inventory cache is
introduced.

Project, environment, folder, tag, machine-identity, and role operations return
Infisical's JSON reply under Infisical's own field names. A list puts the
records in `items`, with any other field of the reply beside the page fields.
`environments.list` reads the project, so its other fields stand under `project`.

For secret and folder inventory, choose an exact path and leave `recursive`
false unless descendants are needed. Secret metadata also accepts `tagSlugs`,
with distinct validated tag slugs, each at most 64 characters as in Infisical.
The [pinned secret
router](https://github.com/Infisical/infisical/blob/v0.160.12/backend/src/server/routes/v4/secret-router.ts)
applies this comma-separated filter upstream. These filters
reduce the upstream collection. A smaller MCP `limit` cannot fix an oversized
unpaged upstream body. For project inventory that exceeds that bound, use
`projects.get` with a known project identifier. Native collection filters
and page parameters remain bound to the pinned API; the server does not send
invented pagination parameters.

### Runtime capabilities

`server_info` reports the active transport, HTTP authentication profile, build
version, and schema revision. `server_capabilities` keeps the compiled capability
catalog separate from `runtime`, which reports this instance's limits and delivery
support. `operations_describe.availability` identifies mandatory file-transfer
requirements and whether this deployment satisfies them. None of these local
tools probes upstream permissions or license entitlements. Cache schemas by build
version and schema revision; do not cache deployment readiness across instances.

`runtime.limits.upstreamMaxConcurrentRequests` reports the shared upstream HTTP
request limit, including authentication. It is separate from the HTTP ingress
limit and also applies to stdio. Each upstream request's timeout includes its
wait for capacity; a separate login request has its own timeout budget.

The service-owned `io.cacahuate.infisical.file-transfer` extension is version 1.
An enabled instance advertises upload limits, staging capacity, expiry, and
instance-local storage. A transfer permits at most one redemption attempt and
does not confirm receipt; restart loses staged values. These are delivery facts,
not a claim that every MCP client supports the extension.

Nothing accepts an arbitrary HTTP method, URL, or body. An operation name this
build does not serve is rejected before any upstream call, as is an operation
addressed to the wrong tier's executor. Only a published tool is reachable, so
an operation cannot be invoked by name to bypass the annotations its executor
carries.

Because the gateway authorizes on the tool name and can no longer see the
operation, each executor is classified for the most sensitive thing it can
reach. Every one is high risk and marked for personal data.

## Operations

The operations below are served through the executors above.

`projects.list`, `projects.get`, `projects.create`, `projects.update`,
`projects.delete`, `environments.list`, `environments.get`,
`environments.create`, `environments.update`, `environments.delete`,
`environments.restore`, `folders.list`, `folders.get`, `folders.create`,
`folders.update`, `folders.batch.update`, `folders.delete`, `tags.list`,
`tags.get`, `tags.create`, `tags.update`, `tags.delete`, `identities.list`,
`identities.get`, `identities.create`, `identities.update`,
`identities.delete`, `projectUserMemberships.list`,
`projectUserMemberships.get`, `projectUserMemberships.invite`,
`projectUserMemberships.update`, `projectUserMemberships.delete`,
`projectIdentityMemberships.list`, `projectIdentityMemberships.get`,
`projectIdentityMemberships.create`, `projectIdentityMemberships.update`,
`projectIdentityMemberships.delete`, `projectRoles.list`,
`projectRoles.get`, `projectRoles.create`, `projectRoles.update`, `projectRoles.delete`,
`organizationRoles.list`, `organizationRoles.get`, `organizationRoles.create`,
`organizationRoles.update`, `organizationRoles.delete`,
`groups.list`, `groups.get`, `groups.members.list`, `groups.projects.list`,
`groups.create`, `groups.update`, `groups.delete`, `groups.users.add`,
`groups.users.remove`, `groups.identities.add`, `groups.identities.remove`,
`organizationGroupMemberships.list`, `organizationGroupMemberships.get`,
`projectGroupMemberships.list`, `projectGroupMemberships.get`,
`projectGroupMemberships.create`, `projectGroupMemberships.update`,
`projectGroupMemberships.delete`,
`identityProjectAdditionalPrivileges.list`,
`identityProjectAdditionalPrivileges.get`,
`identityProjectAdditionalPrivileges.getBySlug`,
`identityProjectAdditionalPrivileges.create`,
`identityProjectAdditionalPrivileges.update`,
`identityProjectAdditionalPrivileges.delete`, `identityUniversalAuth.get`,
`identityUniversalAuth.attach`, `identityUniversalAuth.update`,
`identityUniversalAuth.remove`, `identityUniversalAuth.clientSecrets.list`,
`identityUniversalAuth.clientSecrets.get`,
`identityUniversalAuth.clientSecrets.create`,
`identityUniversalAuth.clientSecrets.revoke`,
`identityUniversalAuth.lockouts.clear`, `identityTokenAuth.get`,
`identityTokenAuth.attach`, `identityTokenAuth.update`,
`identityTokenAuth.remove`, `identityTokenAuth.tokens.list`,
`identityTokenAuth.tokens.get`, `identityTokenAuth.tokens.create`,
`identityTokenAuth.tokens.update`, `identityTokenAuth.tokens.revoke`,
`identityKubernetesAuth.get`, `identityKubernetesAuth.attach`,
`identityKubernetesAuth.update`, `identityKubernetesAuth.remove`,
`secrets.metadata.list`, `secrets.reveal`, `secrets.create`,
`secrets.update`, `secrets.delete`, `secrets.batch.create`,
`secrets.batch.update`, `secrets.batch.delete`, `secretImports.list`,
`secretImports.get`, `secretImports.values.read`, `secretImports.create`,
`secretImports.update`, `secretImports.delete`, `auditLogs.list`, `appConnections.list`,
`secretSyncs.list`, `secretRotations.list`, `secretRotations.sql.get`,
`secretRotations.sql.getByName`, `secretRotations.sql.create`,
`secretRotations.sql.update`, `secretRotations.sql.delete`,
`secretRotations.sql.generatedCredentials.get`, `secretRotations.sql.move`,
`secretRotations.sql.rotate`, `secretRotations.sql.checkCredentials`,
`certificateAuthorities.list`, `certificateAuthorities.internal.list`,
`certificateAuthorities.internal.get`,
`certificateAuthorities.internal.create`,
`certificateAuthorities.internal.update`,
`certificateAuthorities.internal.delete`,
`certificateAuthorities.internal.csr.get`,
`certificateAuthorities.internal.certificates.list`,
`certificateAuthorities.internal.certificate.get`,
`certificateAuthorities.internal.certificateVersion.get`,
`certificateAuthorities.internal.certificate.generate`,
`certificateAuthorities.internal.certificate.renew`,
`certificateAuthorities.internal.intermediate.sign`,
`certificateAuthorities.internal.certificate.import`,
`certificateAuthorities.internal.crls.list`,
`certificateAuthorities.external.list`, `certificateAuthorities.external.get`,
`certificateAuthorities.external.create`,
`certificateAuthorities.external.update`,
`certificateAuthorities.external.delete`, `certificates.list`,
`certificates.get`, `certificates.issue`, `certificates.renew`, `certificates.revoke`,
`certificates.renewalConfiguration.update`, `certificates.delete`,
`certificates.import`, `certificates.certificate.get`,
`certificates.bundle.reveal`, `certificates.privateKey.reveal`,
`certificateRequests.list`, `certificateRequests.get`,
`certificateRequests.result.reveal`, `certificateRequests.cancel`,
`certificatePolicies.list`, `certificatePolicies.get`,
`certificatePolicies.create`, `certificatePolicies.update`,
`certificatePolicies.delete`, `certificateProfiles.list`,
`certificateProfiles.get`, `certificateProfiles.getBySlug`,
`certificateProfiles.create`, `certificateProfiles.update`,
`certificateProfiles.delete`, `certificateProfiles.certificates.list`,
`certificateProfiles.latestActiveBundle.reveal`,
`certificateProfiles.acmeEabSecret.reveal`,
`sshCertificateAuthorities.list`, `sshCertificateAuthorities.get`,
`sshCertificateAuthorities.publicKey.get`,
`sshCertificateAuthorities.create`, `sshCertificateAuthorities.replace`,
`sshCertificateAuthorities.delete`, `sshCertificateTemplates.list`,
`sshCertificateAuthorities.templates.list`, `sshCertificateTemplates.get`,
`sshCertificateTemplates.create`, `sshCertificateTemplates.replace`,
`sshCertificateTemplates.delete`, `sshCertificates.sign`,
`sshCertificates.issue`, `sshHosts.list`, `sshHosts.get`,
`sshHosts.create`, `sshHosts.replace`, `sshHosts.delete`,
`sshHosts.userCaPublicKey.get`, `sshHosts.hostCaPublicKey.get`,
`sshHosts.hostCertificate.issue`, `sshHostGroups.list`,
`sshHostGroups.get`, `sshHostGroups.create`, `sshHostGroups.replace`,
`sshHostGroups.delete`, `sshHostGroups.hosts.list`,
`sshHostGroups.hosts.add`, `sshHostGroups.hosts.remove`,
`codeSigners.list`, `codeSigners.get`, `codeSigners.create`,
`codeSigners.update`, `codeSigners.delete`, `codeSigners.status.update`,
`codeSigners.certificate.reissue`, `codeSigners.certificate.export`,
`codeSigners.publicKey.get`, `codeSigners.sign`,
`codeSigners.members.list`, `codeSigners.members.add`,
`codeSigners.members.role.update`, `codeSigners.members.remove`,
`codeSigners.effectiveMembers.list`, `codeSigners.permissions.get`,
`codeSigners.approvalPolicy.get`, `codeSigners.approvalPolicy.replace`,
`codeSigners.approvalRequests.list`, `codeSigners.approvalRequests.create`,
`codeSigners.approvalRequests.preApprove`,
`codeSigners.approvalRequests.revoke`, `codeSigners.operations.list`,
`kms.keys.list`, `kms.keys.get`, `kms.keys.getByName`, `kms.keys.create`,
`kms.keys.update`, `kms.keys.delete`, `kms.encrypt`, `kms.decrypt`,
`kms.keys.publicKey.get`, `kms.keys.privateKey.reveal`,
`kms.keys.bulkImport`, `kms.keys.privateKeys.bulkReveal`,
`kms.keys.signingAlgorithms.list`, `kms.sign`, `kms.verify`,
`dynamicSecrets.list`, `dynamicSecrets.get`, `dynamicSecrets.create`,
`dynamicSecrets.update`, `dynamicSecrets.delete`,
`dynamicSecretLeases.list`, `dynamicSecretLeases.get`,
`dynamicSecretLeases.create`, `dynamicSecretLeases.renew`,
`dynamicSecretLeases.revoke`, `appConnections.github.get`,
`appConnections.github.create`, `appConnections.github.update`,
`appConnections.github.rotateCredentials`, `appConnections.github.delete`,
`secretSyncs.github.get`, `secretSyncs.github.create`,
`secretSyncs.github.update`, `secretSyncs.github.delete`,
`secretSyncs.github.run`, `secretSyncs.github.removeSecrets`.

Ordinary read operations are annotated read-only, non-destructive, and
idempotent. Audited reads and writes are non-idempotent and sent exactly once.
Destructive operations carry the destructive annotation. No operation takes a
confirmation argument. Every operation has Rust-derived input and output
schemas plus structured JSON and compatibility text results.

## App-automation inventory and GitHub administration

`appConnections.list`, `secretSyncs.list`, and `secretRotations.list` use the
pinned generic inventory routes rather than provider-specific credential
routes. All three accept bounded local pagination. App connections optionally
filter by exact project ID; syncs and rotations require one exact project ID.
The upstream collections are unpaginated, remain bounded by the client response
limit, and are locally paged.

Infisical writes an audit event for each inventory GET, so these tools are
observable, non-idempotent, and sent exactly once. Each item is Infisical's
record unchanged, including provider configuration, sync options, secret
mappings and provider status messages. These three inventory operations are
audited reads reached through `infisical_readAudited`, which the manifest
classifies high risk and PII-bearing. Each invocation creates an Infisical
audit event and exposes privileged automation topology.

The five `appConnections.github.*` tools implement exact get, create, update,
credential rotation, and delete for the pinned GitHub provider. Creation
accepts closed GitHub App, OAuth, and personal-access-token credentials plus
GitHub Cloud, an optional Enterprise Cloud host, or a validated GitHub
Enterprise Server host. Results are Infisical's JSON reply unchanged.
Infisical leaves the stored credentials out of it. Exact gets are audited
observable reads. Credential update performs that exact read first and
requires the replacement to preserve the stored authentication method because
the pinned update route cannot change methods. The update tool is classified
destructive because its optional credential path can overwrite the stored
authorization credential. Credential rotation sends the pinned bodyless action
exactly once without automatic replay.

The six `secretSyncs.github.*` tools implement exact get, create, update,
delete, manual sync, and manual remote-secret removal. The closed
configuration supports organization, repository, and repository-environment
destinations; organization visibility is restricted to all, private, or a
unique set of positive repository IDs. The key schema must contain exactly one
`{{secretKey}}` placeholder and may contain zero or more `{{environment}}`
placeholders. Creation fixes the initial behavior to destination overwrite.
ID-only operations first perform the audited exact GitHub sync read and check
its project before one non-replayed mutation. Delete transmits the independent
remote-removal choice as the pinned `removeSecrets` query parameter rather
than an undocumented body.

The nine `secretRotations.sql.*` tools implement the shared
credential-rotation lifecycle for PostgreSQL, MySQL, Microsoft SQL Server, and
Oracle Database. Results are Infisical's JSON reply unchanged. Exact ID reads
check the stated project. Creation accepts two distinct alternating usernames,
an optional rotation statement restricted to the `username`, `password`, and
`database` templates, a coherent password policy, and two distinct mapped
secret names. Infisical immediately creates a database principal and both
mapped secrets.

ID-only update, delete, generated-credential reveal, move, rotate, and check
perform the audited exact provider read before the action and check its
project. Mapped-secret changes rename live secrets, and scheduling changes can
queue an imminent rotation. Deletion represents mapped-secret cleanup and
generated-principal cleanup as independent tagged choices. Move overwrites
destination secrets only when the caller selects that. Manual rotate and
external credential check are sent exactly once. Generated credential reveal
returns the username/password pairs in `generatedCredentials` with the active
index, and is the only SQL rotation result that contains credential values.

`server_capabilities` reports GitHub connection administration, GitHub sync
administration, GitHub credential rotation, and GitHub manual sync available.
GitHub import is unavailable because the pinned provider declares
`canImportSecrets: false`. The pinned
connection route's typed credential-rotation lifecycle is available. Other
app-connection providers and other sync destinations/manual jobs remain
unavailable. SQL secret-rotation administration, generated-credential reads,
manual rotation, and checks are available for the four named providers; every
other pinned rotation provider, including AWS IAM, remains explicitly
unavailable. No generic URL, request body, provider configuration map, or
credential escape hatch is exposed.

## KMS lifecycle and cryptographic operations

The fifteen `kms.*` tools cover every pinned `/api/v1/kms` route that accepts
Universal Auth identity access tokens: bounded key list, exact ID and name
reads, create, update, delete, encrypt, decrypt, public- and private-key reads,
bulk import, bulk private-key reveal, signing-algorithm discovery, sign, and
verify. There is no method, URL, algorithm, or JSON escape hatch.

Key targets always include the owning project and canonical key UUID.
Operations on one key perform an audited key read and reject a project
mismatch before the action. Infisical itself refuses a disabled key for every
cryptographic or reveal operation, and a key whose usage does not fit. Update
and delete accept a disabled key so operators can re-enable or remove it.
Results are Infisical's JSON reply unchanged.

Key usage and algorithm are closed enums. AES-128-GCM and AES-256-GCM are
accepted only for encryption/decryption; RSA-4096, NIST P-256/P-384/P-521, and
ML-DSA-44/65/87 are accepted only for signing/verification. Signing algorithms
are separately closed to the exact RSA-PSS, RSA-PKCS#1 v1.5, ECDSA, and ML-DSA
variants returned by the pinned API. Infisical plan-gates the post-quantum
variants with `kmsPqc`; the server preserves them as typed choices but reports
entitlement detection unavailable because there is no identity-token probe.



All binary inputs use canonical padded base64. Plaintext, message, and digest
input accept up to one MiB of decoded data, which is Infisical's own limit.
Bulk requests contain at most one hundred unique key names or IDs, which is
Infisical's own limit. AES imports must decode to exactly 16 or 32 bytes as
selected. Validated import material retains its algorithm and cannot be
rebound to another algorithm when constructing a bulk entry. Per-key
rejections return Infisical's own message. Infisical refuses a signing
algorithm of another key family. Digest mode accepts exact 32-, 48-, or
64-byte SHA-256, SHA-384, or SHA-512 input for RSA PKCS#1 v1.5 and ECDSA;
RSA-PSS and ML-DSA reject digest mode.

Every KMS GET is an audited observable read and is never replayed. Every POST,
PATCH, and DELETE is likewise sent once. Decrypted plaintext or private
material is returned only by `kms.decrypt`, `kms.keys.privateKey.reveal`, or
`kms.keys.privateKeys.bulkReveal`. Every KMS operation is reached through an
executor the manifest classifies high risk, and each is a recorded or mutating
call because audited GETs create an upstream audit event and all other KMS
routes are mutations.

Bulk private-key reveal checks the project of the first key, because Infisical
refuses a request whose keys belong to different projects. The keys come back
in the order Infisical returns them, each with its `keyId`.

A preflight failure or deadline reports the number of validated keys and states
that the bulk export request was not sent. Other reads may already have reached
Infisical and created access events, including reads cancelled after another
failure. The validated count is not a count of upstream audit events. Parallel
preflight failures can therefore record more accesses than sequential fail-fast
execution. Writes and the final bulk export are never automatically replayed.

## Certificate-authority inventory and internal lifecycle

`certificateAuthorities.list` uses the pinned general
`GET /api/v1/cert-manager/ca` route and covers the internal, ACME, Azure AD CS,
AWS PCA, DigiCert, AWS ACM Public CA, Venafi TPP, and GoDaddy provider
families.

The fourteen `certificateAuthorities.internal.*` tools cover internal-provider
list, exact get, create, update, delete, CSR, certificate history, active and
historical certificate retrieval, generation, renewal, intermediate signing,
certificate import, and CRL routes. Results are Infisical's JSON reply
unchanged. Operations on one authority first read it and check that it belongs
to the stated project. Reads are sent once because Infisical records audit
events.

A root can be created pending without validity or active with `notAfter` and an
optional `notBefore`; `notBefore` without `notAfter` is rejected because the
pinned service ignores it. Intermediate creation rejects root validity and
path-length fields. SLH-DSA algorithms are rejected for creation exactly as the
pinned service requires; Infisical enforces plan entitlement for ML-DSA
algorithms.

Initial generation and import require the target to be `pending-certificate`,
because Infisical would otherwise replace the installed certificate. A parent
CA is accepted only for an intermediate CA, because Infisical would chain a
root to it. Intermediate signing verifies the PKCS #10 proof-of-possession
signature before contacting Infisical. Imported certificates must assert CA
Basic Constraints and `keyCertSign`; import has no private-key field. Every
mutation sends exactly one request.

`certificateAuthorities.external.*` lists, gets, creates, updates, and deletes
certificate authorities run by an external provider: ACME, Azure AD CS, AWS
PCA, DigiCert, AWS ACM public CA, Venafi TPP, or GoDaddy. Infisical validates
each provider's `configuration` and leaves credentials out of results.
Installing external certificates, signing-configuration and auto-renewal
configuration, the unauthenticated public DER route, and deprecated
`/api/v1/pki` routes remain explicit unavailable capabilities. All CA
operations are reached through executors the manifest classifies high risk:
reads disclose privileged PKI topology and create audit events, while mutations
create, change, or permanently remove trust material.

## Certificate-policy lifecycle

`certificatePolicies.list`, `certificatePolicies.get`,
`certificatePolicies.create`, `certificatePolicies.update`, and
`certificatePolicies.delete` use the project-scoped policy routes in the
[pinned certificate-policy router](https://github.com/Infisical/infisical/blob/v0.160.12/backend/src/server/routes/v1/certificate-policy-router.ts).
Results are Infisical's JSON reply unchanged. Get, update, and delete check
that the policy belongs to the stated project.

Creation and update accept subject, SAN, key-usage, algorithm, validity, and
basic-constraint rules. Duplicate or contradictory rules are rejected before an
upstream call, following the pinned [policy
schemas](https://github.com/Infisical/infisical/blob/v0.160.12/backend/src/services/certificate-policy/certificate-policy-schemas.ts).
Update distinguishes omitted basic constraints from their explicit clearing and
rejects empty changes. Infisical refuses to delete a policy that a profile
still uses.

Policy reads are audited and therefore use the audited-read executor. Creation
and update use the write executor; delete uses the destructive executor. The
mutation contracts follow the
published [update](https://infisical.com/docs/api-reference/endpoints/certificate-policies/update)
and [delete](https://infisical.com/docs/api-reference/endpoints/certificate-policies/delete)
routes as pinned to the repository's supported Infisical version.

## Certificate inventory

`certificates.list` uses the project-scoped search route in the pinned
[project router](https://github.com/Infisical/infisical/blob/v0.160.12/backend/src/server/routes/v1/project-router.ts)
with pagination plus optional search, lifecycle, profile, authority,
application, key-algorithm, and ordering filters. `certificates.get` reads one
certificate by ID and checks that it belongs to the stated project. Results are
Infisical's JSON reply unchanged; these routes do not send certificate or
private-key PEM.

Both are audited, so they use the audited-read MCP executor and are sent once
without authentication replay.

## Certificate material transfer

`certificates.import` consumes the leaf certificate, optional private key, and
optional issuer chain from governed upload references. The leaf, chain, and key
must agree before the single import mutation. The reply is Infisical's
and repeats the submitted private key, which takes the same `delivery` choice as
a reveal. This follows Infisical's
[import contract](https://infisical.com/docs/api-reference/endpoints/certificates/import-certificate).

`certificates.certificate.get` returns the public leaf and issuer chain through
Infisical's [certificate-body
route](https://infisical.com/docs/api-reference/endpoints/certificates/cert-body).
`certificates.bundle.reveal` and `certificates.privateKey.reveal` return the
private key, by governed reference when the transfer plane is configured; inline
delivery remains an explicit caller choice. All three first check that the
certificate belongs to the stated project. They follow the published
[bundle](https://infisical.com/docs/api-reference/endpoints/certificates/bundle)
and
[private-key](https://infisical.com/docs/api-reference/endpoints/certificates/private-key)
routes.

## Certificate issuance

`certificates.issue` uses Infisical's canonical profile issuance route and
accepts either managed-key attributes or one signed PKCS #10 CSR. It checks
that the selected profile belongs to the supplied project before sending the
mutation; Infisical requires API enrollment. This contract follows the pinned
[certificate
router](https://github.com/Infisical/infisical/blob/v0.160.12/backend/src/server/routes/v1/certificate-router.ts)
and [resource-metadata
schema](https://github.com/Infisical/infisical/blob/v0.160.12/backend/src/services/resource-metadata/resource-metadata-schema.ts).

The reply is Infisical's JSON unchanged: `certificate` holds the material when
it was issued at once, and `certificateRequestId` and `status` describe the
request, also when it waits for approval or validation. The private key in
`certificate.privateKey` is delivered by file when the HTTP file-transfer
extension is configured, and inline otherwise. The mutation is sent once; after
an unknown outcome, look for the request in the certificate-request inventory
before issuing again.

The older issue and sign route variants remain superseded by this profile-based
route rather than becoming parallel issuance contracts.

## Certificate lifecycle

`certificates.renew`, `certificates.revoke`,
`certificates.renewalConfiguration.update`, and `certificates.delete` expose
the four distinct lifecycle mutations in the pinned [certificate
router](https://github.com/Infisical/infisical/blob/v0.160.12/backend/src/server/routes/v1/certificate-router.ts).
Each operation first reads the certificate and checks that it belongs to the
stated project. Infisical enforces the state and enrollment each change needs.
Revocation accepts the reason codes defined by
[RFC 5280 section 5.3.1](https://www.rfc-editor.org/rfc/rfc5280#section-5.3.1).
Revocation invalidates trust, and deletion removes the inventory record.

The pinned renewal route preserves the certificate attributes and accepts only
`removeRootsFromChain`. Results are Infisical's JSON reply unchanged; the
renewed private key is inline unless the HTTP file-transfer extension is
configured. Configuration changes set the documented lead-time range or disable
automatic renewal.
The published endpoint references are [renew](https://infisical.com/docs/api-reference/endpoints/certificates/renew),
[revoke](https://infisical.com/docs/api-reference/endpoints/certificates/revoke),
[update configuration](https://infisical.com/docs/api-reference/endpoints/certificates/update-config),
and [delete](https://infisical.com/docs/api-reference/endpoints/certificates/delete).

Each mutation is sent once and is not replayed after an unknown outcome.

## Certificate-request observation

`certificateRequests.list` returns a project-scoped page from the pinned
request-search route, filtered by common name or SAN, status, creation window,
and profile IDs. `certificateRequests.get` looks through the same inventory for
one request ID, because the direct route would also return the private key.
Both return Infisical's record unchanged, including its error and pending
messages.

`certificateRequests.result.reveal` first finds the request in that project and
then returns the reply of the result route. A returned private key uses the same
governed delivery as other secret-bearing operations. Results without a private
key do not create a secret file.

`certificateRequests.cancel` finds the request in project inventory and sends
the bodyless cancellation once. `cancelled: false` means the request was already
settled. The contracts follow the pinned
[certificate
router](https://github.com/Infisical/infisical/blob/v0.160.12/backend/src/server/routes/v1/certificate-router.ts)
and [certificate-request
service](https://github.com/Infisical/infisical/blob/v0.160.12/backend/src/services/certificate-request/certificate-request-service.ts).

## Certificate-profile lifecycle

The nine `certificateProfiles.*` tools cover every public profile route in the
pinned v0.160.12 Certificate Manager router:

- `POST /api/v1/cert-manager/certificate-profiles`
- `GET /api/v1/cert-manager/certificate-profiles`
- `GET /api/v1/cert-manager/certificate-profiles/:id`
- `GET /api/v1/cert-manager/certificate-profiles/slug/:slug`
- `PATCH /api/v1/cert-manager/certificate-profiles/:id`
- `DELETE /api/v1/cert-manager/certificate-profiles/:id`
- `GET /api/v1/cert-manager/certificate-profiles/:id/certificates`
- `GET /api/v1/cert-manager/certificate-profiles/:id/certificates/latest-active-bundle`
- `GET /api/v1/cert-manager/certificate-profiles/:id/acme/eab-secret/reveal`

Creation supports API, EST, ACME, and SCEP enrollment. Issuer and enrollment
compatibility, defaults, and the certificates of an EST bootstrap chain are
checked in the input; Infisical checks the referenced policy and CA.
Self-signed issuance is restricted to API enrollment. EST passphrases and SCEP
challenge passwords deserialize directly into zeroizing values.

The pinned PATCH route only updates the settings of the enrollment type the
profile already has and ignores settings of another type without an error. The
update tool therefore first reads the profile, checks its project, and requires
supplied enrollment settings to match its type. A partial defaults object sends
only supplied fields; for example, `{"ttlDays": 365}` does not send null subject
names or algorithms. `clearDefaults: true` still sends an explicit null for the
whole defaults object. Basic constraints use `isCa` in tool inputs and
Infisical's `isCA` spelling in upstream requests and replies.

Results are Infisical's JSON reply unchanged; the list route also sends the
stored hash of an EST passphrase. The latest-bundle and ACME EAB operations return the private key and
the EAB secret through governed delivery. Get, update, delete, and the
operations on a profile's certificates first check that the profile belongs to
the stated project.

All nine operations are reached through executors the manifest classifies high
risk and PII-bearing, because every GET is audited and subject fields and
certificate contents can identify people.

## SSH Access administration

The thirty SSH tools cover pinned project inventory, exact authority, template,
host, and host-group lifecycles, plus certificate signing and issuance routes:

- `GET /api/v1/projects/:projectId/ssh-cas`
- `GET|POST /api/v1/ssh/ca[/:sshCaId]`
- `PATCH|DELETE /api/v1/ssh/ca/:sshCaId`
- `GET /api/v1/ssh/ca/:sshCaId/public-key`
- `GET /api/v1/projects/:projectId/ssh-certificate-templates`
- `GET /api/v1/ssh/ca/:sshCaId/certificate-templates`
- `GET|POST /api/v1/ssh/certificate-templates[/:certificateTemplateId]`
- `PATCH|DELETE /api/v1/ssh/certificate-templates/:certificateTemplateId`
- `POST /api/v1/ssh/certificates/sign`
- `POST /api/v1/ssh/certificates/issue`
- `GET /api/v1/projects/:projectId/ssh-hosts`
- `GET|POST /api/v1/ssh/hosts[/:sshHostId]`
- `PATCH|DELETE /api/v1/ssh/hosts/:sshHostId`
- `GET /api/v1/ssh/hosts/:sshHostId/{user-ca-public-key,host-ca-public-key}`
- `POST /api/v1/ssh/hosts/:sshHostId/issue-host-cert`
- `GET /api/v1/projects/:projectId/ssh-host-groups`
- `GET|POST /api/v1/ssh/host-groups[/:sshHostGroupId]`
- `PATCH|DELETE /api/v1/ssh/host-groups/:sshHostGroupId`
- `GET|POST /api/v1/ssh/host-groups/:sshHostGroupId/hosts[/:sshHostId]`
- `DELETE /api/v1/ssh/host-groups/:sshHostGroupId/hosts/:sshHostId`

CA creation sends the project ID in its one mutation. Internal creation
accepts the closed RSA-2048, RSA-4096, NIST P-256/P-384, and Ed25519 algorithm
set. External creation accepts a bounded matching public and unencrypted
private key pair. The OpenSSH public key is structurally parsed to prove its
exact RSA size, NIST curve, or Ed25519 family. OpenSSH, PKCS#1 RSA, SEC1 EC,
and PKCS#8 private keys are structurally parsed and must match that family.
The private key deserializes directly into a zeroizing value, is sent once to
Infisical; Infisical remains responsible for proving the two halves are the
same key. CA replacement is a complete name/status replacement. Results are
Infisical's JSON reply unchanged. Exact reads and writes first check that the
CA belongs to the stated project. The public-key tools return Infisical's text
in `publicKey`.

Template creation and full replacement use one closed issuance policy:
canonical name, positive canonical TTL and maximum TTL, bounded unique user
and host patterns, separate user/host certificate flags, and an explicit
custom-key-ID flag. Project-wide inventory uses the project-scoped route
directly. Creation requires an active same-project CA because its route is
keyed only by CA ID. Replacement sends every mutable field in one request so
omitted state cannot survive accidentally. Exact reads and writes first check
the stated project and CA.

Signing accepts one structurally parsed OpenSSH public key; issuance generates
one selected supported key pair and returns the private half in its own
result. Both operations check principals and key IDs for their form, then read
the CA and the template once each before one non-replayed mutation. The reads
check the stated project and CA and, for a requested key ID, that the template
allows one: Infisical replaces a key ID the template does not allow without an
error. It enforces the CA and template status, certificate types, allowlists,
and maximum TTL itself. An omitted TTL means the template's default. Infisical
remains the persistence, permission, and upstream-error authority; the MCP
neither retries these mutations nor translates Infisical failures into
synthetic success.

The pinned signing and issuance routes expose no template version or
conditional precondition, so the checks are not atomic with the mutation.

Host creation requires explicit active user and host CA IDs instead of
accepting Infisical's implicit defaults. Effective login mappings name their
direct or inherited source. Host replacement is a complete mutable-policy
replacement; inherited group policy remains visible but is not falsely treated
as host-controlled state.

Host-certificate issuance checks the stated project and that the linked host
CA is active, then performs one mutation that is never retried.

Host-group inventory carries host counts. Create and replace send one complete
group name and login policy. Membership listing first checks that the group
belongs to the stated project. Add and remove check both the group and host in
parallel, perform one bodyless mutation, and return Infisical's host record.

All thirty operations are reached through executors the manifest classifies
high risk and PII-bearing; Infisical audits their GETs and their mutations
change SSH trust or issuance policy. They carry CA names and public-key
comments, plus template user and host
allowlists, requested principals, hostnames, login mappings, group names, and
certificate key IDs can identify people or systems. The capability ledger marks
the JWT-only `sshHosts.globalInventory.read` and
`sshHosts.userCertificate.issue` capabilities unavailable; there is no generic
method, URL, key, or policy escape hatch.

## Code-signer operations

The twenty-three `codeSigners.*` tools implement the operational and governance signer surface from the
pinned v0.160.12 Certificate Manager router:

- `GET /api/v1/cert-manager/signers`
- `GET /api/v1/cert-manager/signers/:signerId`
- `POST /api/v1/cert-manager/signers`
- `PATCH /api/v1/cert-manager/signers/:signerId`
- `DELETE /api/v1/cert-manager/signers/:signerId`
- `PATCH /api/v1/cert-manager/signers/:signerId/status`
- `POST /api/v1/cert-manager/signers/:signerId/certificate/reissue`
- `GET /api/v1/cert-manager/signers/:signerId/certificate`
- `GET /api/v1/cert-manager/signers/:signerId/public-key`
- `POST /api/v1/cert-manager/signers/:signerId/sign`
- `GET|POST /api/v1/cert-manager/signers/:signerId/{users,identities,groups}`
- `PATCH|DELETE /api/v1/cert-manager/signers/:signerId/{users,identities,groups}/:memberId`
- `GET /api/v1/cert-manager/signers/:signerId/{effective-users,effective-identities}`
- `GET /api/v1/cert-manager/signers/:signerId/permissions`
- `GET|PUT /api/v1/cert-manager/signers/:signerId/approval-policy`
- `GET|POST /api/v1/cert-manager/signers/:signerId/requests`
- `POST /api/v1/cert-manager/signers/:signerId/requests/pre-approve`
- `POST /api/v1/cert-manager/signers/:signerId/requests/:requestId/revoke`
- `GET /api/v1/cert-manager/signers/:signerId/operations`

Results are Infisical's JSON reply unchanged. Every operation on a signer first
reads it and checks that it belongs to the stated project.

Creation accepts either an existing certificate of the project or a fresh
certificate from an internal CA; Infisical checks that the certificate can sign
code, following the pinned
[signer service](https://github.com/Infisical/infisical/blob/v0.160.12/backend/src/services/signer/signer-service.ts).
Issuance from a CA and reissue first check that the CA is internal: external-CA
issuance and reissue remain explicit unavailable capabilities.

Direct member administration accepts only user, machine-identity, or group UUIDs
and built-in signer roles. Effective membership expands groups into users and
identities. Effective permissions are returned in Infisical's packed form,
including conditions.

Approval-policy replacement is complete rather than patch-like. Approval
requests must ask for a finite signing count, a finite time window, or both;
Infisical checks them against the policy and checks approvers and grantees
against the signer's members. Operation history includes data hashes, client
metadata, and error text.

Update rejects an empty change and distinguishes omission from clearing. Signing
accepts canonical padded base64 containing at most 128 decoded bytes, held in
zeroizing buffers. Digest mode accepts only exact SHA-256, SHA-384, or SHA-512
lengths for RSA PKCS #1 v1.5 or ECDSA; RSA-PSS requires message mode. Each
mutation is attempted once. Public-key export reports the algorithm as Infisical
does, which names `RSA_4096` for any RSA key.

The operational and governance tools together form the complete signer surface
described above. All twenty-three operations are reached through executors the manifest
classifies high risk and PII-bearing: reads create audit events, mutations alter
or use signing authority, and signer subjects, certificate contents, client
metadata, or submitted data may identify people.

## Audit-log discovery

`auditLogs.list` uses the pinned `GET /api/v1/organization/audit-logs` route,
which accepts the dedicated Machine Identity's access token. It forwards a
bounded offset and limit and optionally filters by exact project, environment,
principal family, client family, normalized secret path, bounded secret key,
canonical event types, and one complete canonical UTC range. Infisical accepts
a range of at most three calendar months. Environment, secret-path, and
secret-key filters require an exact project and either no event filter or at
least one of the pinned secret-event types for which Infisical applies those
metadata filters.

Each item is Infisical's audit record unchanged, including the actor and event
metadata.

Infisical creates a `view-audit-logs` event whenever offset zero is requested.
The tool therefore advertises `readOnlyHint: false`, `idempotentHint: false`,
and `destructiveHint: false`; the behavior is documented rather than hidden
behind an inaccurate read-only annotation. `server_capabilities` reports
`auditLogs.read` available. This PII-bearing, externally observable operation is
reached through `infisical_readAudited`, which the manifest classifies high
risk. Its upstream GET is attempted
only once and is never automatically replayed after authentication rejection.

## Dynamic-secret configuration and lease lifecycle

The lifecycle foundation uses the pinned v1 dynamic-secret routes.
`dynamicSecrets.list` and `dynamicSecrets.get` address one exact project slug,
environment slug, and normalized absolute secret-tree path. Lease list adds one
canonical dynamic-secret name; lease get, renew, and revoke use one canonical
lease UUID. Infisical's configuration and lease GET handlers each record an
audit event. All four discovery tools therefore advertise `readOnlyHint:
false`, `idempotentHint: false`, and `destructiveHint: false`, send the upstream
GET once, and never replay it after authentication rejection.

Results are Infisical's JSON reply unchanged. With a single configuration,
Infisical sends the stored provider inputs, including the provider password;
they stay in the reply unless the caller passes `delivery: "reference"`, which
moves them to a file. The two unpaginated upstream collection routes return local pages
honoring positive requested counts, within the upstream response byte bound.
These operations are reached through executors the manifest classifies high
risk; lease external-entity identifiers are PII-bearing.

`dynamicSecretLeases.renew` requires an explicit whole-second TTL from 60
through 315576000 and sends the mutation once. The `force` flag of
`dynamicSecretLeases.revoke` defaults to false and is reserved for provider
cleanup failure. It is destructive and also sent once.

`dynamicSecrets.update` applies exactly one change: a canonical rename, a
complete default/optional-maximum lifetime replacement, or changed provider
inputs (`kind: "providerInputs"`). Omitted provider inputs keep their stored
value, and Infisical validates the supplied ones. Lifetime ordering is
validated before the first upstream call. The pinned service probes the stored
provider connection on every update, even when provider inputs are unchanged,
so the tool is non-idempotent and never replayed. It does not accept metadata
or username templates.

Ordinary `dynamicSecrets.delete` revokes existing provider leases before
removing the configuration; `force: true` instead removes Infisical tracking
without requiring provider cleanup. The force flag is independent and defaults
to false. Both paths are destructive and sent once.

`dynamicSecrets.create` accepts the `sqlDatabase` provider tag with a complete,
closed input object for PostgreSQL, MySQL, Oracle, Microsoft SQL Server, SAP
ASE, or Vertica. Connection identifiers, password requirements, TLS settings,
and direct/gateway/gateway-pool routing are bounded before the first upstream
call. Explicit Oracle password policies retain the pinned 30-character maximum;
the other SQL clients accept the provider's 250-character maximum. Creation,
renewal, and revocation SQL templates accept only the pinned
plain placeholders appropriate to each operation; nested or unknown template
expressions are rejected locally. These templates are privileged SQL executed
by Infisical against the configured database. Both configuration mutations and
credential lease creation are reached through executors the manifest classifies
high risk.

Infisical addresses a configuration by name only. If someone deletes and
recreates it during a `providerInputs` change, the change applies to the new
one.

`dynamicSecretLeases.create` optionally accepts a bounded TTL and returns
Infisical's reply: the lease, its configuration, and the generated credential
in `data` (`DB_USERNAME` and `DB_PASSWORD`). Before the irreversible lease
POST, the server performs the pinned observable configuration GET and checks
that the target is a SQL configuration. Because lease creation executes the
configured privileged SQL, it advertises `destructiveHint: true`.

`server_capabilities` reports configuration/lease reads, provider-neutral
settings updates, SQL-database creation, configuration deletion, SQL lease
creation, lease renewal, and lease revocation available. Creation and
credential leases for non-SQL providers are explicitly unavailable. No generic
JSON passthrough is exposed.

Machine-identity authentication is intentionally limited to Universal Auth,
Token Auth, and Kubernetes Auth. The capability catalog explicitly reports AWS
IAM, GCP, Azure, OIDC, JWT, LDAP, OCI, Alibaba Cloud, TLS Certificate, and
SPIFFE authentication administration as unavailable and not implemented. No
generic provider-auth passthrough is exposed.

Collection inputs default to offset 0 and limit 50 and accept positive explicit
counts. Local collection pages honor the requested count. Native upstream pages
clamp to the pinned endpoint's supported maximum: 1,000 for audit logs and
project identity memberships, and 100 for the other native paginated endpoints.
Each page reports `requestedLimit`, `effectiveLimit`, and `returned`, and returns
the next validated offset with the original requested limit when another page
exists. Offset bounds, response byte bounds, and delivery restrictions still
apply. Resource reads
require exact validated project IDs, environment slugs, and absolute normalized
secret-tree paths where applicable. Upstream failures become tool-level errors
with a fixed safe category; API failures also include their status and any
validated request ID. Response bodies are never forwarded.

### Structured execution errors

A known operation called through its correct executor reports execution and
argument failures with `isError: true`. Both `structuredContent.error` and the
matching JSON text carry `category`, `operation`, `effect`, `recovery`, and
`correction`. A safe `fieldPath`, validated `requestId`, and bounded
`retryAfterSeconds` appear when available. Inspect the error before interpreting
the operation's success schema. `types_describe` accepts `executionError` for
the error object's schema.

`recovery` distinguishes correcting arguments, waiting, inspecting configuration,
and reconciling an uncertain result. Pacing guidance never authorizes automatic
mutation replay. A generic upstream 404 is `notFound`; it does not establish that
an API route is unavailable. Compiled omissions remain capability-discovery facts.

`effect: "notStarted"` means the final action was not initiated, as with a
failed capacity reservation or a failed check before a change.
`preflightObservationsPossible` is true when earlier preflight reads may have
created audit events, false when refusal is known to precede them, and omitted
when that phase is unknown. `effect: "unknown"` requires reconciliation;
transport failure, invalid responses, and post-execution delivery failures
cannot prove that nothing happened. Queue and authentication failures do not
erase possible earlier operation steps. Successful receipts retain their
existing `applied` or `approvalRequired` outcomes where those receipts apply.

Malformed executor envelopes, unknown operations, and wrong executor routing
stay protocol errors. Invalid sensitive values are never repeated in correction
text. Errors stay inline even when successful results request file delivery.

Typed argument errors identify the declared field with a JSON Pointer in
`fieldPath`, or its nearest declared parent when an input supplies an unknown
property. Corrections name missing required fields and include bounded declared
constraints or accepted properties. Submitted values and unknown property names
never appear in these corrections. Valid requests keep the same deserialization
and secret-transfer behavior.

## Project and environment administration

The product release pin and the route namespace are independent. For Infisical
`v0.160.12`, the current Machine-Identity-compatible project and environment
administration routes are under `/api/v1/projects`; the v2 project router in
that release is a deprecated compatibility surface. Other families use their
own current namespaces, including v2 secret imports and folders and v4 secrets.
Callers never select a route version; each typed operation fixes its canonical
method and path for the pinned release.

`projects.create` accepts every project kind exposed by the pinned API and
defaults both default-environment creation and deletion protection to true.
`projects.update` applies exactly one typed change per request: name,
description, slug, deletion protection, automatic capitalization, encrypted
secret-metadata enforcement, secret sharing, or point-in-time version limit. It
does not expose the secret-detection ignore-value array or deprecated snapshot
presentation setting. `projects.delete` uses the upstream soft-delete route,
and remains marked destructive because Infisical schedules later cleanup.
Upstream deletion protection is honored.

Environment tools use exact validated project and environment IDs. Create has a
bounded optional one-based position, and update changes exactly one of name,
slug, or position. Delete deliberately omits the upstream `hardDelete` query
parameter, so it can only soft-delete. Restore is a separate typed mutation for
a previously soft-deleted environment.

## Folder and tag administration

Folder tools use the pinned v2 route family. Get addresses one opaque folder
ID. Create requires an exact project, environment slug, parent path, and name;
Infisical may create missing parent segments as part of that request. Update
replaces the complete desired name and a required nullable description without
a racy read-before-write. Batch update accepts unique folder IDs under one
project and requires complete environment, path, name, and nullable description
state for every entry. Recursive resource removal is separately controlled by
`forceDelete`, which defaults to false.

Tag tools use the pinned v1 project route family. Get selects exactly one tag
by opaque ID or stable slug. Create requires a lowercase slug and defaults the
opaque upstream color string to empty. Update replaces the complete slug and
color without first reading mutable state. Delete uses the exact project and
tag IDs.

## Machine-identity and organization administration

Machine-identity tools use the pinned v1 identity route family, whose core
list, get, create, update, and delete operations accept Universal Auth identity
tokens. List requires one exact organization ID and applies bounded local
pagination because the upstream route returns every listable identity in one
response. Infisical leaves identities created inside a project out of that list
but still counts them in `totalCount`, which can therefore be larger than
`total`; find those identities with `projectIdentityMemberships.list`. Read
results are the identity's organization membership with the identity embedded.

Create defaults to the built-in `no-access` role and enables delete protection.
Supply a built-in or custom organization role slug in `role` on create or in
`change` as `{"kind":"role","role":"release-bot"}` on update. Update applies
exactly one name, role, or delete-protection change, avoiding a racy
read-before-write. Delete honors upstream delete protection, and is marked
destructive because Infisical also revokes the identity's authentication
tokens.

The pinned core organization read and administration routes accept user JWTs,
not Universal Auth identity tokens. `server_capabilities` reports
`organizations.read` and `organizations.admin` unavailable instead of routing
around the dedicated Machine Identity boundary.

## Project membership administration

The ten membership tools use the pinned v1 project routes and accept Universal
Auth identity tokens. All results are Infisical's reply unchanged. Infisical
returns the whole human list at once, so it is paginated locally.
Machine-identity membership listing forwards the validated offset and limit.

`projectUserMemberships.invite` accepts unique lowercase emails or usernames
and a complete set of permanent built-in or existing custom role slugs. Updates
replace the complete role set with permanent assignments without first reading
mutable state. Every omitted assignment, including a temporary role, is
removed, so they are classified as destructive. Human-user get, update, and
delete address the opaque membership ID. Machine-identity create, get, update,
and delete address the identity ID. Both families require an exact project ID;
all writes are sent exactly once.

Temporary membership roles cannot be created or scheduled through a generic
string boundary. Complete role replacement can remove an omitted temporary
assignment. `server_capabilities` reports
`projectMemberships.temporaryRoles.update` unavailable until relative durations
and start timestamps have a bounded, validated representation. Permanent
custom-role assignment is supported by slug, and the role discovery tools
provide the stable slugs needed for that workflow.

## Role discovery

Project and organization role operations use the pinned v1 role routes.
Organization operations use the authenticated identity’s organization.
`projectRoles.list` and `organizationRoles.list` apply bounded local pagination
to the upstream complete collections. Exact reads include permission rules and optional condition expressions.

Infisical generates fresh IDs and timestamps for built-in project roles on
each request and uses documented dummy IDs for built-in organization roles.
Only the `id` of a custom role can be used in later calls.

## Custom role changes

Use `infisical_destroy` for create, update and delete in both role families.
Infisical checks the machine identity’s authority and applicable plan features.
Project operations require `projectId`. Create requires a name, slug and
permissions. Names and descriptions each accept up to 255 characters. Use the
custom role's `id` from list or get as `roleId` for updates and deletion. On deletion
Infisical checks for existing assignments.

A patch can change the name, slug, description or permissions. Updates reject
the creation field `permissions`. Omit `replacePermissions` to preserve access.
An array in `replacePermissions` replaces every rule for all assignees, including
deny rules. Send `replacePermissions: []` to clear all permissions. Read the role
again before submitting a replacement to avoid discarding concurrent changes.
Infisical offers no conditional update on these routes.

For example, to allow issuance from one certificate profile, include the
following rule in the complete permission set.

```json
{"subject":"certificate-profiles","action":["issue-cert"],"conditions":{"slug":"runner-mtls"}}
```

The server checks the condition fields, operators and deny flags that Infisical
could otherwise discard. Infisical validates subject and action combinations.
If the returned role differs from the requested permissions, check the current
role before submitting another change.

## Groups and memberships

Groups belong to the authenticated organization. `groups.list` paginates
locally. Member and project lists use upstream pagination. A project with a
null `joinedGroupAt` is unassigned. Use `groups.get` to inspect the current
organization role. Create and update accept a built-in or custom role slug.
Omitted update fields are preserved. Use the exact username for user membership changes and the identity
ID for machine identities.

Project group creation and update take complete, permanent role assignments.
Update removes omitted roles, including temporary ones. Deleting the membership
removes the group from that project and leaves the group itself intact.

`organizationGroupMemberships.list` and `organizationGroupMemberships.get`
return group assignments in the authenticated organization, including linked
groups owned by a parent organization. Upstream requires a user JWT for
writes to this membership resource.

## Identity project additional privileges

The six `identityProjectAdditionalPrivileges` tools use the pinned v2 route
family, which accepts Universal Auth identity tokens for list, get by ID, get
by slug, create, update, and delete. Each call states the owning project and
target machine identity. Results are Infisical's JSON reply unchanged; the
pinned response serializer leaves the project and identity fields out of it.
Exact-ID and slug reads first find the resource in the collection of the
stated project and identity. Slug reads also require the stable project slug
used by the upstream route.

Permission inputs require a subject and at least one action. Infisical v2
remains authoritative for the subject-specific action and condition union, so
new pinned permission subjects remain representable without an arbitrary HTTP
or request-body escape hatch.

Creation supports permanent grants and temporary relative grants with a
positive duration and a validated UTC activation timestamp in
`YYYY-MM-DDTHH:MM:SSZ` form. A rule with `inverted: true` denies its actions.
Update replaces the slug and complete lifetime; permissions are preserved when
omitted and completely replaced when supplied. Supplying an empty set removes
all rules. Update and delete first read and validate the immutable project and
identity scope through the scoped collection before sending their single
mutation. Capabilities report read, create, update, and delete as available;
user-specific additional privileges remain outside this Machine-Identity
boundary because their pinned route is JWT-only. The capability catalog reports
`userProjectAdditionalPrivileges.read` and
`userProjectAdditionalPrivileges.admin` unavailable rather than implying that
the absent tools can be reached through another surface.

## Universal Auth administration

The Universal Auth family uses the pinned v1 routes under
`/api/v1/auth/universal-auth/identities/{identityId}`. Results are Infisical's
JSON reply unchanged. Attach sends token and lockout settings. Update changes
lifetimes, the use limit, lockout policy or one list of trusted IP addresses
at a time.

Universal Auth, Token Auth and Kubernetes Auth accept `accessTokenTrustedIps`
on attachment. Universal Auth also accepts `clientSecretTrustedIps`. Each field
takes a non-empty list of IPv4 or IPv6 addresses or CIDR networks. Omit a
field on attachment to use Infisical's defaults. On update, use the list's
name as the change kind and supply all desired ranges. For example,
`{"kind":"accessTokenTrustedIps","ranges":["192.0.2.0/24","2001:db8::1"]}`
replaces the access token list and preserves all other settings.

Infisical returns extra metadata for each address. Very large lists can exceed
the upstream response limit (`INFISICAL_API_MAX_RESPONSE_BYTES`, default 2 MiB)
on both writes and reads. A write may have succeeded even if its response was
too large. Check the configuration directly in Infisical before retrying.

Removing Universal Auth is destructive because it revokes the method's
credentials and derived tokens. Clearing lockouts changes an authentication
security control.

Client-secret lists are locally paged. Create is the only operation in this
family that returns the generated client secret, in `clientSecret`. Creation
requires the caller to state both TTL and use-limit settings explicitly,
including when intentionally selecting zero for no limit. Revoke requires
exact identity and credential IDs.

## Token Auth administration

The Token Auth family uses the pinned v1 routes under
`/api/v1/auth/token-auth`. Configuration get, attach, update, and removal use
one exact machine-identity ID. Attach requires callers to state TTL, maximum
TTL, and use-limit settings explicitly, including intentional zero values.
Update changes the two lifetime fields together, the use limit or the
access token trusted IP list. A zero maximum TTL means unlimited.

Results are Infisical's JSON reply unchanged. The pinned list route accepts
offsets only through 100, so a longer token list cannot be read past that
offset. Create is the only Token Auth operation that returns the generated
bearer, in `accessToken`. Update replaces one token name. Token revocation and
authentication-method removal are sent exactly once.

## Kubernetes Auth administration

The Kubernetes Auth family uses the pinned v1 routes under
`/api/v1/auth/kubernetes-auth/identities/{identityId}`. Results are
Infisical's JSON reply unchanged. It includes the stored token-reviewer JWT,
which takes the same `delivery` choice as a reveal.

Attach requires namespace and service-account names or patterns, an exact
token audience, and explicit token lifetimes and use limit. Supply `*` only
to allow every namespace or service-account name. Choose one review mode.

- In `api` mode (the default), provide an HTTPS `kubernetesHost` and
  `verifyTlsCertificate`. When verification is enabled, provide a PEM CA
  bundle. A reviewer JWT is optional. Use `gatewayId` or `gatewayPoolId`
  to route traffic through a gateway, or omit both to connect directly.
- In `gateway` mode, provide one gateway or pool UUID. The gateway uses its
  own service account. Infisical stores optional API settings for future use.

Update changes lifetimes, the use limit, trusted IPs, workload policy or
reviewer configuration. A `directReviewer` change configures API review and
explicitly preserves, replaces or clears the stored token. Omit both gateway
fields to return to direct routing. A `gatewayReviewer` change selects one
gateway or pool and preserves stored API credentials. Other changes leave
routing untouched. Removal revokes derived tokens.

## Secret response policy

`secrets.metadata.list` returns every field that Infisical sends for a secret,
including comment, metadata and tags, except the value. Where the reply carries
a value, `"secretValueFrom": "secrets.reveal"` stands in its place. The
high-risk `secrets.reveal`
operation requires a precise project, environment, path, and secret identity
and returns one current shared-secret value to the authorized MCP caller.
Imports and reference expansion are always disabled. That reveal tool exists
specifically to transmit a secret: with inline delivery its structured JSON and
compatibility text necessarily contain the value, and with reference delivery
the value moves out-of-band instead. Neither representation is logged or
persisted by this server.

The other credential-bearing results are the explicitly documented one-time
outputs of `identityUniversalAuth.clientSecrets.create`,
`identityTokenAuth.tokens.create`, `dynamicSecretLeases.create`, and
`sshCertificates.issue`, the managed-key result of `certificates.issue`, the
managed-key result of `certificates.renew`, `secretImports.values.read`,
`secretRotations.sql.generatedCredentials.get`, `kms.decrypt`,
`kms.keys.privateKey.reveal`, `kms.keys.privateKeys.bulkReveal`,
`certificates.bundle.reveal`, `certificates.privateKey.reveal`,
`certificateProfiles.latestActiveBundle.reveal`, and
`certificateProfiles.acmeEabSecret.reveal` operations. `dynamicSecrets.get`,
`create`, `update`, and `delete` return the stored provider inputs,
`identityKubernetesAuth.get`, `attach`, `update`, and `remove` return the stored
token-reviewer JWT, and `certificates.import` returns the submitted private key.
No result outside these
named operations and `secrets.reveal` contains a generated credential, private
key, decrypted plaintext, or current shared-secret value.

Each of these operations takes an optional `delivery` argument. When the server
is deployed with its reveal transfer plane, delivery defaults to `reference`:
the result replaces its sensitive fields with a `secretFile` reference whose
envelope — the sensitive fields exactly as they would have appeared inline —
is fetched out-of-band through `files/authorizeDownload` and consumed by a
single download. `delivery: "inlineValue"` restores the inline result, and is
the only way to receive a value in-band on such a deployment. Without the
plane, delivery defaults to `inlineValue` and `reference` is refused before any
upstream call. The four `dynamicSecrets` operations named above default to
`inlineValue` on every deployment.

The write direction mirrors this. `secrets.create` and `secrets.update` take
exactly one of `secretValue` (inline, unchanged) and `secretValueFile`.
`certificates.import` takes `certificateFile` plus optional `privateKeyFile` and
`certificateChainFile`; it has no inline material fields. Each file field is an
opaque reference uploaded out-of-band through `files/authorizeUpload` or
`prepare_upload`, resolved single-use and never echoed. On a deployment without the plane, these fields
are refused before an upstream call. Other secret-bearing write inputs remain
inline-only.

Every executor also takes an optional `resultDelivery` argument. `file` stages
the operation's whole structured result as an out-of-context envelope and
returns one fixed wrapper shape — the operation name plus a `resultFile`
reference — so the response type stays a function of the request rather than of
the payload; a host reads the staged result selectively instead of receiving it
in context. `inline` (the default) returns the complete result. Without the
plane, `resultDelivery: "file"` is refused before any upstream call. Tool
errors are always returned inline.

The pinned `v0.160.12` secret-version listing route accepts user JWTs but not
Universal Auth identity tokens. `server_capabilities` therefore reports version
history as unavailable for this deployment instead of routing around the
Machine Identity boundary. Version mutations remain out of scope until
Infisical exposes a compatible authenticated contract.

Create, update, and delete results are Infisical's reply with the secret or
approval-request record. Infisical's v4 reply repeats the value; the result has
`"secretValueFrom": "secrets.reveal"` in its place. All four
workflows require exact project, environment, normalized path, and secret name
coordinates and currently act only on shared secrets. Error messages refer to
field names and upstream request IDs, never field values.

Batch create, update, and delete accept unique names under one exact project,
environment, and normalized path. They reject empty or duplicate-name batches
before authenticating upstream. Batch update always selects Infisical's
`failOnNotFound` mode so a missing target cannot silently become a create.
Batch results treat values the same way.

Secret-import tools manage mappings, never imported values. List is locally
paginated because the pinned upstream route returns the complete exact-scope
collection; the response-byte limit still bounds that fetch. Get uses one
validated opaque import ID. Create requires complete destination and source
coordinates in the same project and forces replication off. Update replaces the
complete source coordinate or moves the mapping to a one-based position between
1 and 100,000; partial source updates are rejected so direct-cycle validation
does not require a racy read before the write. Results are Infisical's reply.

`secretImports.values.read` returns every secret, with its value, that the
imports of one scope bring in, grouped by source as Infisical sends them and
delivered inline or by reference like `secrets.reveal`. Replication resync
and supported point-in-time recovery routes accept user JWTs, not Universal Auth identity tokens, so capabilities
report them unavailable. The older snapshot rollback route accepts an identity
token but is deprecated and always rejects requests; the server does not
advertise a nonfunctional rollback tool.

Infisical v0.160.12 does not expose an atomic version precondition on the v4
update, delete, or batch routes. The server therefore does not perform a racy
read-then-write check or claim compare-and-swap protection. Each mutation is
sent exactly once against the validated target or scope; callers must account
for the possibility of a concurrent change.

## Gateway classifications

The checked-in manifest enumerates the published catalog in its canonical order:
the five local discovery tools and the four executors. Repository tests fail if
an entry is missing, duplicated, reordered, assigned the reserved `medium`
class, or given side-effect, risk, or PII metadata that contradicts the reviewed
rules below.

- local discovery — `server_info`, `server_capabilities`, `operations_list`,
  `operations_describe`, `types_describe`: `risk: low`, `side_effects: false`,
  `pii: false`. They contact nothing and return build metadata, capability
  descriptions, or schemas.
- the four executors — `infisical_read`, `infisical_readAudited`,
  `infisical_write`, `infisical_destroy`: `risk: high`, `pii: true`.
  `side_effects` follows the read-only annotation, so it is false only for
  `infisical_read`.

The executors are classified this way because the gateway authorizes on the tool
name and cannot see which operation a request carries. An executor is therefore
classified for the most sensitive thing it can reach: `infisical_read` serves
both `projects.list` and `secrets.reveal`, so it takes the classification of the
reveal.

That is coarser than the per-operation classification this catalog carried
before the operations moved behind executors. Nothing is under-classified, but a
principal permitted to read is permitted to reveal, and the confinement rule
restricting every Infisical tool to one group is what holds that line rather
than the risk class. Restoring per-operation authorization requires the gateway
to classify on the operation argument, which is tracked in the gateway
repository.

A repository test asserts that no operation is reachable through an executor
classified below it, so an operation added at any tier cannot acquire a weaker
class than the executor serving it.

No tool is classified `medium`, which the gateway reserves against use. Tool
annotations remain descriptive hints; the gateway's Cedar policy is the actual
authorization control.

## Coverage accounting

The checked-in [API coverage matrix](api-coverage.md) maps every documentation
page in the pinned Infisical API snapshot to its owning MCP family and exact
capability. Every non-deprecated endpoint is classified as implemented,
deferred, intentionally omitted with a reason, or superseded by a newer
semantic workflow. The generated CSV retains the HTTP method and route for
endpoint-level audit.

CI rejects snapshot count drift; document, method, or route signature drift;
unmapped or multiply mapped active endpoints; non-GET operations assigned to a
read-only capability; unknown capability IDs; disposition/capability-state
mismatches; dirty tagged source checkouts; and hand-edited generated output.
The normal gate reconstructs the documentation subtree from a minimal Git
repository, verifies its version tag resolves to the pinned upstream commit, and
executes the registry serialized by `server_capabilities`. Refreshing the
snapshot therefore cannot silently add or change an upstream endpoint,
capability, or provider family outside the MCP product contract.
