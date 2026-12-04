# Metadata Ledger V5 integration gate (draft)

The private metadataLedgerRow codec is not a database migration, database
commit, signed receipt, or authorization endpoint. Do not mount it.

Proposed separate table: metadata_decision_records; preserve canonical bytes in
BYTEA with a 32768-byte maximum. Persist schema_version, tenant_id,
invocation_id, plan_hash, observation_sha256, record_sha256, created_at and
payload. Use a tenant/invocation primary key. Enforce the schema version,
digest syntax, nonempty identifiers and payload bounds. Do not write the old
SRE decision_records or emit decision.recorded.v1 events.

Before registering migration 0005:
- Extend both MigrateInSchema and VerifyInstalledCatalogInSchema with exact
  checksummed migration history; preserve V1-V4 bytes.
- Extend catalog verification for table, types, constraints, indexes, RLS
  policies, mutation triggers (UPDATE/DELETE/TRUNCATE) and schema ownership.
- Extend role attestation, provisioning and all real LOGIN regression fixtures.
  SELECT/INSERT only for authorized application roles; no dispatcher access.
  RLS must bind SESSION_USER to the migrator-owned tenant login mapping AND the
  transaction-local tenant GUC. GUC alone is not authentication.
- Use bound PostgresStore.beginTenantTx; reject unbound stores. Independently
  resolve observations before attempting a write; use ON CONFLICT DO NOTHING,
  then read the existing row inside the transaction. Same observation replays
  the original record; changed observations fail closed. Verify the full
  payload and index columns before exposing any record. No result on commit
  error, including ambiguous commit outcomes; retry through fresh resolution.
- Prove fresh install, V4 upgrade, catalog drift rejection, two real application
  LOGINs, dispatcher denial, concurrent same/different-observation writers,
  rollback and byte-for-byte retrieval in PostgreSQL. Confirm legacy SRE and
  outbox tests still pass.

No receipt, Permit, production SQL or live DataHub capture is released by
this slice. A separately verified commit receipt and revocation/PEP gates
remain required.

## Candidate transaction slice

The SQL candidate is deliberately in internal/decision/testdata, not the
registered migrations directory. The private saveOrGetMetadataCandidate
method uses bound LOGIN transactions, verifies the actual stored row before
commit, and returns no result if commit fails. The PostgreSQL test applies
candidate DDL to a disposable V4 schema and exercises eight concurrent writers,
conflicting observations, two distinct LOGINs, forged GUC denial, append-only
triggers and legacy outbox separation. This is not production provisioning.
Catalog/role attestation must still be extended before registering V5 or
connecting a service endpoint. Real test execution must be observed in CI.

## Commit failure and catalog shape slice

A deferred PostgreSQL constraint trigger injects an actual COMMIT failure,
then verifies that the store returns no record and the database contains no
row. A successful retry uses the same invocation. A third actual LOGIN is
mapped as dispatcher: bound tenant writes fail, direct SELECT lacks ACL,
and an intentionally granted SELECT still cannot bypass RLS by forging GUC.
The persisted BYTEA is compared directly with the first committed envelope.

A private catalog shape verifier checks exact column count/types/nullability,
owner, FORCE RLS, PUBLIC ACL absence, primary key, CHECK count, policy and
mutation trigger shape. Test-only DDL drift probes weaken FORCE RLS, disable
a trigger, add a column/policy, and grant PUBLIC access; restoration must
pass. CHECK and policy expression equivalence, handler body, runtime ACLs
and registered V5 history remain separate mandatory gates. Do not treat
structural proof as full attestation or enable a production writer.

## Exact CHECK and mutation handler proof

Candidate catalog proof pins all eight reviewed PostgreSQL 16 CHECK
expressions and the V1 immutable trigger handler body and attributes.
The actual database test changes a CHECK to true under the same name and
replaces the trigger function without changing its OID; both must fail
and restoration must pass. The dedicated verbose PostgreSQL workflow step
requires an explicit PASS marker, not an environment-dependent test skip.
Exact deparser output must still be validated on the current head; RLS
predicate equivalence, effective ACLs and migration registration remain HOLD.

## Candidate RLS and role ACL proof

Pin both PostgreSQL 16 RLS predicates to the reviewed deparsed expression,
with layout normalization only; same-name OR true changes must fail. Verify
the new relation's effective table and column ACLs on actual pinned LOGINs,
including role mapping, ownership, forbidden mutation and grant options.
Test two application logins and one dispatcher, including column-only grants,
grant-option drift and missing required privileges. This helper is not the
complete V4/V5 role audit; full allowlist integration and checksummed migration
registration remain blocked until exact-head real PostgreSQL proof.

## Registered V5 opt-in (unpublished)

0005_metadata_decision_records.sql now lives in embedded migrations. The
private migration and read-only attestation entrypoints share the existing
transaction, advisory lock and exact checksummed history. Legacy V4 entrypoints
remain unchanged in behavior and reject V5 as an unknown future version.
V5 full role audit extends the existing allowlist and effective ACL proof in
one transaction, rather than permitting the new table as an unreviewed grant.
The existing real PostgreSQL test upgrades a V4 schema, re-enters V5,
rejects V4 readers/migrators on V5 and detects V5 history corruption. No
production CLI or service enables V5; deployment wiring remains HOLD.

## Upgrade acceptance and legacy stress fixture synchronization

A mandatory PostgreSQL test now covers fresh V5 and actual V4-to-V5 upgrade
with an existing committed DecisionRecord and leased Outbox event. Compare
complete stored JSONB rows and V1–V4 migration history before/after, verify
idempotent legacy replay, and exercise an independent restricted attestor
LOGIN (history/catalog read only, no payload read or DDL). The legacy-data
fixture uses the disposable schema owner for seeding/replay; it is not a
production credential or deployment proof.

Investigation of Core CI 47061921951 found an unguarded deferred DROP/CREATE
in the TRUNCATE restoration worker while read-only attestors can still run.
All worker cleanup mutations now take the same catalogGate as normal DDL.
The old fail-closed checks and concurrent unrelated DDL remain unchanged.
This is a concrete fixture race consistent with the observed failure; the
exact historical interleaving and current-head GREEN require verification.

## Private committed receipt candidate

The private commitMetadataReceipt path signs a canonical Ed25519 envelope
only after saveOrGetMetadataCandidate returns successful COMMIT. The signature
has a dedicated domain, pinned issuer and public-key digest, tenant,
invocation, plan, full observation and record hashes, and record creation
time. Same committed record and issuer/key produce identical bytes; record
creation time is not a claim about signing time or database commit time.
Verifier requires a separately trusted key/issuer and independent observation
and record. Tests cover actual COMMIT failure (no wire), committed replay,
conflict, wrong key/issuer, changed authority, alternate record, invalid
signature and noncanonical/unknown fields. This is a historical attestation,
not live authorization. Key custody/rotation, revocation, fresh authority
resolution at service boundary, independent consumer verification and
EngageGuard Permit/PEP are still required. No route or release is enabled.

## Pinned receipt signer and immutable trust snapshot

Replace raw per-call issuer/key arguments with a private constructed signer.
The deployment snapshot pins one tenant, issuer, one active signing key, and
up to 16 unique active/verify-only/revoked public keys. Copy input key bytes,
reject inconsistent private keys, and accept verification only for active or
verify-only allowlisted keys. Rotation re-signs the same committed record
with the new active key; prior receipts verify only while explicitly retained.
A revoked or unknown key and mismatched tenant fail closed. Real PostgreSQL
fixture exercises rotation, deterministic replay, no new record, defensive
copies and cross-tenant denial; unit cases cover malformed configuration.
This is a static snapshot model, not a live key registry, monotonic epoch or
production KMS, and cannot revoke already-issued receipts at a stale consumer.
No runtime caller may supply the signer configuration or key. Service wiring,
consumer interoperability and revocation propagation remain mandatory.

## In-process monotonic receipt authority

A private authority now owns the current immutable trust snapshot and positive
revision. Updates require exact CAS and contiguous increment, same tenant and
issuer, and retention of all historical key states. Verify-only cannot become
active again and revoked tombstones cannot be removed or reactivated. Newly
introduced keys must be active. The bounded 16-key history fails closed at
capacity pending durable tombstone governance. A signer handle is bound to
one revision; issuance holds a read lock for its bounded transaction/signature
while installation holds a write lock. Verification uses the current snapshot.
Tests cover competing CAS updates, stale revisions, skipped versions, removal,
reactivation, rotation, and revoked receipt rejection through the authority.
This is process-local only: a restart can load an old snapshot without a
trusted durable anchor, and other processes can remain stale. No assertion
about network delivery after revocation, production key custody or Permit.

## Durable trust history candidate (not registered)

Add canonical sorted public-key snapshots, domain-separated SHA-256 chain,
externally pinned genesis and minimum checkpoint, and append-only PostgreSQL
history with unique tenant/issuer/revision. Load reconstructs all bounded
revisions through the existing monotonic state machine; exact CAS uses a
unique revision insert across independent connections. Test covers duplicate
genesis, concurrent winners, stale CAS, restart, irreversible revocation,
mutation guards, checkpoint rollback and payload substitution. Private keys
are never persisted. Limits: 256 revisions and 16 retained keys; fail closed.
The SQL is testdata only, with owner fixture credentials. No registered V6,
role/catalog proof, externally durable checkpoint custody, production signer
fencing, or cross-instance live refresh yet. A stale external pin cannot
detect rollback of newer unpinned history or privileged chain replacement.

## Restricted trust history LOGIN candidate

The test-only trust history now has a separate owner-managed LOGIN mapping
and RLS policies scoped by authenticated SESSION_USER, tenant and issuer.
A publisher may SELECT/INSERT history; a reader may only SELECT. Both can
read only their own mapping. The store requires a pinned actual LOGIN and
checks identity, mapping and effective per-column privileges on each read
or append transaction. Raw SQL cross-issuer writes and reader writes are
also denied by RLS (even if the reader is mistakenly granted INSERT).
Two independently connected publisher pools exercise CAS; a distinct reader
loads the checkpoint. Tests add ACL drift, cross-issuer denial and restoration.
Owner credentials remain only for DDL and explicit corruption injection.
This does not register V6, attest exact policy/constraint expressions or
all other schema privileges, or provide durable external checkpoint custody.

## Trust history exact catalog candidate

Check both candidate relations in the same authenticated read/append
transaction: reviewed columns and types, ownership, primary key shape,
constraint counts and eight exact CHECK predicates, three exact RLS policies,
PUBLIC table/column ACL denial, all three append-only triggers and the shared
V1 mutation handler. Nine actual DDL weaken/restore cases exercise the reader
path. Restore triggers before simulating missing history or payload corruption
checks so catalog and hash-chain denial are tested independently. PostgreSQL
16 exact deparser values still need current-head execution. This is not full
schema role allowlisting, registered V6 migration, an atomic privileged DDL
fence or externally durable checkpoint custody.

## Trust role global effective access audit

Reuse the legacy runtime's unreviewed relation/routine/external namespace
checks in the trust LOGIN transaction, with a disjoint two-relation allowlist.
Trust publisher/reader cannot have effective rights on DecisionRecord,
Metadata Ledger, Outbox or any other relation, sequence or callable routine.
The old V4/V5 runtime allowlist remains unchanged and excludes trust tables.
Eight real grant/revoke regressions cover legacy business tables, V5 ledger,
column grants, views, sequences, PUBLIC SECURITY DEFINER EXECUTE, external
relation rights and external schema CREATE. Exact-head execution remains
required. V6 is still not registered; external checkpoint custody and
cross-process signer fencing remain separate gates.

## Registered V6 opt-in (unpublished)

Move the reviewed trust history DDL into 0006 embedded migrations. Explicit
private V6 entrypoints reuse the transaction/advisory lock, contiguous
checksummed history and V4/V5/V6 catalog checks. Legacy V4/V5 entrypoints
still reject future migration versions; no service or CLI automatically
upgrades. Mandatory real PostgreSQL tests cover fresh V6, restricted
history-only attestor, V6 checksum and trigger drift, actual V5-to-V6
upgrade, byte-preserved committed metadata and V1–V5 history, idempotent
replay, and reciprocal runtime/trust role isolation. Trust LOGIN transactions
still require separate role proof and do not themselves read migration
history; deployment must run the independent V6 catalog gate. No production
upgrade, external checkpoint custody or cross-instance issuance fence.

## Independent checkpoint database candidate

A separately provisioned PostgreSQL database holds append-only confirmed
revision/digest history with distinct publisher and reader LOGINs. The
publisher confirms an explicitly proposed exact head only after replaying
history against the prior checkpoint, then uses unique revision CAS. Recovery
requires exact head equality and reads the checkpoint twice; missing or
unconfirmed history, stale CAS and rollback behind a confirmed head deny.
The existing mandatory PostgreSQL test provisions two real databases in one
cluster, tests concurrent confirmation and independent reader recovery, and
simulates history rollback while checkpoint remains intact. This proves
logical database separation, not separate infrastructure/administrator
custody or production checkpoint catalog/role attestation. The fixture has
one tenant/issuer; multi-tenant checkpoint RLS, physical isolation, signed
publication, cross-instance signing fence and service wiring are not proved.
Neither a second read nor a hash chain prevents coordinated privileged
rollback of both databases. No production release is enabled.

## Checkpoint scoped LOGIN and exact catalog candidate

Move checkpoint DDL to a separate reviewed test fixture. Add owner-managed
LOGIN mapping, self-only mapping read, FORCE RLS on checkpoint history and
publisher-only INSERT. Bind the actual LOGIN scope and verify exact reviewed
relation/primary key/CHECK/policy/trigger/handler definitions in each checkpoint
transaction. Reuse global effective-access audit with a disjoint checkpoint
allowlist, and revoke PUBLIC function EXECUTE. Tests exercise direct cross-tenant
and cross-issuer writes, reader INSERT drift/RLS, FORCE RLS, trigger and policy
drift, column PUBLIC grants and extra relation access. Previous digest syntax
and chain continuity remain enforced in application replay. Fixture still uses
one cluster and unregistered installation SQL, not a production checkpoint
migration or independent administrator custody. No cross-database atomic fence.

## Checkpoint-bound receipt issuance candidate

Add a private receipt gate requiring independently bound checkpoint and
history reader pools. Signer handles pin the confirmed revision/digest;
recover before and after each real ledger commit/signature, reject changed
or unavailable heads and return no wire on failure. Verification likewise
uses freshly observed confirmed trust before and after verification. Existing
raw helpers remain internal fixtures, not a production route. The mandatory
dual-database test provisions an actual V5 application LOGIN and exercises
receipt issuance, unconfirmed rotation denial, old signer rejection,
verify-only history, revoked receipt denial, same-record replay and rollback.
This is a sampled, non-atomic fence: concurrent changes between observations
or after the final check can still race; a row can commit before final denial.
No independent administrator custody, transport fence, live Permit or service
wiring is claimed. Current-head CI required.

## Deterministic in-flight revocation regression

Extend the mandatory dual-database test with a new invocation, a deferred
PostgreSQL constraint trigger and an independently held advisory xact lock.
Wait for the exact application LOGIN and lock identity to appear as an
ungranted advisory lock in pg_locks. Confirm revision 3 while the real
revision-2 signing transaction is blocked at COMMIT, then release the lock.
Require ErrAuthorityRejected, no receipt bytes and no created flag, and
independently verify the committed record digest in the ledger. Rebind the
current signer and replay the original committed record without insertion.
This tests a concrete observed in-flight revision change (revocation of the
historical key while the active key stays unchanged), not atomic revocation
or transport fencing. No production test hook or weakened assertion.

## Linearizable checkpoint issuance fence candidate

Checkpoint reads used for issuance hold a PostgreSQL transaction-level shared
advisory lock keyed by the canonical JSON tuple (tenant, issuer). Every
checkpoint INSERT acquires the matching exclusive lock through an attested
BEFORE INSERT trigger; the publisher API also acquires it before reloading
history and appending the confirmed head. Thus direct INSERT cannot bypass
serialization. The receipt path holds the shared transaction across the real
Decision ledger commit, post-commit trust-history revalidation and a synchronous
delivery callback. A concurrent confirmation waits; an unconfirmed history
suffix observed before delivery causes denial, and an idempotent retry after
confirmation can replay the durable row. The mandatory PostgreSQL test proves
the publisher is actually waiting in pg_locks while the signer is blocked at
Decision COMMIT, then verifies no bytes are delivered and the publisher
proceeds after the signer releases the fence. This coordinates only actors
using the same Checkpoint PostgreSQL authority and callback contract. Network
failure after partial writes, database failover/lock loss, independent
administrator compromise, and Guard/PEP effect fencing still need separate
validation. No production HTTP handler or rollout is enabled.

The PostgreSQL regression also acquires a shared scope fence through the
reader LOGIN, attempts a raw publisher INSERT (without calling the store API),
observes the publisher waiting in pg_locks, releases the reader transaction,
and confirms the trigger resumes the insert. The test rolls the raw INSERT
back, proving serialization without changing the checkpoint chain.

## Independent Checkpoint V1 installation

The independent Checkpoint database now has an embedded, checksummed V1 SQL
migration, distinct from Decision V1-V6. The private installer requires an
explicit existing schema and distinct deployment database name pins, acquires
a transaction-level installation lock, refuses to adopt nonempty unversioned
schemas, and checks the exact installed migration history and live catalog
before commit. Re-entry is verification, not repair. The read-only attestor
requires SELECT only on checkpoint_schema_migrations and catalog visibility;
runtime publisher and reader LOGINs receive no history grant. The real
receipt integration fixture uses the installer instead of loose SQL. The
old unversioned fixture is not an approved upgrade source. A future migration
must explicitly register a new version and a validated upgrade; there is no
V1-to-V2 upgrade or automatic legacy adoption in this change. Database name
pins are not physical infrastructure identity. No production CLI or HTTP
route enabled.

## Checkpoint install / attestation command

The standalone `cmd/metadata-checkpoint` binary exposes two explicit modes:

- `METADATA_CHECKPOINT_MODE=install`: use a dedicated installation owner
  credential to apply or verify the independent V1 migration.
- `METADATA_CHECKPOINT_MODE=attest`: use a separate restricted LOGIN with
  SELECT only on `checkpoint_schema_migrations` and USAGE on the schema; this
  mode is read-only and never repairs or migrates.

Both modes require `METADATA_CHECKPOINT_DATABASE_URL`,
`METADATA_CHECKPOINT_SCHEMA`, `METADATA_CHECKPOINT_DATABASE_NAME`, and
`DECISION_DATABASE_NAME`. The command verifies that the connected database
matches the Checkpoint name pin and rejects equal Checkpoint/Decision names.
It does not print DSNs or underlying database errors. The names are configuration
pins only: they do not prove distinct hosts, clusters, cloud accounts, TLS
identities, backup custody or administrator boundaries. Deployment must
provision and independently verify those controls. No Kubernetes manifest,
production endpoint, service startup or release enablement is included.


Checkpoint V1 migration history is itself append-only: UPDATE, DELETE and
TRUNCATE are rejected by dedicated triggers, and the read-only attestor verifies
all three enabled trigger definitions, exact CHECK constraints, primary-key
index, table shape, and the absence of PUBLIC CREATE on the dedicated schema.
It also rejects unexpected application relations or routines in that schema.
The V1 SQL is still pre-release draft material; its checksum may be finalized
before any production installation. Once installed in an environment, a changed
migration checksum is drift and is never auto-repaired.
