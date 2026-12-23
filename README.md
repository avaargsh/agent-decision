# Agent Decision

Go-first Decision Intelligence Core for Open Agent Infrastructure.

Agent Decision turns authenticated, evidence-backed context into deterministic and auditable decision records. The initial vertical is read-only SRE incident investigation planning.

## Responsibilities

- Validate versioned DecisionRequest contracts.
- Bind requests to a trusted tenant and caller principal.
- Verify externally owned context, evidence, and capability snapshots.
- Run a replaceable, versioned decision strategy.
- Persist an idempotent DecisionRecord and a bounded read-only PlanCandidate.
- Abstain explicitly when evidence or required capabilities are missing.

## Explicit non-goals

Agent Decision does not own Agent, Session, or Run lifecycle; workflow orchestration; approval state; capability authorization; credentials; execution permits; or tool execution. Agent Control Plane owns Tenant/Agent/Session/RunIntent identity and policy bindings; Agent Runtime creates and owns Run identity and durable execution semantics; EngageGuard owns action authorization and trusted execution; Agent Decision consumes a Runtime-issued Run ID and proposes only. The ACP/Runtime RunIntent-to-Run mapping remains a proposed cross-repository contract pending owner sign-off.

## Go implementation

- Core domain and strategy SPI: `internal/decision`
- PostgreSQL persistence: `internal/decision/postgres_store.go`
- HTTP transport: `internal/api`
- Decision Ledger query API: `GET /v1/decisions/{decision_id}` and `GET /v1/runs/{run_id}/decisions`
- Development entry point: `cmd/agent-decision`
- Database migration: `migrations/0001_create_decision_records.sql`
- Architecture contract: `docs/architecture.md`
- Cross-repository integration contract: `docs/architecture/integration-contract.md`
- Delivery roadmap: `docs/roadmap.md`
- OpenAPI 3.1 contract: `api/openapi.yaml`
- JSON Schema compatibility artifacts: `api/schemas/` (request, record, page, and problem)

The default `sre-readonly-v1` strategy emits a deterministic all-or-nothing plan using metrics, logs, and change-history read capabilities. Missing evidence or capabilities produces an explicit abstention. Strategy output is independently checked by the core for read-only safety invariants.

## Development

```bash
go test -race ./...
go vet ./...
go run ./cmd/agent-decision
```

Install, build, test, and local server failures: [troubleshooting guide](docs/operations/TROUBLESHOOTING.md).

If port 8080 is occupied, run `go run ./cmd/agent-decision --port 8081`. Use
`--port 0` to select a free port and read the loopback address from the startup log.

PostgreSQL integration tests run when `DATABASE_URL` is set. The CI workflow provisions PostgreSQL 16 and exercises the migration, tenant-scoped idempotency, replay, conflict detection, and concurrent inserts.

Ledger reads require a trusted principal and are scoped to the principal's tenant, agent, and session. Run listings use bounded cursor pagination with descending `(created_at, decision_id)` ordering.

The development server binds to loopback and fails closed for decision requests until a trusted principal resolver and authoritative snapshot verifier are configured. Sample requests and the local curl result are in `examples/sre-readonly/README.md`. The in-memory store is for tests and local development only. Production deployment must apply the migration and use a restricted database role; the durable store enforces atomic tenant-scoped idempotency.


## Kubernetes policy baseline

A starter OPA/Rego policy bundle checks rendered Deployment candidates for privileged execution, host namespace sharing, non-root execution, resource requests/limits and immutable image digests. Run it with the pinned Conftest image:

```bash
docker run --rm -v "$PWD:/project:ro" -w /project openpolicyagent/conftest:v0.71.1 test --policy ./policy/kubernetes testdata/kubernetes/hardened-deployment.yaml
```

CI also verifies that an unsafe init container is rejected even when the regular application container is compliant. The policy bundle is currently a standalone deterministic preflight artifact. It is not yet invoked by the Decision API, and it does not calculate probabilistic risk or expected loss.


## PostgreSQL catalog preflight (Draft integration)

The migrator owns `decision.MigrateInSchema(ctx, db, approvedSchema)`; the restricted application must **never** run migrations. Independently verify a deployed PostgreSQL 16 schema after migration and before enabling writes, using a read-only database role:

```bash
DECISION_ATTEST_DATABASE_URL="$READONLY_POSTGRES_DSN" DECISION_ATTEST_SCHEMA=public go run ./cmd/decision-catalog-attest
```

For a durable HTTP service, explicitly compose `api.NewCatalogGuardedHandler` using `decision.VerifyInstalledCatalogInSchema` on the same approved database/schema. `GET /readyz` and each `POST /v1/decisions` are denied while the catalog check fails; `GET /healthz` remains liveness-only. The default `cmd/agent-decision` is an **in-memory development entrypoint**, not that production composition. The separately enabled local trusted-turn mode below uses the durable store without authorizing protected effects. See `docs/operations/postgres-runbook.md` for privilege bounds, schema-pinned application connections, limitations and still-open production/G02/G05 gates.

For the Runtime-owned internal Decision Turn endpoint, `decision.NewTenantPoolStore` constructs a bounded `decision.TenantPoolStore` from deployment-owned LOGIN pins and a pool-opener callback. It returns the `Store` plus `Close` lifecycle contract, reserves the dispatcher identity against tenant reuse, and verifies each tenant pool's database/LOGIN/Role OID and mapping. The opener still owns secret retrieval, dedicated credentials, TLS server/cluster verification, and schema-pinned settings on every physical connection; the constructor does not create the dispatcher pool, run migrations, or start an HTTP listener. Compose `api.NewTrustedTurnHandler` with this Store, `decision.LiveAuthority`, and an independent `decision.VerifyInstalledCatalogInSchema` attestor. This is a composition building block, not a production server; production deployment, dispatcher wiring, restore evidence and G02/G05 gates remain open.

### Isolated trusted-turn process (local development)

Start the same binary with an explicitly owner-private JSON file and a numeric
loopback port: `agent-decision -port 8446 -trusted-turn-config /private/turn.json`.
There is no default authority or automatic migration. Use only a disposable
local database named `decision_dev` (or a dedicated `decision_` fixture), not
shared or deployed infrastructure. The operator first installs the existing
ledger migrations and provisions separate application, read-only attestor and
reserved dispatcher LOGIN identities. The application LOGIN must be mapped in
`decision_tenant_logins` to the exact tenant. The dispatcher pin is reserved,
not opened. All LOGIN pins contain `Database`, `RoleName`, `RoleOID` from the
actual independently provisioned cluster.

The private configuration has these fields:

| Fields | Meaning |
|---|---|
| `tenant_id`, `schema` | Exact tenant and approved ledger schema. |
| `app_dsn`, `attestor_dsn` | Distinct explicit PostgreSQL URLs at `127.0.0.1:<port>/decision_dev?sslmode=disable`, with their own LOGIN passwords. |
| `app_login`, `attestor_login`, `dispatcher_login` | Independently supplied database/LOGIN/role OID objects. |
| `runtime`, `acp` | Exact `Origin` (HTTPS numeric loopback) and `SPIFFEID` pins. |
| `acp_key`, `evidence` | Base64 Ed25519 ACP public key, and independently provisioned `EvidenceAuthorityPin` objects (`Endpoint`, `Scope`, `PublicKey`). Use the real Run-scoped `EvidenceSourceScope`, with `MaxAge`/`MaxLifetime` in nanoseconds; no fabricated or wildcard evidence. |
| `outbound_ca`, `outbound_cert`, `outbound_key` | PEM paths for Decision client authentication to the three authority owners. |
| `server_cert`, `server_key`, `client_ca`, `runtime_peer` | Server key pair, separate Runtime client CA and exact authorized Runtime workload SPIFFE ID, all independently provisioned. |
| Optional `guard` | Object with `port`, `peer`, `server_cert`, `server_key`, `client_ca`. A separate loopback TLS listener for the existing Guard Plan verification endpoint; distinct server certificate and Guard peer are mandatory. |

Only the existing reference-only internal turn endpoints and, if explicitly configured,
the separate Guard Plan verification endpoint are available, with real TLS 1.3
client authentication. Runtime and Guard cannot use each other’s endpoint. The bound attestor checks
identity and effective ACL/catalog at startup and each request; the tenant
store pins the application database/LOGIN/role OID and rechecks the tenant
mapping in each ledger transaction. No plaintext task goes through the turn
request and no fallback to the in-memory store occurs if composition fails.
This creates or revalidates a bounded rule-only decision record; it does not
issue an EngageGuard Permit, invoke a model or execute an MCP action.
The optional `DECISION_TRUSTED_TURN_BIN` in the cross-repository live fixture
exercises this actual executable against independently authenticated authority
services and disposable PostgreSQL, not a replacement mock Decision handler.

### Isolated independent metrics source (local development)

The existing independent evidence registry can now be operated through the
same binary. This is a **source-owned observation**, not an Agent tool grant,
an ACP publication authority, a Guard Permit, or a protected effect. The
configured source owner supplies a reviewed Run/service scope and fixed queries;
the caller of an Agent cannot select them. The supported source is the
existing SRE Agent Go `verify-sli` collector with a numeric loopback Prometheus
endpoint. It does not replicate the collector or its SLI evaluator.

Two separate invocations use separate owner-private configurations:

- `agent-decision -trusted-source-config /private/collect.json` runs one
  bounded observation, signs the exact collector output with the independent
  source key, and inserts it into the existing append-only registry.
- `agent-decision -port 8447 -trusted-source-config /private/read.json`
  hosts the existing `POST /internal/v1/evidence:read` endpoint under TLS 1.3
  mutual authentication. The reader has the pinned public key, **not** the
  signing key. It checks the exact Decision SPIFFE principal, expected
  reference, source scope, current revocation and freshness.

Only a disposable local PostgreSQL database with name beginning
`decision_source_` and a separately owned existing schema beginning
`source_` are accepted. The source migration owner must first provision the
existing `evidenceauthority.Install` schema (see the real integration fixture);
the binary never creates or upgrades a database, grants access, approves
actions, or bootstraps a production source. Use independent dedicated
`source_*` LOGINs with actual OID pins, no elevated role flags, inherited
memberships, database/schema/table ownership, CREATE privileges or delegated grant options. Expected grants:

- Publisher: schema USAGE; SELECT on both registry tables; INSERT only on
  `evidence_publications`.
- Reader: schema USAGE; SELECT only on both tables.
- Revoker: separately provisioned, uses existing append-only
  `Registry.Revoke`; never serves the read endpoint or holds the source
  signing key.

The local publisher rechecks its LOGIN and ACLs after collection and before
publication. The local reader checks its login and expected table/schema
privileges on each valid peer/request before reading the registry. These checks are not
complete production PostgreSQL catalog/cluster attestation. Configure
`postgres://source_reader:...@127.0.0.1:5432/decision_source_dev?sslmode=disable`
only for disposable loopback testing, and use mode 0600 config/key files.

The shared JSON fields in both configurations are:

```json
{
  "schema": "source_payments",
  "dsn": "postgres://source_publisher:LOCAL_PASSWORD@127.0.0.1:5432/decision_source_dev?sslmode=disable",
  "login": {"Database":"decision_source_dev","RoleName":"source_publisher","RoleOID":12345},
  "scope": {
    "TenantID":"tenant-a","AgentID":"sre-agent",
    "RunID":"11111111-1111-4111-8111-111111111111",
    "Service":"payments","ResourceRef":"service:payments",
    "SourceID":"payments-sli","Source":"sre-agent-prometheus-sli",
    "SourceVersion":"1.0.0","EvidenceType":"metrics","SchemaVersion":"1.0.0",
    "MaxAge":60000000000,"MaxLifetime":120000000000
  },
  "public_key":"BASE64_OF_THE_INDEPENDENT_RAW_32_BYTE_ED25519_PUBLIC_KEY"
}
```

The actual operator provisions the Run/scope and role OID; the values above are
examples only. Durations in `scope` use Go's JSON nanoseconds. The collector
configuration additionally includes `collect_sli`:

```json
{
  "binary":"/private/trusted/sre-agent",
  "binary_sha256":"REPLACE_WITH_64_LOWERCASE_HEX_DIGEST",
  "signing_key":"/private/source-ed25519.key",
  "reference":"payments-sli-observation-1",
  "reference_out":"/private/isolated-output/ref.json",
  "prometheus":"http://127.0.0.1:9090",
  "latency_query":"max(checkout_request_latency_seconds)",
  "traffic_query":"sum(rate(checkout_requests_total[5s]))",
  "age_query":"max(time()-timestamp(checkout_request_latency_seconds))",
  "max_latency_seconds":0.05,
  "min_traffic_rps":0.1,
  "max_sample_age_seconds":10,
  "window_seconds":4,"step_seconds":1
}
```

Use the independently verified raw 64-byte Ed25519 private key file matching
the pinned public key (not PEM), the trusted, SHA-256-pinned installed binary (the Linux process executes the verified inode through an inherited file descriptor rather than resolving the path again),
and a fresh output path in an operator-controlled 0700 directory. The source
owner must verify that the Prometheus origin, service identity and queries
actually correspond to the reviewed source scope. Do not use shared or
production metric endpoints. Scope validity is not a Run execution grant.

The reader configuration uses its own actual reader LOGIN pin and has a
`read` object instead of `collect_sli`, with
`peer`, `server_cert`, `server_key` and `client_ca`. Do not provide the
private signing key or collector settings to the reader. Use the existing
Decision `EvidenceAuthorityPin` configuration for the exact reader HTTPS
origin, server SPIFFE, source public key and source scope.

Observation receipt checks include exact three queries, window/step and
thresholds, finite configured values, raw-response digests and a healthy or
unhealthy completed collector result. UNKNOWN is not signed or published. A
create-only, synced local attempt marker precedes any actual source request.
The exact reference is synced before registry insertion. If commit/ACK is
uncertain, query the independently authenticated reader with that **exact
saved reference**; a file alone is not a proof. Reusing an existing source
reference (including a revoked one) is refused before collection. Do not
remove the marker or automatically retry; a new explicitly reviewed
observation requires a new reference and output. This is local one-shot
reservation and immutable publication, not cross-host exactly-once execution.

Real native acceptance (run without production credentials): use a freshly
provisioned local PostgreSQL 16 database `decision_source_fixture`, build both
this binary and the exact SRE Agent `88f8b062210f7aa720dcbe7f367449bce7a33aeb`
Go CLI with Go 1.27.5, and supply independently verified official Prometheus
3.17.0 Linux amd64 executable (archive SHA-256
`9a73a05033c76ccec9dba2285eabdd897d347186908fa79417356f915fdb9427`):

```sh
go build -trimpath -o /private/agent-decision ./cmd/agent-decision
DECISION_SOURCE_FIXTURE_DSN='postgres://postgres:LOCAL_ONLY@127.0.0.1:5432/decision_source_fixture?sslmode=disable' \
DECISION_SOURCE_BINARY=/private/agent-decision \
DECISION_SOURCE_SRE_BIN=/private/sre-agent \
DECISION_SOURCE_PROM_BIN=/private/prometheus \
go test -race -count=1 -v -run '^TestLocalSourceBinaryRealSLIRegistry$' ./cmd/agent-decision
```

The test provisions only isolated source roles/schema and a disposable
exporter, scrapes actual Prometheus samples with the native collector,
checks source bytes against known fixture values, recovers the exact proof
through a restarted independently authenticated read process, and rejects
actual ACL drift, wrong peer, foreign Run, revoked reference, actual
Prometheus outage, and repeated collection. The final result is one immutable publication plus one revocation.
No production data, access, remediation or model inference is performed.

The existing cross-repository Golden Path may additionally opt into the native
SLI source using the exact SRE and official Prometheus binaries. The real
recovered Runtime Run/Turn supplies the source scope; actual latency and
request-rate metrics are scraped from the same deliberately failing isolated
checkout service. Separate publisher/reader processes use the existing source
registry. Logs and change observations retain their original separately scoped
HTTP fixture capture. Decision recovery and the four independent Guard
authorities verify the actual signed source proof, and source revocation denies
fresh verification. This is pre-Decision source evidence, not an executed
post-Decision MCP tool or a Permit.
