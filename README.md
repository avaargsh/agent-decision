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
