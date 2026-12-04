# Metadata Receipt Service — deployment candidate

Status: **pre-release candidate / Draft PR #84 / production HOLD**.

This command assembles the existing Decision metadata candidate, signed historical
commit receipt, independent Checkpoint V1, and mTLS transport. It is not an
authorization service and does not issue EngageGuard Permits.

## 1. Runtime contract

- `GET /healthz`: unauthenticated liveness only.
- `GET /readyz`: mTLS client identity check, Decision catalog attestation,
  application-role audit, Checkpoint migration/catalog attestation, and current
  checkpointed signing-key confirmation.
- `POST /v1/metadata/receipts`: accepts only `run_id` and `invocation_id`.
  Tenant and issuer are deployment-pinned. First durable commit returns HTTP
  201; an exact idempotent replay returns HTTP 200. The signed receipt JSON is
  returned directly with `Cache-Control: no-store`.

Every POST repeats the deployment catalog/role checks and Runtime/ACP live
resolution. The service holds a shared Decision migration advisory lock
`(71004,1)` across catalog verification, commit and synchronous delivery.
Checkpoint transactions hold the shared Checkpoint migration lock `(71003,1)`;
the V1 installer takes its exclusive counterpart. Decision migrations 0005
and 0006 also take the exclusive Decision lock.

The receipt response is synchronously written while both the shared Decision
migration fence and the Checkpoint trust fence are held. A receipt is historical
commit evidence, not current authorization, approval, a Permit, or proof that a
protected effect executed.

## 2. Database topology and credentials

Provision four separate PostgreSQL connection pools:

| Pool | Database | LOGIN contract |
|---|---|---|
| Application | Decision DB | tenant-mapped application role; read/insert only on the reviewed Decision ledgers |
| Trust History Reader | Same Decision DB | tenant/issuer-scoped read-only trust-history role |
| Catalog Attestor | Same Decision DB | SELECT on `schema_migrations` only; no effective access to other schema relations |
| Checkpoint Reader | Separate Checkpoint DB | read-only checkpoint LOGIN; SELECT on migration ledger and scoped checkpoint tables |

Application, History Reader and Catalog Attestor must resolve to the same
Decision database name and the same pinned server-certificate SHA-256 identity,
but use distinct LOGINs. Checkpoint must have a different database name and a
different pinned server-certificate identity.

All four DSNs must use PostgreSQL TLS with:
- `sslmode=verify-full`;
- an explicit trusted CA file (`sslrootcert`);
- a client certificate and private key (`sslcert`, `sslkey`).

The service enforces TLS 1.3, hostname/CA verification and an exact SHA-256
fingerprint of the PostgreSQL server leaf certificate. The Checkpoint server
fingerprint must differ from the Decision server fingerprint.

**Boundary:** distinct TLS server identities and database names are strong
endpoint-separation checks, but do not independently prove separate physical
clusters, cloud accounts, administrators, network failure domains or backup
custody. Those require infrastructure-level evidence and deployment review.

## 3. Secret and environment contract

Use a secret manager or mounted secret files. Do not commit private keys,
passwords, DSNs, client certificates or production CA bundles.

| Variable | Meaning |
|---|---|
| `LISTEN_ADDR` | HTTPS listener; defaults to `:8443` |
| `METADATA_TENANT_ID`, `METADATA_ISSUER_ID` | deployment-pinned tenant and receipt issuer |
| `DECISION_SCHEMA`, `CHECKPOINT_SCHEMA` | existing reviewed schemas |
| `APPLICATION_DATABASE_URL` | Decision application LOGIN DSN |
| `TRUST_HISTORY_DATABASE_URL` | Decision trust-history reader LOGIN DSN |
| `CATALOG_ATTEST_DATABASE_URL` | Decision read-only catalog attestor DSN |
| `CHECKPOINT_READER_DATABASE_URL` | independent Checkpoint reader LOGIN DSN |
| `DECISION_DB_SERVER_CERT_SHA256` | 64-character lowercase SHA-256 of Decision DB server leaf certificate |
| `CHECKPOINT_DB_SERVER_CERT_SHA256` | 64-character lowercase SHA-256 of Checkpoint DB server leaf certificate |
| `RECEIPT_GENESIS_PUBLIC_KEY_FILE` | raw 32-byte Ed25519 genesis public key |
| `RECEIPT_SIGNING_PRIVATE_KEY_FILE` | raw 64-byte Ed25519 currently active private key |
| `METADATA_CAPABILITY_FILE` | JSON for the exact enrolled `CapabilityRef` |
| `METADATA_TOOL_BINDING_SHA256` | deployment-pinned tool binding digest |
| `RUNTIME_ORIGIN`, `RUNTIME_SPIFFE_ID` | Runtime HTTPS origin and exact server SPIFFE ID |
| `ACP_ORIGIN`, `ACP_SPIFFE_ID` | ACP HTTPS origin and exact server SPIFFE ID |
| `AUTHORITY_CA_FILE` | CA bundle for Runtime and ACP |
| `AUTHORITY_CLIENT_CERT_FILE`, `AUTHORITY_CLIENT_KEY_FILE` | outbound mTLS client identity |
| `INBOUND_SERVER_CERT_FILE`, `INBOUND_SERVER_KEY_FILE` | HTTPS server certificate and private key |
| `INBOUND_CLIENT_CA_FILE` | trust bundle for inbound mTLS callers |
| `INBOUND_CLIENT_SPIFFE_ID` | one exact permitted client SPIFFE URI |

The genesis public key is immutable across signing-key rotations. Rotate only
the active private key after a new trust snapshot has been durably appended and
its independent Checkpoint has been confirmed. Startup fails if the configured
active private key is not present and active in the recovered trust history.

Example DSN shape (inject credentials through the secret manager):

```text
postgres://ROLE:PASSWORD@DB_HOST:5432/DB_NAME?sslmode=verify-full&sslrootcert=/run/secrets/db-ca.pem&sslcert=/run/secrets/client.crt&sslkey=/run/secrets/client.key
```

## 4. Startup and release gates

The executable is `go run ./cmd/metadata-receipt` (or the built binary).
Startup fails closed unless all of the following pass:

1. Each PostgreSQL pool establishes TLS 1.3 and verifies the configured leaf
   certificate pin.
2. Application, History Reader, Catalog Attestor and Checkpoint Reader are
   distinct provisioned LOGINs with the required database bindings.
3. The catalog attestor has SELECT-only access to `schema_migrations` and no
   effective access to other relations in the Decision schema.
4. Decision V1–V6 and Checkpoint V1 migration/catalog attestations pass.
5. Trust history reconstructs from the independently configured genesis key
   and the Checkpoint matches the exact current history head.
6. The active signing private key matches the current checkpointed trust state.
7. Runtime and ACP endpoints have distinct HTTPS origins and SPIFFE identities.

No migration is applied by the receipt service. Schema installation and
role provisioning remain separate operator tasks. Run Decision migrations
0005/0006 transactionally so their exclusive advisory locks remain held for
the full DDL transaction. Restrict privileged DDL to the reviewed migration
runner; arbitrary manual DDL that bypasses the lock contract is outside the
fence and remains a release blocker.

## 5. Remaining production work

- Run against real Runtime and ACP deployments with production mTLS identities.
- Verify DB server-certificate rotation, client certificate rotation and trust
  bundle rollout/revocation procedures.
- Prove independent infrastructure custody for Decision and Checkpoint.
- Run end-to-end delivery, replay, process restart, database failover and
  concurrent trust-revocation tests in the deployment environment.
- Integrate receipt verification into EngageGuard. A historical receipt alone
  must never authorize a protected effect; the PEP must re-check current
  authority and enforce its own synchronous effect fence.

Until these gates are independently reviewed, PR #84 remains Draft and
production release remains HOLD.
