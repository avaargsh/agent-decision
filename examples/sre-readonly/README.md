# First decision: `sre-readonly-v1`

Two complete `DecisionRequest` documents for the default read-only SRE strategy:

- `plan-request.json` has metrics, logs, and change evidence. The strategy returns `PROPOSED` with three read-only steps.
- `abstain-missing-logs.json` is the same shape with the logs evidence removed. The strategy returns `ABSTAINED` and `MISSING_REQUIRED_LOGS_EVIDENCE`, with no steps.

`go test ./examples/sre-readonly/` loads both files, checks them against `api/schemas`, and posts them through `api.NewHandler`. `cmd/agent-decision` does not.

## What `go run ./cmd/agent-decision` accepts

The development binary listens on `127.0.0.1:8080` and stores records in memory (`decision.NewMemoryStore`). It does not open PostgreSQL and does not read `DATABASE_URL`.

It constructs the handler with a nil principal resolver and a nil snapshot verifier:

```go
service := decision.NewService(decision.NewMemoryStore(), nil)
handler := api.NewHandler(service, nil)
```

No header, environment variable, or flag supplies a tenant or caller. `Principal` comes from a trusted resolver (an OIDC or mTLS gateway), not from the JSON body. `CallerID` must be `agent-runtime`. `identity.agent_id` and `identity.session_id` must match that principal, and every `evidence_refs[].tenant_id` must match `principal.tenant_id`.

Context, capability, and evidence fields are claims until `AuthorityVerifier.VerifyDecisionInputs` checks ownership, digests, attestation, expiry, and revocation. These files are schema-valid claims. Their `sha256` values are SHA-256 of the labels below, not an Agent Control Plane attestation.

Because both dependencies are nil, this binary answers decision routes with HTTP 401 before it reads the body. A resolver without a verifier would instead return HTTP 503 `AUTHORITY_UNAVAILABLE` for a new invocation. This example does not add a bypass for either gate.

The requests were written for this principal, which only the example test injects:

| Field | Value |
| --- | --- |
| `tenant_id` | `tenant-checkout` |
| `subject_id` | `runtime-checkout` |
| `agent_id` | `checkout-agent` |
| `session_id` | `session-checkout-1` |
| `caller_id` | `agent-runtime` |

## Terminal 1

Start the server and leave it in the foreground:

```bash
go run ./cmd/agent-decision
```

Captured startup line (2026-12-02, listener `127.0.0.1:8080`):

```text
2026/12/02 01:16:10 agent-decision dev server on 127.0.0.1:8080; decision calls fail closed until auth and ACP verification are configured
```

`GET /healthz` on that process returned HTTP 204 with an empty body. The decision routes below did not.

## Terminal 2

Post the plan request:

```bash
curl -sS -D - -H 'Content-Type: application/json' \
  --data-binary @examples/sre-readonly/plan-request.json \
  http://127.0.0.1:8080/v1/decisions
```

Captured response (Date and Content-Length omitted; Content-Length was 88):

```text
HTTP/1.1 401 Unauthorized
Content-Type: application/json

{"error":{"code":"UNAUTHENTICATED","message":"trusted principal resolver is required"}}
```

Post the abstention request:

```bash
curl -sS -D - -H 'Content-Type: application/json' \
  --data-binary @examples/sre-readonly/abstain-missing-logs.json \
  http://127.0.0.1:8080/v1/decisions
```

Same HTTP 401 body as the plan post. The server does not create a `decision_id`.

Fetch the decision id that the handler test records for `plan-request.json`. The route checks the principal before it looks up an id, so the result is 401 rather than 404:

```bash
curl -sS -D - \
  http://127.0.0.1:8080/v1/decisions/dec_962064bb32d36df29efc20a11fc99e8a5a6e85140316dc0dfac92553c84ba5bd
```

Same HTTP 401 body.

List decisions for the plan run:

```bash
curl -sS -D - \
  http://127.0.0.1:8080/v1/runs/run-checkout-1/decisions
```

Same HTTP 401 body.

List decisions for the abstention run:

```bash
curl -sS -D - \
  http://127.0.0.1:8080/v1/runs/run-checkout-missing-logs/decisions
```

Same HTTP 401 body. All five curls exited 0.

## Handler result for the same files

`go test ./examples/sre-readonly/` posts each file to the real `api.NewHandler` with an in-memory store, the principal in the table above, and a test verifier that returns success. That verifier does not check digests or revocation, and it is not wired into `cmd/agent-decision`. A deployment verifier can still reject these claims.

The test observed HTTP 201 for the first plan post and HTTP 200 for an exact replay of the same body. The trimmed plan record below is from that 201 body. `created_at` on that run was `2026-12-02T01:15:41.162942864Z` and is omitted here because it is the process clock. Evidence envelopes and snapshot objects echoed the request and are omitted. The test checks the full body against `api/schemas/decision-record.schema.json`.

```json
{
  "decision_id": "dec_962064bb32d36df29efc20a11fc99e8a5a6e85140316dc0dfac92553c84ba5bd",
  "tenant_id": "tenant-checkout",
  "subject_id": "runtime-checkout",
  "agent_id": "checkout-agent",
  "session_id": "session-checkout-1",
  "run_id": "run-checkout-1",
  "invocation_id": "checkout-latency-1",
  "request_sha256": "84dadd68d70115b7261db90556f423e631335ae1aff82b7b307572e0b95c2997",
  "strategy_version": "sre-readonly-v1",
  "status": "PROPOSED",
  "reason_codes": [],
  "plan": {
    "plan_id": "plan_b9bdd0dd70927a26cd546473804c0af5",
    "schema_version": "decision.v1",
    "steps": [
      {
        "step_id": "step_bfab73a427530cc689ae4cb7",
        "kind": "OBSERVE_METRICS",
        "capability": { "id": "sre.metrics.read" },
        "target_ref": "checkout-api",
        "evidence_refs": [{ "source_id": "metrics-checkout", "ref": "metrics-checkout-1" }],
        "read_only": true
      },
      {
        "step_id": "step_64c3a8798bc9d9e825d3cef5",
        "kind": "INSPECT_LOGS",
        "capability": { "id": "sre.logs.read" },
        "target_ref": "checkout-api",
        "evidence_refs": [{ "source_id": "logs-checkout", "ref": "logs-checkout-1" }],
        "read_only": true
      },
      {
        "step_id": "step_37f5adbcd28224eb9a9bf966",
        "kind": "CORRELATE_CHANGE",
        "capability": { "id": "sre.changes.read" },
        "target_ref": "checkout-api",
        "evidence_refs": [{ "source_id": "changes-checkout", "ref": "change-checkout-1" }],
        "read_only": true
      }
    ],
    "plan_hash": "9209448e7a4b3e6302211a7a75b28d7b7bab8e65021846fb0a38bc25bab673b7"
  }
}
```

`GET /v1/decisions/dec_962064bb32d36df29efc20a11fc99e8a5a6e85140316dc0dfac92553c84ba5bd` returned HTTP 200 and that same `decision_id` and `status`. `GET /v1/runs/run-checkout-1/decisions` returned HTTP 200, one item, and no `next_cursor`:

```json
{
  "items": [
    {
      "decision_id": "dec_962064bb32d36df29efc20a11fc99e8a5a6e85140316dc0dfac92553c84ba5bd",
      "status": "PROPOSED",
      "run_id": "run-checkout-1",
      "invocation_id": "checkout-latency-1"
    }
  ]
}
```

The abstention post returned HTTP 201. `created_at` on that run was `2026-12-02T01:15:41.165886152Z`.

```json
{
  "decision_id": "dec_76e077662fea4ada4ddd14945b85bff2b36c353c2d48674a9f0f430d0834a635",
  "tenant_id": "tenant-checkout",
  "run_id": "run-checkout-missing-logs",
  "invocation_id": "checkout-latency-missing-logs",
  "request_sha256": "3257fd6b1112fc74eb481e35730b403a4fdeb8812ad5000a6cc516e161e2ec6f",
  "strategy_version": "sre-readonly-v1",
  "status": "ABSTAINED",
  "reason_codes": ["MISSING_REQUIRED_LOGS_EVIDENCE"],
  "plan": {
    "plan_id": "plan_3e31d5ebfd4029829e80ee736baffd42",
    "schema_version": "decision.v1",
    "steps": [],
    "plan_hash": "1dc2e417143b38fe24c16b4645633e035a7b1fbceb52e6135de9886d66621427"
  }
}
```

`GET /v1/decisions/dec_76e077662fea4ada4ddd14945b85bff2b36c353c2d48674a9f0f430d0834a635` returned that abstention. `GET /v1/runs/run-checkout-missing-logs/decisions` returned one `ABSTAINED` item and no `next_cursor`. The plan run's page stayed a single `PROPOSED` item.

`sre-readonly-v1` emits all three steps or none. Metrics evidence satisfies `sre.metrics.read` (`metrics` or `slo`). Logs evidence satisfies `sre.logs.read`. Change evidence satisfies `sre.changes.read`. A missing required capability abstains with `MISSING_REQUIRED_CAPABILITY`.

## Digest labels

Each `sha256` is SHA-256 of the UTF-8 label with no trailing newline:

| Label | Field |
| --- | --- |
| `example context snapshot checkout-api` | `context_snapshot.sha256` |
| `example capability snapshot catalog-2026.06` | `capability_snapshot.sha256` |
| `example contract sre.metrics.read 1.4.0` | `sre.metrics.read` `contract_sha256` |
| `example contract sre.logs.read 1.2.0` | `sre.logs.read` `contract_sha256` |
| `example contract sre.changes.read 2.1.0` | `sre.changes.read` `contract_sha256` |
| `example metrics evidence checkout-api` | metrics evidence `sha256` |
| `example logs evidence checkout-api` | logs evidence `sha256` |
| `example change evidence checkout-api` | change evidence `sha256` |
