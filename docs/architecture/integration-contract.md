# Cross-repository Decision Integration Contract

**Status:** integration design baseline; upstream alignment review remains open  
**Applies to:** Agent Decision v0.1 and the Open Agent Infrastructure repositories

## 1. Authority map

| Concern | Authority | Agent Decision interaction |
|---|---|---|
| Tenant, Project, Agent, Session, RunIntent IDs, desired state and policy bindings | Agent Control Plane | Accept Agent/Session/RunIntent references; never mint Run IDs |
| Run, Task, RunAttempt and RunIntent-to-Run mapping | Agent Runtime / Temporal | Consume a Runtime-issued Run ID; return a proposal or abstention |
| Capability catalog, immutable capability contracts and policy bindings | Agent Control Plane | Consume version-pinned read-only capability references |
| Action normalization, authorization decision, approval, one-time permit, operation journal and trusted execution guard | EngageGuard | Never issue permits or claim an action is authorized |
| Provider resource identity and side effects | Sandbox / Compute providers | Consume no provider credentials or executor configuration |
| Decision strategy, evidence evaluation and immutable DecisionRecord | Agent Decision | Own this decision record only |

The cross-repository candidate in [agent-control-panel PR #4](https://github.com/avaargsh/agent-control-panel/pull/4), ADR-0001 and [agent-decision Issue #9](https://github.com/avaargsh/agent-decision/issues/9) proposes that ACP creates RunIntent while Runtime creates `run_id` and `workflow_id` after accepting that intent. PR #4 and ADR-0001 are explicitly **PROPOSED / NOT RATIFIED**; this document records the candidate boundary for integration work and does not claim owner sign-off. Until ratification, cross-repository integration remains a blocking gate.

### Run identity and lifecycle authority

Under the proposed v0.3 map, ACP owns `run_intent_id`; Runtime creates and owns `run_id`, `workflow_id`, Run state, Task and RunAttempt lifecycle, retry admission and recovery. Temporal owns workflow history and scheduling semantics, while Runtime owns the business mapping from accepted RunIntent to Run. Decision consumes a Runtime-issued `run_id`; it never creates or advances a Run.

This candidate must be ratified by ACP and Runtime owners. Decision's production AuthorityVerifier must verify Run existence, tenant/Agent/Session binding and allowed state against Runtime authority, while verifying Agent/Session/policy/capability snapshots against ACP and evidence provenance against the evidence authority. An optional replan context must be checked against Runtime-authoritative retry admission, retryable disposition and budget; syntactic fields in a DecisionRequest are not proof of replan permission.

Never conflate `run_intent_id`, `run_id`, `workflow_id`, `run_attempt_id`, Temporal Activity IDs or Decision IDs.

## 2. Protocol ownership and compatibility

Runtime creates a stable `invocation_id` for each logical Decision Turn and persists it before the first request. Agent Decision owns the immutable invocation result/DecisionRecord ledger and uses the unique key `(tenant_id, invocation_id)`. Temporal Activity retries must reuse the exact same `invocation_id` and normalized request digest. A changed digest for the same invocation is rejected with `409 INVOCATION_ID_REUSED`. This Core invocation contract is separate from the legacy Python/TypeScript DecisionTurn adapter protocol. For a completed invocation, the Core first authenticates the current Runtime principal and checks tenant/Agent/Session request binding, then returns the stored result for an exact fingerprint match without requiring evidence attestations to remain fresh on the retry. A mismatched fingerprint conflicts. This replay is historical read-only output; it is never a Permit or authorization decision, and EngageGuard must still authorize any later action.


The Go Decision Core endpoint `POST /v1/decisions` publishes the Decision Core request/record contract (`decision.v1`, `PROPOSED | ABSTAINED`) and owns the immutable DecisionRecord ledger. The legacy Python/TypeScript framework adapter surface named `DecisionTurn` is a separate protocol with different context and response discriminators. These contracts are **not wire-compatible** and must not share a version identifier or be silently coerced.

A future framework adapter may provide bounded reasoning output to the Go Core under an independently versioned adapter contract. The Core must validate adapter output as untrusted strategy input; adapters do not write platform DecisionRecords, own Run identity, authorize capabilities, issue permits or execute actions. The retirement/migration policy for legacy adapter PRs remains open under Decision Issue #9.

## 2. Request identity and trust boundary

`DecisionRequest.identity` carries `agent_id`, `session_id` and `run_id`. Agent and Session identities are ACP-owned references; `run_id` is created and owned by Runtime after accepting an ACP RunIntent. These values are not caller authentication.

The trusted `PrincipalResolver` supplies tenant, subject, caller, Agent and Session identity out-of-band. For the v0.1 Runtime-only entry point, the caller is `agent-runtime`. The service binds the request Agent and Session to that Principal before planning.

The authoritative verifier must additionally establish that:

1. the Run exists and belongs to the supplied tenant, Agent and Session;
2. the Run is in a state in which a decision request is permitted by the upstream contract;
3. the Context and Capability snapshots are immutable, correctly attested, unexpired and not revoked;
4. each Evidence reference belongs to the expected tenant/scope, has a verified digest and attestation, and is not expired or revoked.

Decision does not create Sessions/Runs, advance lifecycle state, schedule retries or infer execution success. The Runtime remains the workflow owner.

## 3. Capability contract

A `CapabilityRef` is a version-pinned reference from the Control Plane capability catalog. Its contract digest, input/output schema references, effect class, idempotency classification and tenant scope are the only capability attributes Decision needs for planning.

The v0.1 planner accepts read-only, safe, tenant-scoped capabilities. Endpoint URLs, credential material, executor configuration, raw tool arguments and permits are intentionally excluded. A proposed `PlanStep` is not authority to invoke the capability; downstream policy and enforcement still apply.

The `CapabilitySnapshot` version must match `versions.capability_catalog_version`. The authoritative verifier, rather than the request parser alone, must prove that the snapshot and its referenced capability definitions are the canonical Control Plane publication.

## 4. Evidence contract and next-stage gap

The Decision-side Evidence Envelope v1 now carries evidence type/schema version, tenant/Agent/Run/service/resource scope, source identity/version, content digest/attestation, observation interval, observed and collected timestamps, expiry and revocation state. It contains no evidence payload. This is a syntactic and scope-binding baseline; the production AuthorityVerifier must independently verify tenant ownership, signatures, digests, source identity/version, expiry and revocation.

This is sufficient for identity/provenance verification, but it is not yet sufficient for a robust Evidence Quality or Hypothesis Engine. Before adding freshness scores or coverage rules, define and version the evidence envelope with at least:

- envelope evidence kind/modality and schema version (represented by the v1 envelope);
- tenant, Agent, Run and service/resource scope;
- observation interval or query window, not only a single timestamp;
- source identity and source-version semantics;
- immutable content digest and attestation/verifier identity;
- collection time, observed time, expiry and revocation state;
- optional correlation identifiers linking metrics, logs, traces, changes, SLOs and deployment events.

Freshness thresholds, evidence weights and conflict policies must be defined per evidence kind and operational objective. They must not be guessed globally. Evidence quality should be explainable from the actual source metadata and the policy version used.

## 5. EngageGuard boundary

The authenticated Decision Guard Plan Step receipt includes the Runtime-verified `run_attempt_id` and `turn_id` alongside its DecisionRecord/Plan/Step digest and breaker fence. These two fields are correlation selectors only: EngageGuard must submit the exact Run/Turn pair to Runtime's dedicated Guard execution-authority API and compare the returned canonical Attempt/Turn. The receipt itself is not a Permit, authorization result or permission to execute a protected effect.

The v0.1 plan contains only read-only investigation steps. Agent Decision never creates an EngageGuard permit and never reports a write action as authorized.

A future remediation proposal must remain a separate typed object. Runtime/Control Plane sends the normalized candidate to EngageGuard, where action hash binding, policy evaluation, risk checks, approval, one-time permit and trusted execution are enforced. Operation outcome and post-condition evidence return through the Runtime/Control Plane evidence path. Unknown side-effect outcomes must be reconciled before any retry or replanning.

## 6. End-to-end interaction

1. Control Plane creates Tenant/Agent/Session and RunIntent identities and publishes immutable context/capability snapshots.
2. Runtime accepts the RunIntent, creates the authoritative Run ID/workflow mapping, starts or resumes the durable workflow and obtains the authenticated Runtime principal.
3. Runtime calls Agent Decision with the Runtime-issued Run ID, canonical Agent/Session references, snapshot references, capability references and evidence references.
4. Agent Decision validates the request, binds Agent/Session to the Principal, and asks the authoritative verifier to verify Run ownership and snapshot/evidence authority.
5. Agent Decision persists a deterministic DecisionRecord or explicit abstention and returns it to Runtime.
6. Runtime interprets the proposal as workflow input. Any privileged or mutating action remains subject to Control Plane policy and EngageGuard authorization/execution.
7. Runtime and Control Plane attach execution receipts, observations and outcome evidence to the same canonical Run.

## 7. Open integration gates

- Ratify the proposed ACP RunIntent → Runtime Run identity mapping and confirm the Runtime authority API used by Decision's verifier.
- Freeze separate versioned contracts for the Go Decision Core and any Python/TypeScript DecisionTurn adapter; define optional adapter invocation and provenance.
- Implement the production AuthorityVerifier adapter against Control Plane identity/snapshot authority and the evidence store.
- Align the versioned Evidence Envelope v1 with producers and Control Plane before implementing freshness scoring, coverage or hypotheses.
- [x] Repository: apply and catalog-attest PostgreSQL v0004 tenant RLS, including distinct LOGIN mapping, dual-tenant negative tests, GUC-spoof denial and dispatcher-only Outbox access. [ ] Production: provision distinct tenant LOGINs and dispatcher mapping, wire trusted pools/attestor, and record role/TLS/restore receipts.
- Freeze a generated/client-consumable contract only after these upstream owners agree on the identity and reference semantics.


## 8. Private finance target review candidate (offline only)

This candidate is intentionally outside `decision.v1`, `POST /v1/decisions`, the registered SRE strategy and the DecisionRecord ledger. It evaluates a personal, reviewed USD `net_revenue` target batch at `month_region` grain without creating a plan, action, evidence envelope, permit, publication or release.

Producer pin: `avaargsh/data-agent@bc238b5e58543470ae28b469425084b913c41dbb` (draft PR #174). Its `metadata/local_targets.py` emits exact private `local.revenue-target-comparison.v1` bytes. A trusted host must independently replay the input file, reviewed mapping, certified semantic projection and authenticated actual receipts, resolve the expected content and scope pins, and enforce current IAM, freshness, revocation and egress. None of those authorities is supplied by the JSON object or by the offline evaluator. A content hash is not a signature.

The Decision-side private evaluator (`internal/decision/finance_target_offline.go`) checks the byte hash and all scope pins, bounded canonical JSON, explicit non-execution/non-release flags, row/receipt uniqueness, exact integer-cent arithmetic, coverage, deterministic ranking and the producer's domain-separated comparison digest. Only a separately reviewed explicit rule `finance-target-shortfall-v1` with a positive USD-cent threshold and a maximum of 1–3 human review candidates is accepted. Partial actuals (including quality-blocked or absent groups) always abstain; an observed zero is not missing. The result is a private advisory evaluation, never an authoritative DecisionRecord. The rule threshold used in tests is illustrative, not organization policy.

### Versioned personal review rule

The private Decision-owned `local.finance-review-rule.v1` object replaces a raw threshold parameter; the only offline evaluator entry point accepts exact evidence bytes, separately resolved evidence scope pins, exact rule bytes and independently resolved rule pins. It does not accept free-form instructions or an LLM-supplied expression. Rules bind to one personal subject and exact semantic release, definition hash, metric (`net_revenue`), grain (`month_region`) and unit (`USD`). A rule can be reused for different personal datasets or query batches within that same semantic subject scope; it cannot override the certified metric or silently become an organization-wide rule.

The canonical compact JSON rule includes `rule_id`, positive integer `revision` (at most 2^31−1), `strategy_version` (`finance-target-shortfall-v1`), `minimum_shortfall_cents` (1–99,999,999,999,999, the largest supported target in exact cents) and `max_reviews` (1–3). Effect is `HUMAN_REVIEW_ONLY`; status is `UNSIGNED_CANDIDATE`; all five action/execute/publish/answer/dispatch flags are explicitly false. The independent pin contains the expected rule byte SHA-256, ID, active revision and review reference digest. The caller must resolve that entire binding from the authentic, current owner-approved review, not construct it from the untrusted document. Subject identity including tenant partitioning, current revision selection, review provenance, revocation, freshness and egress are still trusted host responsibilities. Neither hash nor review reference alone proves approval. No registry, default rule or latest-version fallback is added. The private result retains the exact rule pin alongside evidence and comparison digests, even on abstention, to make replay attributable to the independently selected revision.

Synthetic Decision-owned artifacts in `internal/decision/testdata/` model a rule edit:

| Rule | Exact SHA-256 | Threshold | Complete evidence result |
| --- | --- | ---: | --- |
| `finance_review_rule_v1.json` | `1612e15471c451c859591233685073bfd03e5a072b152a3eb8aaffaa158fca3b` | $30.00 | Two reviews ($100, $30) |
| `finance_review_rule_v2.json` | `8876df353bb68925c25d61909809da5e9aabc9a98abcba87f5e818b11d0b7dfe` | $100.01 | No review |

Both use the same rule ID and the same synthetic semantic subject as the producer fixtures. Both abstain on partial evidence; changing the threshold never repairs missing actuals. Their separate synthetic review reference digests are fixed in tests, not live review receipts. An old rule cannot be substituted under the new revision pin even if its byte hash is supplied. A coherent threshold edit with the old independent hash also fails. These examples are not customer or enterprise policy, and there is no UI, authorized policy publication, or dispatch integration yet.

### Reproduce the synthetic cross-repository fixtures

From a checkout at the exact Data Agent producer pin above, with its checked-in finance Gold fixture and test dependencies available, run the following Python snippet from its root. The producer test harness independently checks each expected query scope, executes the existing finance query, verifies its SQLite Gold result, binds its receipt, generates the actual producer bytes and independently replays them. The subject, review and semantic projection pins are **synthetic test data**, not live credentials or signed attestations. The output files are intentionally exact compact bytes without a final newline; copy them into this repository's `internal/decision/testdata/`.

```python
import sys
from pathlib import Path
sys.path.insert(0, "tests")
from test_ontology_local_targets import LocalTargetTests, targets

t = LocalTargetTests()
t.setUp()
try:
    for name, rows, cases in (
        ("complete", "华南,10月,70,a\n华东,9月,150,b\n华东,10月,250,c\n华北,10月,100,d\n",
         (("east", "2026-09", "2026-10", "REFERENCE_MATCH", "120.00"),
          ("east", "2026-10", "2026-11", "REFERENCE_MATCH", "300.00"),
          ("north", "2026-10", "2026-11", "REFERENCE_MATCH", "0.00"),
          ("south", "2026-10", "2026-11", "REFERENCE_MATCH", "50.00"))),
        ("partial", "华北,10月,100,a\n华南,9月,70,b\n",
         (("south", "2026-09", "2026-10", "NO_GROUP", None),
          ("north", "2026-10", "2026-11", "REFERENCE_MATCH", "0.00"))),
    ):
        table = t.csv(rows)
        batch = t.batch(table)
        actuals = t.gold_observations(batch, cases)
        draft = targets.prepare_target_evidence(batch, actuals)
        assert t.replay(draft.private_bytes(), draft.content_sha256,
                        table=table, observations=actuals)["replay_status"] == "REPLAY_MATCH"
        Path(f"finance_target_{name}.json").write_bytes(draft.private_bytes())
        print(name, draft.content_sha256)
finally:
    t.doCleanups()
```

Expected SHA-256:
- complete: `61f671cf425bf8461bc94ec6d6be3402eca29e0f1e23e9f731e42fc644ce1398`
- partial: `accd6669e234b4cc5f4ee55bece1547ba78d8a0dc68cbdb287efda9da762077c`

Consumer check: `go test ./internal/decision -run '^TestOfflineFinanceTarget' -count=1`.

Production remains gated on the upstream producer review, authenticated ACP/Runtime evidence and policy bindings, a versioned owner-approved finance evidence/strategy contract, current egress/permissions verification and full integration CI. Do not register the candidate as a capability or dispatch its result to EngageGuard. ACP remains the control plane, Runtime owns orchestration, EngageGuard owns action authorization, and Decision owns the future strategy contract.
