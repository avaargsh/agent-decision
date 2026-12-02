package srereadonly

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/avaargsh/agent-decision/internal/api"
	"github.com/avaargsh/agent-decision/internal/decision"
)

// examplePrincipal is the trusted caller these fixtures were written for.
// cmd/agent-decision does not resolve it from headers or a flag. The test
// supplies it the same way other handler tests do.
var examplePrincipal = decision.Principal{
	TenantID:  "tenant-checkout",
	SubjectID: "runtime-checkout",
	AgentID:   "checkout-agent",
	SessionID: "session-checkout-1",
	CallerID:  "agent-runtime",
}

// fixtureAuthority lets the example reach sre-readonly-v1. It does not check
// digests, signatures, expiry, or revocation, and it is not installed in
// cmd/agent-decision.
type fixtureAuthority struct{}

func (fixtureAuthority) VerifyDecisionInputs(context.Context, decision.Principal, decision.Request) error {
	return nil
}

func TestSREReadOnlyExamples(t *testing.T) {
	schemaDir := filepath.Join("..", "..", "api", "schemas")
	loader := &schemaLoader{}
	requestSchema, err := loader.compile(filepath.Join(schemaDir, "decision-request.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	recordSchema, err := loader.compile(filepath.Join(schemaDir, "decision-record.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	pageSchema, err := loader.compile(filepath.Join(schemaDir, "decision-page.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	problemSchema, err := loader.compile(filepath.Join(schemaDir, "problem.schema.json"))
	if err != nil {
		t.Fatal(err)
	}

	planBody := readExample(t, "plan-request.json")
	abstainBody := readExample(t, "abstain-missing-logs.json")
	planDoc := mustValidate(t, loader, requestSchema, planBody)
	abstainDoc := mustValidate(t, loader, requestSchema, abstainBody)
	assertIdentity(t, planDoc, "run-checkout-1", "checkout-latency-1")
	assertIdentity(t, abstainDoc, "run-checkout-missing-logs", "checkout-latency-missing-logs")
	if evidenceCount(planDoc) != 3 || evidenceCount(abstainDoc) != 2 {
		t.Fatalf("plan evidence=%d abstain evidence=%d", evidenceCount(planDoc), evidenceCount(abstainDoc))
	}

	mutated := bytes.Replace(planBody, []byte(`"invocation_id"`), []byte(`"invocation_id_extra"`), 1)
	if err := loader.validate(requestSchema, mustDecode(t, mutated), "mutated"); err == nil {
		t.Fatal("request schema accepted a renamed required field")
	}
	badDigest := bytes.Replace(planBody, []byte("a3cb5b643a97994c3c85b48b90d2690fa6fb3df2d0270195b69639fb3d5fb3ee"), []byte("abcd"), 1)
	if err := loader.validate(requestSchema, mustDecode(t, badDigest), "bad-digest"); err == nil {
		t.Fatal("request schema accepted a short sha256")
	}

	closed := api.NewHandler(decision.NewService(decision.NewMemoryStore(), fixtureAuthority{}), nil)
	unauthorized := postJSON(closed, planBody)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("nil resolver: got %d %s", unauthorized.Code, unauthorized.Body.String())
	}
	mustValidate(t, loader, problemSchema, unauthorized.Body.Bytes())
	if !bytes.Contains(unauthorized.Body.Bytes(), []byte(`"code":"UNAUTHENTICATED"`)) ||
		!bytes.Contains(unauthorized.Body.Bytes(), []byte(`"message":"trusted principal resolver is required"`)) {
		t.Fatalf("nil resolver body: %s", unauthorized.Body.String())
	}

	noVerifier := api.NewHandler(decision.NewService(decision.NewMemoryStore(), nil), resolverForExample())
	unavailable := postJSON(noVerifier, planBody)
	if unavailable.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil verifier: got %d %s", unavailable.Code, unavailable.Body.String())
	}
	mustValidate(t, loader, problemSchema, unavailable.Body.Bytes())
	if !bytes.Contains(unavailable.Body.Bytes(), []byte(`"code":"AUTHORITY_UNAVAILABLE"`)) {
		t.Fatalf("nil verifier body: %s", unavailable.Body.String())
	}

	handler := api.NewHandler(decision.NewService(decision.NewMemoryStore(), fixtureAuthority{}), resolverForExample())
	created := postJSON(handler, planBody)
	if created.Code != http.StatusCreated {
		t.Fatalf("plan create: got %d %s", created.Code, created.Body.String())
	}
	planRecord := decodeRecord(t, loader, recordSchema, created.Body.Bytes())
	assertPlan(t, planRecord)

	replay := postJSON(handler, planBody)
	if replay.Code != http.StatusOK {
		t.Fatalf("plan replay: got %d %s", replay.Code, replay.Body.String())
	}
	replayed := decodeRecord(t, loader, recordSchema, replay.Body.Bytes())
	if replayed["decision_id"] != planRecord["decision_id"] || replayed["plan"].(map[string]any)["plan_hash"] != planRecord["plan"].(map[string]any)["plan_hash"] {
		t.Fatalf("replay changed the stored plan")
	}

	got := getJSON(handler, "/v1/decisions/"+planRecord["decision_id"].(string))
	if got.Code != http.StatusOK {
		t.Fatalf("get plan: got %d %s", got.Code, got.Body.String())
	}
	fetched := decodeRecord(t, loader, recordSchema, got.Body.Bytes())
	if fetched["decision_id"] != planRecord["decision_id"] || fetched["status"] != "PROPOSED" {
		t.Fatalf("fetched plan mismatch: %v", fetched["decision_id"])
	}

	page := getJSON(handler, "/v1/runs/run-checkout-1/decisions")
	if page.Code != http.StatusOK {
		t.Fatalf("list plan run: got %d %s", page.Code, page.Body.String())
	}
	pageDoc := mustValidate(t, loader, pageSchema, page.Body.Bytes())
	items := pageDoc.(map[string]any)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["decision_id"] != planRecord["decision_id"] {
		t.Fatalf("plan page: %+v", pageDoc)
	}

	abstained := postJSON(handler, abstainBody)
	if abstained.Code != http.StatusCreated {
		t.Fatalf("abstain create: got %d %s", abstained.Code, abstained.Body.String())
	}
	abstainRecord := decodeRecord(t, loader, recordSchema, abstained.Body.Bytes())
	assertAbstention(t, abstainRecord)

	abstainGet := getJSON(handler, "/v1/decisions/"+abstainRecord["decision_id"].(string))
	if abstainGet.Code != http.StatusOK {
		t.Fatalf("get abstention: got %d %s", abstainGet.Code, abstainGet.Body.String())
	}
	abstainFetched := decodeRecord(t, loader, recordSchema, abstainGet.Body.Bytes())
	if abstainFetched["status"] != "ABSTAINED" || abstainFetched["decision_id"] != abstainRecord["decision_id"] {
		t.Fatalf("fetched abstention mismatch")
	}
	abstainPage := getJSON(handler, "/v1/runs/run-checkout-missing-logs/decisions")
	if abstainPage.Code != http.StatusOK {
		t.Fatalf("list abstain run: got %d %s", abstainPage.Code, abstainPage.Body.String())
	}
	abstainPageDoc := mustValidate(t, loader, pageSchema, abstainPage.Body.Bytes())
	abstainItems := abstainPageDoc.(map[string]any)["items"].([]any)
	if len(abstainItems) != 1 || abstainItems[0].(map[string]any)["status"] != "ABSTAINED" {
		t.Fatalf("abstain page: %+v", abstainPageDoc)
	}
	planPageAgain := getJSON(handler, "/v1/runs/run-checkout-1/decisions")
	planPageDoc := mustValidate(t, loader, pageSchema, planPageAgain.Body.Bytes())
	if len(planPageDoc.(map[string]any)["items"].([]any)) != 1 {
		t.Fatal("abstention was listed on the plan run")
	}
}

func resolverForExample() api.PrincipalResolver {
	return api.PrincipalResolverFunc(func(*http.Request) (decision.Principal, error) {
		return examplePrincipal, nil
	})
}

func readExample(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mustDecode(t *testing.T, data []byte) any {
	t.Helper()
	value, err := decodeJSONUseNumber(data)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func mustValidate(t *testing.T, loader *schemaLoader, schema instanceSchema, data []byte) any {
	t.Helper()
	value := mustDecode(t, data)
	if err := loader.validate(schema, value, "document"); err != nil {
		t.Fatalf("schema: %v\n%s", err, data)
	}
	return value
}

func assertIdentity(t *testing.T, document any, runID, invocationID string) {
	t.Helper()
	root := document.(map[string]any)
	identity := root["identity"].(map[string]any)
	if identity["agent_id"] != examplePrincipal.AgentID || identity["session_id"] != examplePrincipal.SessionID || identity["run_id"] != runID {
		t.Fatalf("identity: %+v", identity)
	}
	if root["invocation_id"] != invocationID {
		t.Fatalf("invocation_id: %v", root["invocation_id"])
	}
	if versions := root["versions"].(map[string]any); versions["strategy_version"] != "sre-readonly-v1" {
		t.Fatalf("strategy: %v", versions["strategy_version"])
	}
	for _, item := range root["evidence_refs"].([]any) {
		evidence := item.(map[string]any)
		if evidence["tenant_id"] != examplePrincipal.TenantID || evidence["agent_id"] != examplePrincipal.AgentID || evidence["run_id"] != runID {
			t.Fatalf("evidence binding: %+v", evidence)
		}
	}
}

func evidenceCount(document any) int {
	return len(document.(map[string]any)["evidence_refs"].([]any))
}

func postJSON(handler http.Handler, body []byte) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/v1/decisions", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(recorder, request)
	return recorder
}

func getJSON(handler http.Handler, path string) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, path, nil)
	handler.ServeHTTP(recorder, request)
	return recorder
}

func decodeRecord(t *testing.T, loader *schemaLoader, schema instanceSchema, body []byte) map[string]any {
	t.Helper()
	value := mustValidate(t, loader, schema, body)
	record, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("record was %T", value)
	}
	return record
}

func assertPlan(t *testing.T, record map[string]any) {
	t.Helper()
	if record["status"] != "PROPOSED" || record["strategy_version"] != "sre-readonly-v1" ||
		record["tenant_id"] != examplePrincipal.TenantID || record["subject_id"] != examplePrincipal.SubjectID ||
		record["agent_id"] != examplePrincipal.AgentID || record["session_id"] != examplePrincipal.SessionID ||
		record["run_id"] != "run-checkout-1" || record["invocation_id"] != "checkout-latency-1" {
		t.Fatalf("plan identity/status: status=%v run=%v invocation=%v", record["status"], record["run_id"], record["invocation_id"])
	}
	reasons, ok := record["reason_codes"].([]any)
	if !ok || len(reasons) != 0 {
		t.Fatalf("plan reason_codes: %#v", record["reason_codes"])
	}
	plan := record["plan"].(map[string]any)
	if record["decision_id"] != "dec_962064bb32d36df29efc20a11fc99e8a5a6e85140316dc0dfac92553c84ba5bd" ||
		record["request_sha256"] != "84dadd68d70115b7261db90556f423e631335ae1aff82b7b307572e0b95c2997" ||
		plan["plan_id"] != "plan_b9bdd0dd70927a26cd546473804c0af5" ||
		plan["plan_hash"] != "9209448e7a4b3e6302211a7a75b28d7b7bab8e65021846fb0a38bc25bab673b7" {
		t.Fatalf("plan ids changed: decision=%v plan=%v hash=%v request=%v", record["decision_id"], plan["plan_id"], plan["plan_hash"], record["request_sha256"])
	}
	steps := plan["steps"].([]any)
	want := [][3]string{
		{"OBSERVE_METRICS", "sre.metrics.read", "step_bfab73a427530cc689ae4cb7"},
		{"INSPECT_LOGS", "sre.logs.read", "step_64c3a8798bc9d9e825d3cef5"},
		{"CORRELATE_CHANGE", "sre.changes.read", "step_37f5adbcd28224eb9a9bf966"},
	}
	if len(steps) != len(want) {
		t.Fatalf("plan steps: %d", len(steps))
	}
	for i, step := range steps {
		object := step.(map[string]any)
		capability := object["capability"].(map[string]any)
		if object["kind"] != want[i][0] || capability["id"] != want[i][1] || object["step_id"] != want[i][2] || object["read_only"] != true || object["target_ref"] != "checkout-api" {
			t.Fatalf("step %d: kind=%v capability=%v read_only=%v target=%v", i, object["kind"], capability["id"], object["read_only"], object["target_ref"])
		}
		if len(object["evidence_refs"].([]any)) == 0 {
			t.Fatalf("step %d has no evidence", i)
		}
	}
}

func assertAbstention(t *testing.T, record map[string]any) {
	t.Helper()
	if record["status"] != "ABSTAINED" || record["run_id"] != "run-checkout-missing-logs" || record["invocation_id"] != "checkout-latency-missing-logs" {
		t.Fatalf("abstention status: status=%v run=%v invocation=%v", record["status"], record["run_id"], record["invocation_id"])
	}
	reasons, ok := record["reason_codes"].([]any)
	if !ok || len(reasons) != 1 || reasons[0] != "MISSING_REQUIRED_LOGS_EVIDENCE" {
		t.Fatalf("abstention reasons: %#v", record["reason_codes"])
	}
	plan := record["plan"].(map[string]any)
	steps := plan["steps"].([]any)
	if len(steps) != 0 {
		t.Fatalf("abstention emitted steps: %d", len(steps))
	}
	if record["decision_id"] != "dec_76e077662fea4ada4ddd14945b85bff2b36c353c2d48674a9f0f430d0834a635" ||
		record["request_sha256"] != "3257fd6b1112fc74eb481e35730b403a4fdeb8812ad5000a6cc516e161e2ec6f" ||
		plan["plan_id"] != "plan_3e31d5ebfd4029829e80ee736baffd42" ||
		plan["plan_hash"] != "1dc2e417143b38fe24c16b4645633e035a7b1fbceb52e6135de9886d66621427" {
		t.Fatalf("abstention ids changed: decision=%v plan=%v hash=%v request=%v", record["decision_id"], plan["plan_id"], plan["plan_hash"], record["request_sha256"])
	}
}
