package decision

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type metadataRuntimeTransport func(*http.Request) (*http.Response, error)

func (f metadataRuntimeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMetadataRuntimeClientStrictObservation(t *testing.T) {
	const runID = "11111111-1111-4111-8111-111111111111"
	const turnID = "22222222-2222-4222-8222-222222222222"
	digest := "sha256:" + strings.Repeat("a", 64)
	base := RuntimeMetadataAuthority{SchemaVersion: "runtime.metadata-decision-authority.v1", TenantID: "tenant-1", RunID: runID, RunIntentID: runID, RequestDigest: digest, WorkflowID: "agent-run/v1/" + runID, ExecutionID: turnID, AttemptID: turnID, TurnID: turnID, InvocationID: turnID, AgentID: "agent-1", AgentReleaseID: "release-1", SessionID: "session-1", ProjectID: "project-1", SubjectID: "subject-1", ActorID: "subject-1", PolicyRevision: "policy-1", ConfigDigest: digest, InputDigest: digest, Phase: "WAITING_AUTHORITY", Status: "RUNNING", BreakerState: "CLOSED", BreakerEpoch: 1, BreakerVersion: 1}
	for _, tc := range []struct {
		name   string
		edit   func(*RuntimeMetadataAuthority)
		wire   func(string) string
		status int
	}{
		{"valid", nil, nil, 200},
		{"SRE schema", func(a *RuntimeMetadataAuthority) { a.SchemaVersion = "runtime.decision-authority.v1" }, nil, 200},
		{"other tenant", func(a *RuntimeMetadataAuthority) { a.TenantID = "other" }, nil, 200},
		{"other turn", func(a *RuntimeMetadataAuthority) { a.TurnID = runID }, nil, 200},
		{"later epoch", func(a *RuntimeMetadataAuthority) { a.BreakerEpoch = 2 }, nil, 200},
		{"later version", func(a *RuntimeMetadataAuthority) { a.BreakerVersion = 2 }, nil, 200},
		{"other actor", func(a *RuntimeMetadataAuthority) { a.ActorID = "other" }, nil, 200},
		{"bad digest", func(a *RuntimeMetadataAuthority) { a.InputDigest = "invalid" }, nil, 200},
		{"duplicate", nil, func(s string) string {
			return strings.Replace(s, `"tenant_id":`, `"tenant_id":"tenant-1","tenant_id":`, 1)
		}, 200},
		{"unknown", nil, func(s string) string { return strings.TrimSuffix(s, "}") + `,"permit":"untrusted"}` }, 200},
		{"oversize", nil, func(s string) string { return s + strings.Repeat(" ", 8193) }, 200},
		{"denied", nil, nil, 403},
		{"unavailable", nil, nil, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := base
			if tc.edit != nil {
				tc.edit(&a)
			}
			b, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			raw := string(b)
			if tc.wire != nil {
				raw = tc.wire(raw)
			}
			calls := 0
			c := &metadataRuntimeClient{tenant: base.TenantID, runtime: &authorityClient{origin: "https://fixture.invalid", client: &http.Client{Transport: metadataRuntimeTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != "GET" || r.URL.Path != "/internal/v1/metadata-decision-authority/"+runID || r.URL.RawQuery != "invocation_id="+turnID {
					t.Fatalf("wrong selector: %s %s", r.Method, r.URL)
				}
				h := make(http.Header)
				h.Set("Content-Type", "application/json")
				h.Set("Cache-Control", "no-store")
				return &http.Response{StatusCode: tc.status, Header: h, Body: io.NopCloser(strings.NewReader(raw))}, nil
			})}}}
			got, err := c.currentRuntime(context.Background(), runID, turnID)
			if tc.name == "valid" {
				if err != nil || got != base || RuntimeDecisionAuthority(got).valid(base.TenantID, runID, turnID) {
					t.Fatalf("valid read or protocol isolation: %+v %v", got, err)
				}
			} else if err == nil || got != (RuntimeMetadataAuthority{}) {
				t.Fatalf("invalid observation returned: %+v %v", got, err)
			}
			if _, err := c.currentRuntime(context.Background(), "../escape", turnID); err == nil || calls != 1 {
				t.Fatal("invalid selector reached transport")
			}
		})
	}
}
