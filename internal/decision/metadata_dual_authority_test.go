package decision

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestMetadataDualAuthorityResolvesOnlyMatchingCurrentSources(t *testing.T) {
	p := metadataPlanFixture()
	p.Arguments.DatasetURN = "urn:li:dataset:(finance.销售<&>)"
	p.Capability.InputSchemaRef = metadataInputSchemaRef
	p.Capability.OutputSchemaRef = metadataOutputSchemaRef
	digest := "sha256:" + strings.Repeat("a", 64)
	r := RuntimeMetadataAuthority{SchemaVersion: runtimeMetadataAuthoritySchema, TenantID: p.TenantID, RunID: p.RunID, RunIntentID: p.RunAttemptID, RequestDigest: digest, WorkflowID: "agent-run/v1/" + p.RunID, ExecutionID: p.RunAttemptID, AttemptID: p.RunAttemptID, TurnID: p.TurnID, InvocationID: p.TurnID, AgentID: p.AgentID, AgentReleaseID: p.AgentReleaseID, SessionID: p.SessionID, ProjectID: p.ProjectID, SubjectID: p.SubjectID, ActorID: p.SubjectID, PolicyRevision: p.PolicyRevision, ConfigDigest: digest, Phase: "WAITING_AUTHORITY", Status: "RUNNING", BreakerState: "CLOSED", BreakerEpoch: 1, BreakerVersion: 1}
	a := metadataACPObservation{SchemaVersion: metadataACPSchema, Authority: acpWireBinding{SchemaVersion: "acp.run-authority.v1", TenantID: r.TenantID, RunID: r.RunID, RunIntentID: r.RunIntentID, RequestDigest: r.RequestDigest, ProjectID: r.ProjectID, AgentID: r.AgentID, AgentReleaseID: r.AgentReleaseID, SessionID: r.SessionID, PrincipalID: "principal-1", SubjectID: r.SubjectID, ActorID: r.ActorID, PolicyRevision: r.PolicyRevision, ConfigDigest: r.ConfigDigest}, Scope: metadataCaptureScope{ResourceRef: p.ResourceRef, Arguments: p.Arguments}, Capability: p.Capability, ToolBindingDigest: p.ToolBindingDigest}
	// An independent fixture encodes the Runtime typed input, including Go's
	// JSON HTML escaping and UTF-8. Do not derive it from a response digest.
	fixture := `{"objective":"datahub_lineage_capture","scope":{"resource_ref":"` + p.ResourceRef + `","arguments":{"dataset_urn":"urn:li:dataset:(finance.销售\u003c\u0026\u003e)","snapshot_digest":"` + p.Arguments.SnapshotDigest + `","candidate_digest":"` + p.Arguments.CandidateDigest + `","enrollment_digest":"` + p.Arguments.EnrollmentDigest + `"}}}`
	r.InputDigest = "sha256:" + acpHash(append([]byte("runtime-metadata-decision-input-v1\x00"), []byte(fixture)...))
	a.InputDigest = r.InputDigest
	for _, tc := range []struct {
		name   string
		edit   func(*RuntimeMetadataAuthority, *metadataACPObservation, int, int)
		wire   func(string) string
		status int
	}{
		{"valid", nil, nil, 200},
		{"other request", func(_ *RuntimeMetadataAuthority, a *metadataACPObservation, _, _ int) {
			a.Authority.RequestDigest = "sha256:" + strings.Repeat("b", 64)
		}, nil, 200},
		{"other config", func(_ *RuntimeMetadataAuthority, a *metadataACPObservation, _, _ int) {
			a.Authority.ConfigDigest = "sha256:" + strings.Repeat("b", 64)
		}, nil, 200},
		{"other tenant", func(_ *RuntimeMetadataAuthority, a *metadataACPObservation, _, _ int) { a.Authority.TenantID = "other" }, nil, 200},
		{"other project", func(_ *RuntimeMetadataAuthority, a *metadataACPObservation, _, _ int) {
			a.Authority.ProjectID = "other"
		}, nil, 200},
		{"scope changed without digest", func(_ *RuntimeMetadataAuthority, a *metadataACPObservation, _, _ int) {
			a.Scope.Arguments.DatasetURN = "urn:li:dataset:(other)"
		}, nil, 200},
		{"scope rehashed", func(_ *RuntimeMetadataAuthority, a *metadataACPObservation, _, _ int) {
			a.Scope.Arguments.DatasetURN = "urn:li:dataset:(other)"
			a.InputDigest = "sha256:" + acpHash(append([]byte("runtime-metadata-decision-input-v1\x00"), []byte(strings.Replace(fixture, `urn:li:dataset:(finance.销售\u003c\u0026\u003e)`, "urn:li:dataset:(other)", 1))...))
		}, nil, 200},
		{"contract changed", func(_ *RuntimeMetadataAuthority, a *metadataACPObservation, _, _ int) {
			a.Capability.ContractSHA256 = strings.Repeat("b", 64)
		}, nil, 200},
		{"tool changed", func(_ *RuntimeMetadataAuthority, a *metadataACPObservation, _, _ int) {
			a.ToolBindingDigest = strings.Repeat("b", 64)
		}, nil, 200},
		{"ACP drift", func(_ *RuntimeMetadataAuthority, a *metadataACPObservation, _, ac int) {
			if ac == 2 {
				a.Authority.PrincipalID = "other"
			}
		}, nil, 200},
		{"Runtime drift", func(r *RuntimeMetadataAuthority, _ *metadataACPObservation, rc, _ int) {
			if rc == 3 {
				r.AttemptID = "44444444-4444-4444-8444-444444444444"
			}
		}, nil, 200},
		{"duplicate", nil, func(s string) string {
			return strings.Replace(s, `"input_digest":`, `"input_digest":"duplicate","input_digest":`, 1)
		}, 200},
		{"unknown grant", nil, func(s string) string { return strings.TrimSuffix(s, "}") + `,"permit":"untrusted"}` }, 200},
		{"ACP denied", nil, nil, 403},
		{"ACP unavailable", nil, nil, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, ac := 0, 0
			var order []string
			transport := func(runtime bool) *authorityClient {
				return &authorityClient{origin: "https://fixture.invalid", client: &http.Client{Transport: metadataRuntimeTransport(func(req *http.Request) (*http.Response, error) {
					rr, aa := r, a
					status := 200
					var raw []byte
					if runtime {
						rc++
						order = append(order, "R")
						if req.URL.Path != "/internal/v1/metadata-decision-authority/"+r.RunID || req.URL.RawQuery != "invocation_id="+r.InvocationID {
							t.Fatal("wrong Runtime selector")
						}
					} else {
						ac++
						order = append(order, "A")
						status = tc.status
						if req.URL.Path != "/internal/v1/metadata-candidate-observation/"+r.RunID || req.URL.RawQuery != "" {
							t.Fatal("wrong ACP selector")
						}
					}
					if tc.edit != nil {
						tc.edit(&rr, &aa, rc, ac)
					}
					if runtime {
						raw, _ = json.Marshal(rr)
					} else {
						raw, _ = json.Marshal(aa)
						if tc.wire != nil {
							raw = []byte(tc.wire(string(raw)))
						}
					}
					h := make(http.Header)
					h.Set("Cache-Control", "no-store")
					h.Set("Content-Type", "application/json")
					return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
				})}}
			}
			resolver := &metadataCandidateResolver{runtime: &metadataRuntimeClient{tenant: r.TenantID, runtime: transport(true)}, acp: transport(false), capability: p.Capability, toolBinding: p.ToolBindingDigest}
			got, err := resolver.resolve(context.Background(), r.RunID, r.InvocationID)
			if tc.name == "valid" {
				want, sealErr := sealMetadataPlanCandidate(p)
				if err != nil || sealErr != nil || got.Plan != want || got.Runtime != r || got.ACP != a || strings.Join(order, "") != "RARAR" {
					t.Fatalf("bound observation mismatch: %+v %v %v", got, err, order)
				}
			} else if err == nil || got != (metadataResolvedCandidate{}) {
				t.Fatalf("invalid observations returned plan: %+v %v", got, err)
			}
			before := rc + ac
			if _, err := resolver.resolve(context.Background(), "../escape", r.InvocationID); err == nil || rc+ac != before {
				t.Fatal("invalid selector reached transport")
			}
		})
	}
}
