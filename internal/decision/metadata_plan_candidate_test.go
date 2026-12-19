package decision

import (
	"encoding/json"
	"strings"
	"testing"
)

func metadataPlanFixture() MetadataPlanCandidate {
	return MetadataPlanCandidate{
		SchemaVersion: "decision.metadata-plan-candidate.v1",
		TenantID:      "tenant-1", ProjectID: "project-1", SubjectID: "subject-1", AgentID: "agent-1", AgentReleaseID: "release-1", SessionID: "session-1", PolicyRevision: "policy-1",
		RunID: "11111111-1111-4111-8111-111111111111", RunAttemptID: "22222222-2222-4222-8222-222222222222", TurnID: "33333333-3333-4333-8333-333333333333", StepID: "capture-1",
		Capability:  CapabilityRef{ID: "data.metadata.lineage.capture", Version: "0.1.0", ContractSHA256: strings.Repeat("a", 64), InputSchemaRef: "sha256:" + strings.Repeat("b", 64), OutputSchemaRef: "sha256:" + strings.Repeat("c", 64), EffectClass: "protected_write", Idempotency: "guard_permit_once", TenantScoped: true},
		ResourceRef: "datahub-source." + strings.Repeat("d", 64), Arguments: MetadataCaptureArguments{DatasetURN: "urn:li:dataset:(finance.销售)", SnapshotDigest: "sha256:" + strings.Repeat("e", 64), CandidateDigest: "sha256:" + strings.Repeat("f", 64), EnrollmentDigest: "sha256:" + strings.Repeat("1", 64)},
		ToolBindingDigest: strings.Repeat("2", 64), Audience: "data-agent", BreakerEpoch: 1, BreakerVersion: 1,
	}
}

func TestMetadataCandidateCommitsExactArguments(t *testing.T) {
	p := metadataPlanFixture()
	sealed, err := sealMetadataPlanCandidate(p)
	if err != nil {
		t.Fatal(err)
	}
	if !digestRe.MatchString(sealed.PlanHash) || matchMetadataPlanCandidate(sealed, p) != nil {
		t.Fatal("candidate did not bind exact scope")
	}
	raw, err := json.Marshal(sealed)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"permit", "approval", "authorization", "status", "credential"} {
		if _, ok := fields[key]; ok {
			t.Fatalf("candidate contains %s", key)
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*MetadataPlanCandidate)
	}{
		{"dataset", func(p *MetadataPlanCandidate) { p.Arguments.DatasetURN = "urn:li:dataset:(costs)" }},
		{"snapshot", func(p *MetadataPlanCandidate) { p.Arguments.SnapshotDigest = "sha256:" + strings.Repeat("0", 64) }},
		{"candidate", func(p *MetadataPlanCandidate) { p.Arguments.CandidateDigest = "sha256:" + strings.Repeat("0", 64) }},
		{"enrollment", func(p *MetadataPlanCandidate) { p.Arguments.EnrollmentDigest = "sha256:" + strings.Repeat("0", 64) }},
		{"contract", func(p *MetadataPlanCandidate) { p.Capability.ContractSHA256 = strings.Repeat("0", 64) }},
		{"tool", func(p *MetadataPlanCandidate) { p.ToolBindingDigest = strings.Repeat("0", 64) }},
		{"policy", func(p *MetadataPlanCandidate) { p.PolicyRevision = "policy-2" }},
		{"project", func(p *MetadataPlanCandidate) { p.ProjectID = "other" }},
		{"tenant", func(p *MetadataPlanCandidate) { p.TenantID = "other" }},
		{"attempt", func(p *MetadataPlanCandidate) { p.RunAttemptID = "44444444-4444-4444-8444-444444444444" }},
		{"turn", func(p *MetadataPlanCandidate) { p.TurnID = "44444444-4444-4444-8444-444444444444" }},
		{"breaker", func(p *MetadataPlanCandidate) { p.BreakerVersion = 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := p
			tc.edit(&changed)
			other, err := sealMetadataPlanCandidate(changed)
			if err != nil {
				t.Fatal(err)
			}
			if other.PlanHash == sealed.PlanHash || matchMetadataPlanCandidate(other, p) == nil {
				t.Fatal("rehashed drift accepted")
			}
		})
	}
}

func TestMetadataCandidateRejectsInvalidShape(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*MetadataPlanCandidate)
	}{
		{"read-only", func(p *MetadataPlanCandidate) { p.Capability.EffectClass = "read_only" }},
		{"safe idempotency", func(p *MetadataPlanCandidate) { p.Capability.Idempotency = "safe" }},
		{"unscoped", func(p *MetadataPlanCandidate) { p.Capability.TenantScoped = false }},
		{"other audience", func(p *MetadataPlanCandidate) { p.Audience = "other" }},
		{"bad schema digest", func(p *MetadataPlanCandidate) { p.Capability.InputSchemaRef = "not-a-digest" }},
		{"bad dataset", func(p *MetadataPlanCandidate) { p.Arguments.DatasetURN = "urn:li:dataset:(bad\nname)" }},
		{"oversize dataset", func(p *MetadataPlanCandidate) {
			p.Arguments.DatasetURN = "urn:li:dataset:(" + strings.Repeat("界", 683) + ")"
		}},
		{"bad enrollment", func(p *MetadataPlanCandidate) { p.Arguments.EnrollmentDigest = "" }},
		{"bad run", func(p *MetadataPlanCandidate) { p.RunID = "not-a-uuid" }},
		{"bad breaker", func(p *MetadataPlanCandidate) { p.BreakerEpoch = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := metadataPlanFixture()
			tc.edit(&p)
			got, err := sealMetadataPlanCandidate(p)
			if err == nil || got != (MetadataPlanCandidate{}) {
				t.Fatal("invalid candidate accepted")
			}
		})
	}
	p := metadataPlanFixture()
	sealed, err := sealMetadataPlanCandidate(p)
	if err != nil {
		t.Fatal(err)
	}
	sealed.PlanHash = strings.Repeat("0", 64)
	if matchMetadataPlanCandidate(sealed, p) == nil {
		t.Fatal("invalid stored hash accepted")
	}
}
