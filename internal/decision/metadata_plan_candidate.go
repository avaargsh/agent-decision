package decision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This candidate-only wire is separate from the deployed SRE decision.v1
// plan. Existing PlanStep lacks arguments, and its validators intentionally
// forbid protected writes. Do not route this type through those validators,
// publish it as a Guard receipt, or treat a matching hash as authority.
const metadataPlanCandidateSchema = "decision.metadata-plan-candidate.v1"

var metadataRunID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var metadataResource = regexp.MustCompile(`^datahub-source\.[0-9a-f]{64}$`)
var metadataDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// MetadataCaptureArguments matches the four enrolled capture arguments used
// by ACP, Data Agent and Guard; it cannot carry an endpoint or credential.
type MetadataCaptureArguments struct {
	DatasetURN       string `json:"dataset_urn"`
	SnapshotDigest   string `json:"snapshot_digest"`
	CandidateDigest  string `json:"candidate_digest"`
	EnrollmentDigest string `json:"enrollment_digest"`
}

// MetadataPlanCandidate describes exactly one proposed step. Runtime and ACP
// must independently resolve every identity, fence, capability and scope;
// this struct alone is never a published/committed Decision record or proof
// of consent, reviewer approval, Permit, current policy or execution safety.
type MetadataPlanCandidate struct {
	SchemaVersion     string                   `json:"schema_version"`
	TenantID          string                   `json:"tenant_id"`
	ProjectID         string                   `json:"project_id"`
	SubjectID         string                   `json:"subject_id"`
	AgentID           string                   `json:"agent_id"`
	AgentReleaseID    string                   `json:"agent_release_id"`
	SessionID         string                   `json:"session_id"`
	PolicyRevision    string                   `json:"policy_revision"`
	RunID             string                   `json:"run_id"`
	RunAttemptID      string                   `json:"run_attempt_id"`
	TurnID            string                   `json:"turn_id"`
	StepID            string                   `json:"step_id"`
	Capability        CapabilityRef            `json:"capability"`
	ResourceRef       string                   `json:"resource_ref"`
	Arguments         MetadataCaptureArguments `json:"arguments"`
	ToolBindingDigest string                   `json:"tool_binding_digest"`
	Audience          string                   `json:"audience"`
	BreakerEpoch      int64                    `json:"breaker_epoch"`
	BreakerVersion    int64                    `json:"breaker_version"`
	PlanHash          string                   `json:"plan_hash"`
}

// sealMetadataPlanCandidate computes a Decision-local, domain-separated
// candidate hash over all typed fields. This is not Guard's ActionHash.
// The caller supplies trusted expectations separately in match; callers may
// not use this function to prove that their own submitted plan is authorized.
func sealMetadataPlanCandidate(p MetadataPlanCandidate) (MetadataPlanCandidate, error) {
	if p.SchemaVersion != metadataPlanCandidateSchema || !metadataRunID.MatchString(p.RunID) || !metadataRunID.MatchString(p.RunAttemptID) || !metadataRunID.MatchString(p.TurnID) || p.BreakerEpoch < 1 || p.BreakerVersion < 1 {
		return MetadataPlanCandidate{}, ErrAuthorityRejected
	}
	for _, id := range []string{p.TenantID, p.ProjectID, p.SubjectID, p.AgentID, p.AgentReleaseID, p.SessionID, p.PolicyRevision, p.StepID} {
		if !nameRe.MatchString(id) {
			return MetadataPlanCandidate{}, ErrAuthorityRejected
		}
	}
	c := p.Capability
	if c.ID != "data.metadata.lineage.capture" || c.Version != "0.1.0" || c.EffectClass != "protected_write" || c.Idempotency != "guard_permit_once" || !c.TenantScoped || !digestRe.MatchString(c.ContractSHA256) || !metadataDigest.MatchString(c.InputSchemaRef) || !metadataDigest.MatchString(c.OutputSchemaRef) || !metadataResource.MatchString(p.ResourceRef) || !digestRe.MatchString(p.ToolBindingDigest) || p.Audience != "data-agent" {
		return MetadataPlanCandidate{}, ErrAuthorityRejected
	}
	a := p.Arguments
	if !metadataDigest.MatchString(a.SnapshotDigest) || !metadataDigest.MatchString(a.CandidateDigest) || !metadataDigest.MatchString(a.EnrollmentDigest) || len(a.DatasetURN) > 2048 || !utf8.ValidString(a.DatasetURN) || !strings.HasPrefix(a.DatasetURN, "urn:li:dataset:(") || !strings.HasSuffix(a.DatasetURN, ")") || strings.IndexFunc(a.DatasetURN, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return MetadataPlanCandidate{}, ErrAuthorityRejected
	}
	p.PlanHash = ""
	raw, err := json.Marshal(p)
	if err != nil {
		return MetadataPlanCandidate{}, ErrAuthorityRejected
	}
	h := sha256.Sum256(append([]byte("decision-metadata-plan-candidate-v1\x00"), raw...))
	p.PlanHash = hex.EncodeToString(h[:])
	return p, nil
}

// matchMetadataPlanCandidate checks a stored candidate against an independently
// resolved expectation, not against caller-supplied values. This pure check
// establishes consistency only. No Store, authority handler, or planner is
// wired to it until the metadata-specific Runtime/ACP contracts are reviewed.
func matchMetadataPlanCandidate(stored, expected MetadataPlanCandidate) error {
	want, err := sealMetadataPlanCandidate(expected)
	if err != nil || stored != want {
		return ErrAuthorityRejected
	}
	return nil
}
