package decision

import (
	"context"
	"encoding/json"
	"time"
)

const metadataRecordCandidateSchema = "decision.metadata-record-candidate.v1"
const maxMetadataRecordCandidateBytes = 32 * 1024

// This exact-byte envelope is an unpublished candidate, not a database
// commit, Decision receipt, signed ACP publication, approval or Permit.
// Do not feed it to the existing SRE DecisionRecord store or Outbox.
type metadataRecordCandidate struct {
	SchemaVersion     string                   `json:"schema_version"`
	TenantID          string                   `json:"tenant_id"`
	InvocationID      string                   `json:"invocation_id"`
	ObservationSHA256 string                   `json:"observation_sha256"`
	CreatedAt         time.Time                `json:"created_at"`
	Runtime           RuntimeMetadataAuthority `json:"runtime"`
	ACP               metadataACPObservation   `json:"acp"`
	Plan              MetadataPlanCandidate    `json:"plan"`
	RecordSHA256      string                   `json:"record_sha256"`
}

// Use only an independently resolved candidate and deployment-pinned resolver.
// ObservationSHA256 is stable across retries of identical observations;
// RecordSHA256 also commits creation time and the entire typed envelope.
func (c *metadataCandidateResolver) sealRecordCandidate(resolved metadataResolvedCandidate, now time.Time) (metadataRecordCandidate, error) {
	var empty metadataRecordCandidate
	r := resolved.Runtime
	if c == nil || c.runtime == nil || !r.valid(c.runtime.tenant, r.RunID, r.InvocationID) {
		return empty, ErrAuthorityRejected
	}
	a, p, err := c.bindACP(r, resolved.ACP)
	if err != nil || p != resolved.Plan {
		return empty, ErrAuthorityRejected
	}
	now = now.UTC().Truncate(time.Microsecond)
	if now.IsZero() {
		return empty, ErrAuthorityRejected
	}
	observations, err := json.Marshal(struct {
		Runtime RuntimeMetadataAuthority `json:"runtime"`
		ACP     metadataACPObservation   `json:"acp"`
		Plan    MetadataPlanCandidate    `json:"plan"`
	}{r, a, p})
	if err != nil {
		return empty, ErrAuthorityRejected
	}
	record := metadataRecordCandidate{SchemaVersion: metadataRecordCandidateSchema, TenantID: r.TenantID, InvocationID: r.InvocationID, ObservationSHA256: acpHash(append([]byte("decision-metadata-observation-v1\x00"), observations...)), CreatedAt: now, Runtime: r, ACP: a, Plan: p}
	raw, err := json.Marshal(record)
	if err != nil || len(raw)+64 > maxMetadataRecordCandidateBytes {
		return empty, ErrAuthorityRejected
	}
	record.RecordSHA256 = acpHash(append([]byte("decision-metadata-record-candidate-v1\x00"), raw...))
	return record, nil
}

func (c *metadataCandidateResolver) resolveRecord(ctx context.Context, runID, invocation string) (metadataRecordCandidate, error) {
	resolved, err := c.resolve(ctx, runID, invocation)
	if err != nil {
		return metadataRecordCandidate{}, err
	}
	if ctx.Err() != nil {
		return metadataRecordCandidate{}, ErrAuthorityUnavailable
	}
	return c.sealRecordCandidate(resolved, time.Now())
}

// Compare persisted exact bytes to a fresh independent expectation, never to
// expectations extracted from the record being checked. No JSONB round-trip
// is supported by this codec; storage must preserve the canonical bytes.
// This is consistency verification, not an atomic live authorization fence.
func (c *metadataCandidateResolver) verifyRecordCandidate(raw []byte, expected metadataResolvedCandidate) (metadataRecordCandidate, error) {
	var stored metadataRecordCandidate
	if !decodeACP(raw, maxMetadataRecordCandidateBytes, &stored, true) {
		return metadataRecordCandidate{}, ErrAuthorityRejected
	}
	want, err := c.sealRecordCandidate(expected, stored.CreatedAt)
	if err != nil || stored != want {
		return metadataRecordCandidate{}, ErrAuthorityRejected
	}
	return stored, nil
}
