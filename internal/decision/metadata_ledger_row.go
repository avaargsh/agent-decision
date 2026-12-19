package decision

import (
	"encoding/json"
	"fmt"
	"time"
)

// metadataLedgerRow defines the private, versioned persistence boundary.
// Payload is canonical JSON bytes for BYTEA storage, never a JSONB round trip.
// This is not a committed receipt or a live authorization proof.
type metadataLedgerRow struct {
	SchemaVersion     string
	TenantID          string
	InvocationID      string
	PlanHash          string
	ObservationSHA256 string
	RecordSHA256      string
	CreatedAt         time.Time
	Payload           []byte
}

// Prepare a row only from independently resolved observations, not from a
// client-supplied record. Retries preserve observation identity, not the
// proposed creation timestamp or record digest.
func (c *metadataCandidateResolver) prepareMetadataLedgerRow(expected metadataResolvedCandidate, now time.Time) (metadataLedgerRow, error) {
	record, err := c.sealRecordCandidate(expected, now)
	if err != nil {
		return metadataLedgerRow{}, err
	}
	payload, err := json.Marshal(record)
	if err != nil || len(payload) > maxMetadataRecordCandidateBytes {
		return metadataLedgerRow{}, ErrAuthorityRejected
	}
	return metadataLedgerRow{
		SchemaVersion: record.SchemaVersion,
		TenantID: record.TenantID,
		InvocationID: record.InvocationID,
		PlanHash: record.Plan.PlanHash,
		ObservationSHA256: record.ObservationSHA256,
		RecordSHA256: record.RecordSHA256,
		CreatedAt: record.CreatedAt,
		Payload: payload,
	}, nil
}

// Check the canonical payload against a separately resolved expectation,
// then compare every independently scanned index column. A replay returns
// the original record, never a freshly stamped candidate. Callers must
// supply rows from a trusted tenant-scoped transaction; this codec alone
// does not attest storage, tenant routing, commit or authorization.
func (c *metadataCandidateResolver) verifyMetadataLedgerRow(row metadataLedgerRow, expected metadataResolvedCandidate) (metadataRecordCandidate, error) {
	record, err := c.verifyRecordCandidate(row.Payload, expected)
	if err != nil {
		return metadataRecordCandidate{}, err
	}
	if row.SchemaVersion != record.SchemaVersion ||
		row.TenantID != record.TenantID ||
		row.InvocationID != record.InvocationID ||
		row.PlanHash != record.Plan.PlanHash ||
		row.ObservationSHA256 != record.ObservationSHA256 ||
		row.RecordSHA256 != record.RecordSHA256 ||
		row.CreatedAt.IsZero() || !row.CreatedAt.Equal(record.CreatedAt) {
		return metadataRecordCandidate{}, fmt.Errorf("%w: metadata ledger index/payload mismatch", ErrCatalogDrift)
	}
	return record, nil
}
