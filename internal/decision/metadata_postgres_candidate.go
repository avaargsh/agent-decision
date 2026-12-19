package decision

import (
	"context"
	"time"
)

// saveOrGetMetadataCandidate is an unpublished persistence implementation.
// Only a deployment-bound store and independently resolved expectation are
// accepted. The V5 migration and its catalog/role proof must be installed
// before any production caller is wired. A committed candidate is not a
// signed decision receipt or authorization to execute.
func (s *PostgresStore) saveOrGetMetadataCandidate(ctx context.Context, resolver *metadataCandidateResolver, expected metadataResolvedCandidate, now time.Time) (metadataRecordCandidate, bool, error) {
	var empty metadataRecordCandidate
	if s == nil || s.db == nil || s.bound == nil {
		return empty, false, ErrStoreUnavailable
	}
	if err := ctx.Err(); err != nil {
		return empty, false, err
	}
	row, err := resolver.prepareMetadataLedgerRow(expected, now)
	if err != nil {
		return empty, false, err
	}
	tx, err := s.beginTenantTx(ctx, row.TenantID, false)
	if err != nil {
		return empty, false, err
	}
	defer tx.Rollback()

	result, err := tx.ExecContext(ctx, `
		INSERT INTO metadata_decision_records
			(schema_version, tenant_id, invocation_id, plan_hash, observation_sha256, record_sha256, created_at, payload)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant_id, invocation_id) DO NOTHING`,
		row.SchemaVersion, row.TenantID, row.InvocationID, row.PlanHash,
		row.ObservationSHA256, row.RecordSHA256, row.CreatedAt, row.Payload)
	if err != nil {
		return empty, false, storeUnavailable("insert metadata candidate", err)
	}
	n, err := result.RowsAffected()
	if err != nil || (n != 0 && n != 1) {
		return empty, false, ErrStoreUnavailable
	}
	// READ COMMITTED uses a new snapshot after ON CONFLICT waits on a
	// concurrent inserter. Verify the actual persisted row even on insertion.
	var stored metadataLedgerRow
	err = tx.QueryRowContext(ctx, `
		SELECT schema_version, tenant_id, invocation_id, plan_hash, observation_sha256, record_sha256, created_at, payload
		FROM metadata_decision_records WHERE tenant_id = $1 AND invocation_id = $2`,
		row.TenantID, row.InvocationID).Scan(
		&stored.SchemaVersion, &stored.TenantID, &stored.InvocationID, &stored.PlanHash,
		&stored.ObservationSHA256, &stored.RecordSHA256, &stored.CreatedAt, &stored.Payload)
	if err != nil {
		return empty, false, storeUnavailable("read metadata candidate", err)
	}
	if n == 0 && stored.ObservationSHA256 != row.ObservationSHA256 {
		return empty, false, ErrConflict
	}
	record, err := resolver.verifyMetadataLedgerRow(stored, expected)
	if err != nil {
		return empty, false, err
	}
	if n == 1 && stored.RecordSHA256 != row.RecordSHA256 {
		return empty, false, ErrCatalogDrift
	}
	if err := tx.Commit(); err != nil {
		return empty, false, storeUnavailable("commit metadata candidate", err)
	}
	return record, n == 1, nil
}
