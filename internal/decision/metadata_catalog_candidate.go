package decision

import (
	"context"
	"database/sql"
	"fmt"
)

// verifyMetadataCandidateCatalogShape is an unpublished V5 building block.
// The caller must pin search_path to the reviewed schema. This checks
// structural invariants only: exact CHECK/policy expressions, trigger
// handler body, migration history and effective runtime ACLs still require
// independent attestation. Do not use this as a production readiness gate.
func verifyMetadataCandidateCatalogShape(ctx context.Context, tx *sql.Tx) error {
	var ok bool
	err := tx.QueryRowContext(ctx, `
		WITH rel AS MATERIALIZED (
			SELECT c.* FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = pg_catalog.current_schema()
			  AND c.relname = 'metadata_decision_records'
		), attrs AS MATERIALIZED (
			SELECT a.* FROM pg_catalog.pg_attribute a, rel
			WHERE a.attrelid = rel.oid AND a.attnum > 0 AND NOT a.attisdropped
		), expected(name, type_oid) AS (
			VALUES ('schema_version', 'pg_catalog.text'::regtype),
			       ('tenant_id', 'pg_catalog.text'::regtype),
			       ('invocation_id', 'pg_catalog.text'::regtype),
			       ('plan_hash', 'pg_catalog.text'::regtype),
			       ('observation_sha256', 'pg_catalog.text'::regtype),
			       ('record_sha256', 'pg_catalog.text'::regtype),
			       ('created_at', 'pg_catalog.timestamptz'::regtype),
			       ('payload', 'pg_catalog.bytea'::regtype)
		)
		SELECT
			(SELECT count(*) = 1 FROM rel
			 WHERE relkind = 'r' AND relpersistence = 'p'
			   AND relrowsecurity AND relforcerowsecurity
			   AND relowner = (SELECT relowner FROM pg_catalog.pg_class
			                   WHERE oid = pg_catalog.to_regclass('schema_migrations')))
			AND (SELECT count(*) = 8 FROM attrs)
			AND (SELECT count(*) = 8 FROM attrs a JOIN expected e
			     ON a.attname = e.name AND a.atttypid = e.type_oid
			     WHERE a.attnotnull AND a.attgenerated = '' AND a.attidentity = '' AND NOT a.atthasdef)
			AND NOT EXISTS (
				SELECT 1 FROM rel, LATERAL pg_catalog.aclexplode(
					COALESCE(rel.relacl, pg_catalog.acldefault('r', rel.relowner))) acl
				WHERE acl.grantee = 0
			)
			AND (SELECT count(*) = 1 FROM pg_catalog.pg_constraint c
			     JOIN rel ON rel.oid = c.conrelid
			     JOIN pg_catalog.pg_index i ON i.indexrelid = c.conindid
			     WHERE c.contype = 'p' AND c.convalidated AND NOT c.condeferrable
			       AND i.indisvalid AND i.indisready AND i.indisunique
			       AND i.indnkeyatts = 2 AND i.indnatts = 2
			       AND c.conkey = ARRAY[
			         (SELECT attnum FROM attrs WHERE attname = 'tenant_id'),
			         (SELECT attnum FROM attrs WHERE attname = 'invocation_id')
			       ]::smallint[])
			AND (SELECT count(*) = 8 FROM pg_catalog.pg_constraint c, rel
			     WHERE c.conrelid = rel.oid AND c.contype = 'c' AND c.convalidated)
			AND (SELECT count(*) = 2 FROM pg_catalog.pg_policy p, rel WHERE p.polrelid = rel.oid)
			AND (SELECT count(*) = 2 FROM pg_catalog.pg_policy p, rel
			     WHERE p.polrelid = rel.oid AND p.polpermissive AND p.polroles = ARRAY[0]::oid[]
			       AND ((p.polname = 'metadata_records_tenant_select' AND p.polcmd = 'r'
			             AND p.polqual IS NOT NULL AND p.polwithcheck IS NULL)
			         OR (p.polname = 'metadata_records_tenant_insert' AND p.polcmd = 'a'
			             AND p.polqual IS NULL AND p.polwithcheck IS NOT NULL)))
			AND (SELECT count(*) = 3 FROM pg_catalog.pg_trigger t, rel
			     WHERE t.tgrelid = rel.oid AND NOT t.tgisinternal)
			AND (SELECT count(*) = 3 FROM pg_catalog.pg_trigger t, rel
			     WHERE t.tgrelid = rel.oid AND NOT t.tgisinternal AND t.tgenabled = 'O'
			       AND t.tgfoid = pg_catalog.to_regprocedure('reject_decision_record_mutation()')
			       AND t.tgqual IS NULL AND t.tgattr::text = '' AND t.tgnargs = 0
			       AND ((t.tgname = 'metadata_records_no_update' AND t.tgtype = 19)
			         OR (t.tgname = 'metadata_records_no_delete' AND t.tgtype = 11)
			         OR (t.tgname = 'metadata_records_no_truncate' AND t.tgtype = 34)))
	`).Scan(&ok)
	if err != nil || !ok {
		return fmt.Errorf("%w: metadata candidate catalog shape: %v", ErrCatalogDrift, err)
	}
	return nil
}
