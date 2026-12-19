package decision

import (
	"context"
	"database/sql"
	"fmt"
)

// Verify only the new table boundary using the actual restricted login.
// This complements, but does not replace, the full V4 role attestation.
// No production routing or V5 migration is enabled by this helper.
func verifyMetadataCandidateRole(ctx context.Context, db *sql.DB, schema string, role RuntimeDatabaseRole, pin runtimeLoginBinding) error {
	if db == nil || !validDecisionSchema(schema) || (role != RuntimeRoleApplication && role != RuntimeRoleDispatcher) ||
		pin.Database == "" || pin.RoleName == "" || pin.RoleOID == 0 {
		return ErrCatalogDrift
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("%w: begin metadata role audit: %v", ErrCatalogDrift, err)
	}
	defer tx.Rollback()
	if err := verifyRuntimeTransactionIdentity(ctx, tx, schema, &pin); err != nil {
		return err
	}
	if err := verifyRuntimeLoginKindTx(ctx, tx, string(role)); err != nil {
		return err
	}
	if err := verifyMetadataCandidateACLTx(ctx, tx, schema, role); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: finish metadata role audit: %v", ErrCatalogDrift, err)
	}
	return nil
}

func verifyMetadataCandidateACLTx(ctx context.Context, tx *sql.Tx, schema string, role RuntimeDatabaseRole) error {
	want := role == RuntimeRoleApplication
	var ok bool
	err := tx.QueryRowContext(ctx, `
		WITH rel AS (
			SELECT c.oid, c.relowner FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = $1 AND c.relname = 'metadata_decision_records'
			  AND c.relkind = 'r'
		), rights AS (
			SELECT a.attnum, rel.oid FROM pg_catalog.pg_attribute a, rel
			WHERE a.attrelid = rel.oid AND a.attnum > 0 AND NOT a.attisdropped
		)
		SELECT (SELECT count(*) = 1 FROM rel
		        WHERE NOT pg_catalog.pg_has_role(current_user, relowner, 'MEMBER')
		          AND NOT pg_catalog.has_table_privilege(current_user, oid, 'DELETE,TRUNCATE,REFERENCES,TRIGGER,UPDATE')
		          AND NOT pg_catalog.has_table_privilege(current_user, oid, 'SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION'))
		       AND (SELECT count(*) = 8 FROM rights)
		       AND NOT EXISTS (
		         SELECT 1 FROM rights
		         WHERE pg_catalog.has_column_privilege(current_user, oid, attnum, 'SELECT') <> $2
		            OR pg_catalog.has_column_privilege(current_user, oid, attnum, 'INSERT') <> $2
		            OR pg_catalog.has_column_privilege(current_user, oid, attnum, 'UPDATE,REFERENCES')
		            OR pg_catalog.has_column_privilege(current_user, oid, attnum, 'SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')
		       )
	`, schema, want).Scan(&ok)
	if err != nil || !ok {
		return fmt.Errorf("%w: metadata effective table/column ACL: %v", ErrCatalogDrift, err)
	}
	return nil
}
