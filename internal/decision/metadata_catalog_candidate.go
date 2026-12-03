package decision

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// verifyMetadataCandidateCatalogShape is an unpublished V5 building block.
// The caller must pin search_path to the reviewed schema. This checks
// structural invariants plus reviewed CHECK, RLS and mutation handler.
// Migration history and full runtime role attestation remain separate.
// Do not use this unpublished check as a production readiness gate.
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
	if err := verifyMetadataCandidateChecks(ctx, tx); err != nil {
		return err
	}
	return verifyMetadataCandidatePolicies(ctx, tx)
}

// Pin reviewed expressions, not values learned from the installed catalog.
// PostgreSQL 16 deparser changes require deliberate review; fail closed.
func verifyMetadataCandidateChecks(ctx context.Context, tx *sql.Tx) error {
	checks := []struct{ column, expression string }{
		{"schema_version", "(schema_version = 'decision.metadata-record-candidate.v1'::text)"},
		{"tenant_id", "(tenant_id <> ''::text)"},
		{"invocation_id", "(invocation_id <> ''::text)"},
		{"plan_hash", "(plan_hash ~ '^[a-f0-9]{64}$'::text)"},
		{"observation_sha256", "(observation_sha256 ~ '^[a-f0-9]{64}$'::text)"},
		{"record_sha256", "(record_sha256 ~ '^[a-f0-9]{64}$'::text)"},
		{"created_at", "isfinite(created_at)"},
		{"payload", "((octet_length(payload) >= 1) AND (octet_length(payload) <= 32768))"},
	}
	for _, check := range checks {
		name := "metadata_decision_records_" + check.column + "_check"
		var expression string
		var valid bool
		err := tx.QueryRowContext(ctx, `
			SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid),
			       c.contype = 'c' AND c.convalidated AND NOT c.connoinherit
			FROM pg_catalog.pg_constraint c
			WHERE c.conrelid = pg_catalog.to_regclass('metadata_decision_records')
			  AND c.conname = $1
		`, name).Scan(&expression, &valid)
		if err != nil || !valid || expression != check.expression {
			return fmt.Errorf("%w: metadata CHECK %s: installed %q: %v", ErrCatalogDrift, name, expression, err)
		}
	}
	// CREATE OR REPLACE preserves the function OID. The reviewed V1 source
	// and execution attributes must be verified independently of the trigger.
	var source string
	var valid bool
	err := tx.QueryRowContext(ctx, `
		SELECT p.prosrc, p.pronargs = 0 AND p.prokind = 'f'
		       AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
		       AND p.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype
		       AND p.provolatile = 'v' AND NOT p.prosecdef AND p.proconfig IS NULL
		       AND p.proowner = (SELECT relowner FROM pg_catalog.pg_class
		                         WHERE oid = pg_catalog.to_regclass('schema_migrations'))
		FROM pg_catalog.pg_proc p
		WHERE p.oid = pg_catalog.to_regprocedure('reject_decision_record_mutation()')
	`).Scan(&source, &valid)
	const expected = `BEGIN
    RAISE EXCEPTION 'decision_records are append-only';
END;`
	if err != nil || !valid || strings.TrimSpace(source) != expected {
		return fmt.Errorf("%w: metadata mutation handler source/attributes: %v", ErrCatalogDrift, err)
	}
	return nil
}

// PostgreSQL 16 deparses the approved RLS predicates into this expression.
// Normalize layout only; never lowercase literals or accept token subsets.
// A different server deparser requires explicit compatibility review.
func verifyMetadataCandidatePolicies(ctx context.Context, tx *sql.Tx) error {
	const expected = "((tenant_id = NULLIF(current_setting('decision.tenant_id'::text, true), ''::text)) AND (EXISTS ( SELECT 1 FROM decision_tenant_logins login WHERE ((login.login_role = SESSION_USER) AND (login.login_kind = 'application'::text) AND (login.tenant_id = metadata_decision_records.tenant_id)))))"
	for _, policy := range []struct{ name, command string }{
		{"metadata_records_tenant_select", "r"},
		{"metadata_records_tenant_insert", "a"},
	} {
		var using, check string
		err := tx.QueryRowContext(ctx, `
			SELECT COALESCE(pg_catalog.pg_get_expr(p.polqual,p.polrelid),''),
			       COALESCE(pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid),'')
			FROM pg_catalog.pg_policy p
			WHERE p.polrelid = pg_catalog.to_regclass('metadata_decision_records')
			  AND p.polname = $1 AND p.polcmd::text = $2
		`, policy.name, policy.command).Scan(&using, &check)
		normalize := func(s string) string { return strings.Join(strings.Fields(s), " ") }
		wantUsing, wantCheck := "", ""
		if policy.command == "r" {
			wantUsing = expected
		} else {
			wantCheck = expected
		}
		if err != nil || normalize(using) != wantUsing || normalize(check) != wantCheck {
			return fmt.Errorf("%w: metadata policy %s: USING=%q CHECK=%q: %v", ErrCatalogDrift, policy.name, normalize(using), normalize(check), err)
		}
	}
	return nil
}
