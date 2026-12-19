package decision

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// Private V6 catalog contract. Require the caller to pin search_path to the
// reviewed schema. Expressions are reviewed PostgreSQL 16 deparser values;
// no learning expected values from the live database under inspection.
func verifyMetadataTrustCatalog(ctx context.Context, tx *sql.Tx) error {
	for _, table := range []struct {
		name, columns, pk string
		force bool
		checks, policies, triggers int
	}{
		{"metadata_receipt_trust_history", "tenant_id:text,issuer:text,revision:bigint,snapshot_sha256:text,payload:bytea", "tenant_id,issuer,revision", true, 5, 2, 3},
		{"metadata_receipt_trust_logins", "login_role:name,tenant_id:text,issuer:text,login_kind:text", "login_role", false, 3, 1, 0},
	} {
		var ok bool
		err := tx.QueryRowContext(ctx, `
			WITH rel AS (
				SELECT c.* FROM pg_catalog.pg_class c
				JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
				WHERE n.nspname=pg_catalog.current_schema() AND c.relname=$1
			), attrs AS (
				SELECT a.* FROM pg_catalog.pg_attribute a,rel
				WHERE a.attrelid=rel.oid AND a.attnum>0 AND NOT a.attisdropped
			)
			SELECT (SELECT count(*)=1 FROM rel WHERE relkind='r' AND relpersistence='p'
			    AND relrowsecurity AND relforcerowsecurity=$4
			    AND relowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid=pg_catalog.to_regclass('schema_migrations')))
			  AND (SELECT string_agg(attname||':'||pg_catalog.format_type(atttypid,atttypmod),',' ORDER BY attnum)=$2
			    AND bool_and(attnotnull AND NOT atthasdef AND attgenerated='' AND attidentity='') FROM attrs)
			  AND NOT EXISTS (SELECT 1 FROM rel,LATERAL pg_catalog.aclexplode(
			    COALESCE(rel.relacl,pg_catalog.acldefault('r',rel.relowner))) acl WHERE acl.grantee=0)
			  AND NOT EXISTS (SELECT 1 FROM attrs,LATERAL pg_catalog.aclexplode(attrs.attacl) acl WHERE acl.grantee=0)
			  AND (SELECT count(*)=1 FROM pg_catalog.pg_constraint c,rel
			    JOIN pg_catalog.pg_index i ON i.indrelid=rel.oid
			    WHERE c.conrelid=rel.oid AND c.conindid=i.indexrelid AND c.contype='p'
			      AND c.convalidated AND NOT c.condeferrable AND i.indisprimary AND i.indisvalid AND i.indisready AND i.indisunique
			      AND i.indnatts=i.indnkeyatts AND i.indpred IS NULL AND i.indexprs IS NULL
			      AND (SELECT string_agg(a.attname,',' ORDER BY k.ord)
			           FROM unnest(c.conkey) WITH ORDINALITY k(num,ord)
			           JOIN attrs a ON a.attnum=k.num)=$3)
			  AND (SELECT count(*)=$5+1 FROM pg_catalog.pg_constraint c,rel WHERE c.conrelid=rel.oid)
			  AND (SELECT count(*)=$5 FROM pg_catalog.pg_constraint c,rel WHERE c.conrelid=rel.oid AND c.contype='c' AND c.convalidated AND NOT c.connoinherit)
			  AND (SELECT count(*)=$6 FROM pg_catalog.pg_policy p,rel WHERE p.polrelid=rel.oid)
			  AND (SELECT count(*)=$7 FROM pg_catalog.pg_trigger t,rel WHERE t.tgrelid=rel.oid)
		`, table.name,table.columns,table.pk,table.force,table.checks,table.policies,table.triggers).Scan(&ok)
		if err!=nil || !ok { return fmt.Errorf("%w: trust catalog relation %s: %v",ErrCatalogDrift,table.name,err) }
	}

	for _, check := range []struct{ table,column,expression string }{
		{"metadata_receipt_trust_history","tenant_id","(tenant_id <> ''::text)"},
		{"metadata_receipt_trust_history","issuer","(issuer <> ''::text)"},
		{"metadata_receipt_trust_history","revision","((revision >= 1) AND (revision <= 256))"},
		{"metadata_receipt_trust_history","snapshot_sha256","(snapshot_sha256 ~ '^[a-f0-9]{64}$'::text)"},
		{"metadata_receipt_trust_history","payload","((octet_length(payload) >= 1) AND (octet_length(payload) <= 8192))"},
		{"metadata_receipt_trust_logins","tenant_id","(tenant_id <> ''::text)"},
		{"metadata_receipt_trust_logins","issuer","(issuer <> ''::text)"},
		{"metadata_receipt_trust_logins","login_kind","(login_kind = ANY (ARRAY['publisher'::text, 'reader'::text]))"},
	} {
		var expression string
		err:=tx.QueryRowContext(ctx,`
			SELECT pg_catalog.pg_get_expr(conbin,conrelid)
			FROM pg_catalog.pg_constraint
			WHERE conrelid=pg_catalog.to_regclass($1) AND conname=$2
			  AND contype='c' AND convalidated AND NOT connoinherit
		`,check.table,check.table+"_"+check.column+"_check").Scan(&expression)
		if err!=nil || expression!=check.expression {
			return fmt.Errorf("%w: trust CHECK %s.%s: installed %q: %v",ErrCatalogDrift,check.table,check.column,expression,err)
		}
	}

	const selectPredicate = "(EXISTS ( SELECT 1 FROM metadata_receipt_trust_logins login WHERE ((login.login_role = SESSION_USER) AND (login.tenant_id = metadata_receipt_trust_history.tenant_id) AND (login.issuer = metadata_receipt_trust_history.issuer))))"
	const insertPredicate = "(EXISTS ( SELECT 1 FROM metadata_receipt_trust_logins login WHERE ((login.login_role = SESSION_USER) AND (login.login_kind = 'publisher'::text) AND (login.tenant_id = metadata_receipt_trust_history.tenant_id) AND (login.issuer = metadata_receipt_trust_history.issuer))))"
	for _, policy:=range []struct{ table,name,command,using,check string }{
		{"metadata_receipt_trust_logins","metadata_trust_login_self","r","(login_role = SESSION_USER)",""},
		{"metadata_receipt_trust_history","metadata_trust_history_select","r",selectPredicate,""},
		{"metadata_receipt_trust_history","metadata_trust_history_insert","a","",insertPredicate},
	} {
		var using,check string
		err:=tx.QueryRowContext(ctx,`
			SELECT COALESCE(pg_catalog.pg_get_expr(polqual,polrelid),''),
			       COALESCE(pg_catalog.pg_get_expr(polwithcheck,polrelid),'')
			FROM pg_catalog.pg_policy
			WHERE polrelid=pg_catalog.to_regclass($1) AND polname=$2 AND polcmd::text=$3
			  AND polpermissive AND polroles=ARRAY[0]::oid[]
		`,policy.table,policy.name,policy.command).Scan(&using,&check)
		normalize:=func(s string)string{return strings.Join(strings.Fields(s)," ")}
		if err!=nil || normalize(using)!=policy.using || normalize(check)!=policy.check {
			return fmt.Errorf("%w: trust policy %s: USING=%q CHECK=%q: %v",ErrCatalogDrift,policy.name,normalize(using),normalize(check),err)
		}
	}
	var ok bool
	err:=tx.QueryRowContext(ctx,`
		SELECT count(*)=3 FROM pg_catalog.pg_trigger t
		WHERE t.tgrelid=pg_catalog.to_regclass('metadata_receipt_trust_history')
		  AND NOT t.tgisinternal AND t.tgenabled='O'
		  AND t.tgfoid=pg_catalog.to_regprocedure('reject_decision_record_mutation()')
		  AND t.tgqual IS NULL AND t.tgattr::text='' AND t.tgnargs=0
		  AND t.tgconstraint=0 AND NOT t.tgdeferrable AND NOT t.tginitdeferred
		  AND ((t.tgname='metadata_trust_no_update' AND t.tgtype=19)
		    OR (t.tgname='metadata_trust_no_delete' AND t.tgtype=11)
		    OR (t.tgname='metadata_trust_no_truncate' AND t.tgtype=34))
	`).Scan(&ok)
	if err!=nil || !ok { return fmt.Errorf("%w: trust history triggers: %v",ErrCatalogDrift,err) }
	// Reuse the V5-reviewed shared mutation function source/owner check,
	// plus its exact CHECK expressions; V6 cannot run independently of V5.
	return verifyMetadataCandidateChecks(ctx,tx)
}
