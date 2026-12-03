package decision

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// Separate checkpoint catalog contract. Require the caller to pin search_path to the
// reviewed schema. Expressions are reviewed PostgreSQL 16 deparser values;
// no learning expected values from the live database under inspection.
func verifyMetadataCheckpointCatalog(ctx context.Context, tx *sql.Tx) error {
	for _, table := range []struct {
		name, columns, pk string
		force bool
		checks, policies, triggers int
	}{
		{"receipt_checkpoints", "tenant_id:text,issuer:text,revision:bigint,digest:text,previous_digest:text", "tenant_id,issuer,revision", true, 4, 2, 4},
		{"receipt_checkpoint_logins", "login_role:name,tenant_id:text,issuer:text,login_kind:text", "login_role", false, 3, 1, 0},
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
			    AND relowner=(SELECT nspowner FROM pg_catalog.pg_namespace WHERE nspname=pg_catalog.current_schema()))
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
		if err!=nil || !ok { return fmt.Errorf("%w: checkpoint catalog relation %s: %v",ErrCatalogDrift,table.name,err) }
	}

	for _, check := range []struct{ table,column,expression string }{
		{"receipt_checkpoints","tenant_id","(tenant_id <> ''::text)"},
		{"receipt_checkpoints","issuer","(issuer <> ''::text)"},
		{"receipt_checkpoints","revision","((revision >= 1) AND (revision <= 256))"},
		{"receipt_checkpoints","digest","(digest ~ '^[a-f0-9]{64}$'::text)"},
		{"receipt_checkpoint_logins","tenant_id","(tenant_id <> ''::text)"},
		{"receipt_checkpoint_logins","issuer","(issuer <> ''::text)"},
		{"receipt_checkpoint_logins","login_kind","(login_kind = ANY (ARRAY['publisher'::text, 'reader'::text]))"},
	} {
		var expression string
		err:=tx.QueryRowContext(ctx,`
			SELECT pg_catalog.pg_get_expr(conbin,conrelid)
			FROM pg_catalog.pg_constraint
			WHERE conrelid=pg_catalog.to_regclass($1) AND conname=$2
			  AND contype='c' AND convalidated AND NOT connoinherit
		`,check.table,check.table+"_"+check.column+"_check").Scan(&expression)
		if err!=nil || expression!=check.expression {
			return fmt.Errorf("%w: checkpoint CHECK %s.%s: installed %q: %v",ErrCatalogDrift,check.table,check.column,expression,err)
		}
	}

	const selectPredicate = "(EXISTS ( SELECT 1 FROM receipt_checkpoint_logins login WHERE ((login.login_role = SESSION_USER) AND (login.tenant_id = receipt_checkpoints.tenant_id) AND (login.issuer = receipt_checkpoints.issuer))))"
	const insertPredicate = "(EXISTS ( SELECT 1 FROM receipt_checkpoint_logins login WHERE ((login.login_role = SESSION_USER) AND (login.login_kind = 'publisher'::text) AND (login.tenant_id = receipt_checkpoints.tenant_id) AND (login.issuer = receipt_checkpoints.issuer))))"
	for _, policy:=range []struct{ table,name,command,using,check string }{
		{"receipt_checkpoint_logins","checkpoint_login_self","r","(login_role = SESSION_USER)",""},
		{"receipt_checkpoints","checkpoint_history_select","r",selectPredicate,""},
		{"receipt_checkpoints","checkpoint_history_insert","a","",insertPredicate},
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
			return fmt.Errorf("%w: checkpoint policy %s: USING=%q CHECK=%q: %v",ErrCatalogDrift,policy.name,normalize(using),normalize(check),err)
		}
	}
	var ok bool
	err:=tx.QueryRowContext(ctx,`
		SELECT count(*)=4
		  AND count(*) FILTER (WHERE t.tgfoid=pg_catalog.to_regprocedure('reject_checkpoint_mutation()')
		    AND ((t.tgname='checkpoint_no_update' AND t.tgtype=19)
		      OR (t.tgname='checkpoint_no_delete' AND t.tgtype=11)
		      OR (t.tgname='checkpoint_no_truncate' AND t.tgtype=34)))=3
		  AND count(*) FILTER (WHERE t.tgname='checkpoint_insert_fence'
		    AND t.tgfoid=pg_catalog.to_regprocedure('lock_checkpoint_scope()') AND t.tgtype=7)=1
		FROM pg_catalog.pg_trigger t
		WHERE t.tgrelid=pg_catalog.to_regclass('receipt_checkpoints')
		  AND NOT t.tgisinternal AND t.tgenabled='O'
		  AND t.tgqual IS NULL AND t.tgattr::text='' AND t.tgnargs=0
		  AND t.tgconstraint=0 AND NOT t.tgdeferrable AND NOT t.tginitdeferred
	`).Scan(&ok)
	if err!=nil || !ok { return fmt.Errorf("%w: checkpoint triggers: %v",ErrCatalogDrift,err) }
	var source string
	err=tx.QueryRowContext(ctx,`
		SELECT p.prosrc,p.pronargs=0 AND p.prokind='f'
		  AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
		  AND p.prorettype='pg_catalog.trigger'::pg_catalog.regtype
		  AND p.provolatile='v' AND NOT p.prosecdef AND p.proconfig IS NULL
		  AND p.proowner=(SELECT nspowner FROM pg_catalog.pg_namespace WHERE nspname=pg_catalog.current_schema())
		  AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee=0)
		FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure('reject_checkpoint_mutation()')
	`).Scan(&source,&ok)
	const expected=`BEGIN
    RAISE EXCEPTION 'checkpoint is append-only';
END;`
	if err!=nil || !ok || strings.TrimSpace(source)!=expected {
		return fmt.Errorf("%w: checkpoint handler source/attributes: %v",ErrCatalogDrift,err)
	}
	var lockSource string
	err=tx.QueryRowContext(ctx,`
		SELECT p.prosrc,p.pronargs=0 AND p.prokind='f'
		  AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
		  AND p.prorettype='pg_catalog.trigger'::pg_catalog.regtype
		  AND p.provolatile='v' AND NOT p.prosecdef AND p.proconfig IS NULL
		  AND p.proowner=(SELECT nspowner FROM pg_catalog.pg_namespace WHERE nspname=pg_catalog.current_schema())
		  AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee=0)
		FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure('lock_checkpoint_scope()')
	`).Scan(&lockSource,&ok)
	const expectedLock=`BEGIN
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(pg_catalog.json_build_array(NEW.tenant_id, NEW.issuer)::text, 0)
    );
    RETURN NEW;
END;`
	if err!=nil || !ok || strings.TrimSpace(lockSource)!=expectedLock {
		return fmt.Errorf("%w: checkpoint insert fence handler: %v",ErrCatalogDrift,err)
	}
	return nil
}
