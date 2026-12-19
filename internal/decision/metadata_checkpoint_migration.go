package decision

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
)

const checkpointMigrationName = "0001_receipt_checkpoint.sql"

//go:embed checkpoint_migrations/0001_receipt_checkpoint.sql
var checkpointMigrationV1 []byte

// The independent database name is deployment-owned, not request input.
// The name pin is not a physical cluster or TLS identity proof.
func pinCheckpointInstallation(ctx context.Context,tx *sql.Tx,schema,checkpointDB,decisionDB string) error {
	if checkpointDB=="" || decisionDB=="" || checkpointDB==decisionDB || !validDecisionSchema(schema) {
		return ErrCatalogDrift
	}
	var actual string
	if err:=tx.QueryRowContext(ctx,"SELECT pg_catalog.current_database()").Scan(&actual);err!=nil || actual!=checkpointDB {
		return fmt.Errorf("%w: checkpoint database pin mismatch",ErrCatalogDrift)
	}
	if _,err:=tx.ExecContext(ctx,`SELECT pg_catalog.set_config('search_path',pg_catalog.format('%I, pg_catalog, pg_temp',$1::text),true)`,schema);err!=nil {
		return fmt.Errorf("%w: checkpoint schema pin: %v",ErrCatalogDrift,err)
	}
	if err:=tx.QueryRowContext(ctx,"SELECT pg_catalog.current_schema()").Scan(&actual);err!=nil || actual!=schema {
		return fmt.Errorf("%w: checkpoint schema unavailable",ErrCatalogDrift)
	}
	return nil
}

// InstallMetadataCheckpointV1 applies the independent Checkpoint V1 migration.
// The database names are deployment configuration pins, not proof of physical
// PostgreSQL cluster identity. The caller must use a dedicated owner credential.
func InstallMetadataCheckpointV1(ctx context.Context, db *sql.DB, schema, checkpointDatabase, decisionDatabase string) error {
	return migrateMetadataCheckpointV1(ctx, db, schema, checkpointDatabase, decisionDatabase)
}

// VerifyInstalledMetadataCheckpointV1 is a read-only, non-repairing deployment
// attestation. Its caller should use a dedicated LOGIN with SELECT only on the
// checkpoint migration ledger and USAGE on the selected schema.
func VerifyInstalledMetadataCheckpointV1(ctx context.Context, db *sql.DB, schema, checkpointDatabase, decisionDatabase string) error {
	return verifyInstalledMetadataCheckpointV1(ctx, db, schema, checkpointDatabase, decisionDatabase)
}

// V1 is an explicit fresh-install/re-entry path. Never create a schema,
// adopt an unversioned installation or repair changed history automatically.
func migrateMetadataCheckpointV1(ctx context.Context,db *sql.DB,schema,checkpointDB,decisionDB string) error {
	if ctx==nil || db==nil { return ErrStoreUnavailable }
	tx,err:=db.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelReadCommitted})
	if err!=nil { return storeUnavailable("begin checkpoint installation",err) }
	defer tx.Rollback()
	if err:=pinCheckpointInstallation(ctx,tx,schema,checkpointDB,decisionDB);err!=nil { return err }
	if _,err:=tx.ExecContext(ctx,"SELECT pg_catalog.pg_advisory_xact_lock(71003,1)");err!=nil {
		return storeUnavailable("lock checkpoint installation",err)
	}
	var exists bool
	if err:=tx.QueryRowContext(ctx,"SELECT pg_catalog.to_regclass('checkpoint_schema_migrations') IS NOT NULL").Scan(&exists);err!=nil { return ErrCatalogDrift }
	if !exists {
		var empty bool
		err:=tx.QueryRowContext(ctx,`
			SELECT NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1)
			   AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1)
			   AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname=$1)
		`,schema).Scan(&empty)
		if err!=nil || !empty { return fmt.Errorf("%w: refusing to adopt nonempty unversioned checkpoint schema",ErrCatalogDrift) }
		if _,err:=tx.ExecContext(ctx,string(checkpointMigrationV1));err!=nil { return storeUnavailable("apply checkpoint V1",err) }
		if _,err:=tx.ExecContext(ctx,"INSERT INTO checkpoint_schema_migrations(version,name,checksum) VALUES (1,$1,$2)",checkpointMigrationName,acpHash(checkpointMigrationV1));err!=nil { return storeUnavailable("record checkpoint V1 checksum",err) }
	}
	if err:=verifyCheckpointInstallationTx(ctx,tx);err!=nil { return err }
	if err:=tx.Commit();err!=nil { return storeUnavailable("commit checkpoint installation",err) }
	return nil
}

// This separate read-only attestor never migrates. The deployed runtime
// LOGINs should not receive access to the installation history.
func verifyInstalledMetadataCheckpointV1(ctx context.Context,db *sql.DB,schema,checkpointDB,decisionDB string) error {
	if ctx==nil || db==nil { return ErrStoreUnavailable }
	tx,err:=db.BeginTx(ctx,&sql.TxOptions{ReadOnly:true,Isolation:sql.LevelRepeatableRead})
	if err!=nil { return storeUnavailable("begin checkpoint attestation",err) }
	defer tx.Rollback()
	if err:=pinCheckpointInstallation(ctx,tx,schema,checkpointDB,decisionDB);err!=nil { return err }
	if err:=verifyCheckpointInstallationTx(ctx,tx);err!=nil { return err }
	if err:=tx.Commit();err!=nil { return storeUnavailable("commit checkpoint attestation",err) }
	return nil
}

func verifyCheckpointInstallationTx(ctx context.Context,tx *sql.Tx) error {
	var ok bool
	err:=tx.QueryRowContext(ctx,`
		WITH rel AS (
		 SELECT c.* FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
		 WHERE n.nspname=pg_catalog.current_schema() AND c.relname='checkpoint_schema_migrations'
		), attrs AS (
		 SELECT a.* FROM pg_catalog.pg_attribute a,rel WHERE a.attrelid=rel.oid AND a.attnum>0 AND NOT a.attisdropped
		)
		SELECT (SELECT count(*)=1 FROM rel WHERE relkind='r' AND relpersistence='p'
		  AND NOT relrowsecurity AND relowner=(SELECT nspowner FROM pg_catalog.pg_namespace WHERE nspname=pg_catalog.current_schema()))
		AND (SELECT string_agg(attname||':'||pg_catalog.format_type(atttypid,atttypmod),',' ORDER BY attnum)='version:integer,name:text,checksum:text'
		  AND bool_and(attnotnull AND NOT atthasdef AND attgenerated='' AND attidentity='') FROM attrs)
		AND NOT EXISTS (SELECT 1 FROM rel,LATERAL pg_catalog.aclexplode(COALESCE(rel.relacl,pg_catalog.acldefault('r',rel.relowner))) acl WHERE acl.grantee=0)
		AND NOT EXISTS (SELECT 1 FROM attrs,LATERAL pg_catalog.aclexplode(attrs.attacl) acl WHERE acl.grantee=0)
		AND (SELECT count(*)=1 FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_index i ON i.indrelid=c.conrelid AND i.indexrelid=c.conindid,rel
		  WHERE c.conrelid=rel.oid AND c.contype='p' AND c.convalidated AND NOT c.condeferrable AND c.conkey=ARRAY[1]::smallint[]
		    AND i.indisprimary AND i.indisvalid AND i.indisready AND i.indisunique AND i.indnatts=i.indnkeyatts AND i.indpred IS NULL AND i.indexprs IS NULL)
		AND (SELECT count(*)=4 FROM pg_catalog.pg_constraint c,rel WHERE c.conrelid=rel.oid)
		AND (SELECT count(*)=3 FROM pg_catalog.pg_constraint c,rel WHERE c.conrelid=rel.oid AND c.contype='c' AND c.convalidated AND NOT c.connoinherit)
		AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policy p,rel WHERE p.polrelid=rel.oid)
		AND (SELECT count(*)=3 AND count(*) FILTER (WHERE
		  ((t.tgname='checkpoint_schema_migrations_no_update' AND t.tgtype=19)
		    OR (t.tgname='checkpoint_schema_migrations_no_delete' AND t.tgtype=11)
		    OR (t.tgname='checkpoint_schema_migrations_no_truncate' AND t.tgtype=34))
		  AND t.tgfoid=pg_catalog.to_regprocedure('reject_checkpoint_mutation()')
		  AND t.tgenabled='O' AND t.tgqual IS NULL AND t.tgattr::text=''
		  AND t.tgnargs=0 AND t.tgconstraint=0 AND NOT t.tgdeferrable AND NOT t.tginitdeferred)=3
		  FROM pg_catalog.pg_trigger t,rel WHERE t.tgrelid=rel.oid)
		AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n,LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl,pg_catalog.acldefault('n',n.nspowner))) acl
		  WHERE n.nspname=pg_catalog.current_schema() AND acl.privilege_type='CREATE' AND acl.grantee<>n.nspowner)
		AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
		  WHERE n.nspname=pg_catalog.current_schema() AND c.relkind IN ('r','p','v','m','f','S')
		    AND c.relname NOT IN ('checkpoint_schema_migrations','receipt_checkpoints','receipt_checkpoint_logins'))
		AND (SELECT count(*)=2 AND count(DISTINCT p.proname)=2 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
		  WHERE n.nspname=pg_catalog.current_schema() AND p.proname IN ('reject_checkpoint_mutation','lock_checkpoint_scope'))
		AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
		  WHERE n.nspname=pg_catalog.current_schema() AND p.proname NOT IN ('reject_checkpoint_mutation','lock_checkpoint_scope'))
	`).Scan(&ok)
	if err!=nil || !ok { return fmt.Errorf("%w: checkpoint migration history catalog: %v",ErrCatalogDrift,err) }
	for _, check := range []struct{name,expression string}{
		{"checkpoint_schema_migrations_version_check","(version > 0)"},
		{"checkpoint_schema_migrations_name_check","(name <> ''::text)"},
		{"checkpoint_schema_migrations_checksum_check","(checksum ~ '^[a-f0-9]{64}$'::text)"},
	} {
		var expression string
		err:=tx.QueryRowContext(ctx,`SELECT pg_catalog.pg_get_expr(conbin,conrelid) FROM pg_catalog.pg_constraint
			WHERE conrelid=pg_catalog.to_regclass('checkpoint_schema_migrations') AND conname=$1
			  AND contype='c' AND convalidated AND NOT connoinherit`,check.name).Scan(&expression)
		if err!=nil || expression!=check.expression { return fmt.Errorf("%w: checkpoint migration constraint %s: %q: %v",ErrCatalogDrift,check.name,expression,err) }
	}
	var count int
	var matches bool
	err=tx.QueryRowContext(ctx,"SELECT count(*),COALESCE(bool_and(version=1 AND name=$1 AND checksum=$2),false) FROM checkpoint_schema_migrations",checkpointMigrationName,acpHash(checkpointMigrationV1)).Scan(&count,&matches)
	if err!=nil || count!=1 || !matches { return fmt.Errorf("%w: checkpoint migration history version/name/checksum mismatch",ErrCatalogDrift) }
	return verifyMetadataCheckpointCatalog(ctx,tx)
}
