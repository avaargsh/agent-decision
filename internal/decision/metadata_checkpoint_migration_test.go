package decision

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestMetadataCheckpointMigrationV1(t *testing.T) {
	dsn:=os.Getenv("DATABASE_URL")
	if dsn=="" { t.Skip("DATABASE_URL is not configured") }
	ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second)
	defer cancel()
	admin,err:=sql.Open("pgx",dsn)
	if err!=nil { t.Fatal(err) }
	defer admin.Close()
	var decisionDB string
	if err:=admin.QueryRowContext(ctx,"SELECT current_database()").Scan(&decisionDB);err!=nil { t.Fatal(err) }
	name:="checkpoint_install_"+fmt.Sprint(time.Now().UnixNano())
	role:=name+"_attest"
	if _,err:=admin.ExecContext(ctx,"CREATE DATABASE "+name);err!=nil { t.Fatal(err) }
	defer func(){
		_,_=admin.Exec("DROP DATABASE "+name+" WITH (FORCE)")
		_,_=admin.Exec("DROP ROLE "+role)
	}()
	cfg,err:=pgx.ParseConfig(dsn)
	if err!=nil { t.Fatal(err) }
	cfg.Database=name
	db:=stdlib.OpenDB(*cfg)
	defer db.Close()
	exec:=func(q string,args ...any){t.Helper();if _,err:=db.ExecContext(ctx,q,args...);err!=nil { t.Fatal(err) }}
	exec("CREATE SCHEMA anchor")
	if err:=migrateMetadataCheckpointV1(ctx,admin,"anchor",name,decisionDB);!errors.Is(err,ErrCatalogDrift) { t.Fatalf("wrong database accepted: %v",err) }
	if err:=migrateMetadataCheckpointV1(ctx,db,"anchor",name,name);!errors.Is(err,ErrCatalogDrift) { t.Fatalf("same database pin accepted: %v",err) }
	if err:=verifyInstalledMetadataCheckpointV1(ctx,db,"anchor",name,decisionDB);!errors.Is(err,ErrCatalogDrift) { t.Fatalf("missing installation accepted: %v",err) }
	// Two independent pools must serialize fresh install and exact re-entry.
	other:=stdlib.OpenDB(*cfg)
	defer other.Close()
	results:=make(chan error,2)
	for _,pool:=range []*sql.DB{db,other} {
		go func(pool *sql.DB){results<-migrateMetadataCheckpointV1(ctx,pool,"anchor",name,decisionDB)}(pool)
	}
	for i:=0;i<2;i++ { if err:=<-results;err!=nil { t.Fatalf("concurrent install: %v",err) } }
	var digest string
	if err:=db.QueryRowContext(ctx,"SELECT checksum FROM anchor.checkpoint_schema_migrations WHERE version=1 AND name='0001_receipt_checkpoint.sql'").Scan(&digest);err!=nil || !digestRe.MatchString(digest) { t.Fatalf("migration identity: %v",err) }
	// Independent restricted catalog LOGIN, not a data reader or owner.
	exec("CREATE ROLE "+role+" LOGIN PASSWORD 'ephemeral_"+role+"'")
	exec("GRANT USAGE ON SCHEMA anchor TO "+role)
	exec("GRANT SELECT ON anchor.checkpoint_schema_migrations TO "+role)
	readerCfg:=*cfg
	readerCfg.User,readerCfg.Password=role,"ephemeral_"+role
	reader:=stdlib.OpenDB(readerCfg)
	defer reader.Close()
	if err:=verifyInstalledMetadataCheckpointV1(ctx,reader,"anchor",name,decisionDB);err!=nil { t.Fatalf("restricted attestation: %v",err) }
	for _,q:=range []string{
		"UPDATE anchor.checkpoint_schema_migrations SET checksum=repeat('0',64)",
		"DELETE FROM anchor.checkpoint_schema_migrations",
		"TRUNCATE anchor.checkpoint_schema_migrations",
	} {
		if _,err:=db.ExecContext(ctx,q);err==nil { t.Fatalf("migration history mutation accepted: %s",q) }
	}
	for _,q:=range []string{"SELECT * FROM anchor.receipt_checkpoints","SELECT * FROM anchor.receipt_checkpoint_logins","UPDATE anchor.checkpoint_schema_migrations SET checksum=repeat('0',64)","CREATE TABLE anchor.forbidden(id integer)"} {
		if _,err:=reader.ExecContext(ctx,q);err==nil { t.Fatalf("restricted attestor access accepted: %s",q) }
	}
	// Re-entry cannot repair altered history or catalog.
	for _,drift:=range []struct{weaken,restore string}{
		{"ALTER TABLE anchor.checkpoint_schema_migrations DISABLE TRIGGER checkpoint_schema_migrations_no_update; UPDATE anchor.checkpoint_schema_migrations SET checksum=repeat('0',64)","UPDATE anchor.checkpoint_schema_migrations SET checksum='"+digest+"'; ALTER TABLE anchor.checkpoint_schema_migrations ENABLE TRIGGER checkpoint_schema_migrations_no_update"},
		{"ALTER TABLE anchor.receipt_checkpoints DISABLE TRIGGER checkpoint_insert_fence","ALTER TABLE anchor.receipt_checkpoints ENABLE TRIGGER checkpoint_insert_fence"},
		{"GRANT SELECT ON anchor.checkpoint_schema_migrations TO PUBLIC","REVOKE SELECT ON anchor.checkpoint_schema_migrations FROM PUBLIC"},
	} {
		exec(drift.weaken)
		if err:=verifyInstalledMetadataCheckpointV1(ctx,reader,"anchor",name,decisionDB);!errors.Is(err,ErrCatalogDrift) { t.Fatalf("attestation accepted %s: %v",drift.weaken,err) }
		if err:=migrateMetadataCheckpointV1(ctx,db,"anchor",name,decisionDB);!errors.Is(err,ErrCatalogDrift) { t.Fatalf("migrator accepted %s: %v",drift.weaken,err) }
		exec(drift.restore)
		if err:=verifyInstalledMetadataCheckpointV1(ctx,reader,"anchor",name,decisionDB);err!=nil { t.Fatalf("restored attestation: %v",err) }
	}
	exec("CREATE TABLE anchor.unreviewed_extra (payload text)")
	if err:=verifyInstalledMetadataCheckpointV1(ctx,reader,"anchor",name,decisionDB);!errors.Is(err,ErrCatalogDrift) { t.Fatalf("unreviewed relation accepted: %v",err) }
	exec("DROP TABLE anchor.unreviewed_extra")
	exec("GRANT CREATE ON SCHEMA anchor TO PUBLIC")
	if err:=verifyInstalledMetadataCheckpointV1(ctx,reader,"anchor",name,decisionDB);!errors.Is(err,ErrCatalogDrift) { t.Fatalf("PUBLIC schema CREATE accepted: %v",err) }
	exec("REVOKE CREATE ON SCHEMA anchor FROM PUBLIC")
	if err:=verifyInstalledMetadataCheckpointV1(ctx,reader,"anchor",name,decisionDB);err!=nil { t.Fatalf("restored schema ACL rejected: %v",err) }
	// A future version is never silently adopted. Insert it only after all
	// restoration checks because the history ledger is append-only.
	exec("INSERT INTO anchor.checkpoint_schema_migrations VALUES (2,'future.sql',repeat('a',64))")
	if err:=verifyInstalledMetadataCheckpointV1(ctx,reader,"anchor",name,decisionDB);!errors.Is(err,ErrCatalogDrift) { t.Fatalf("future migration accepted: %v",err) }
	if err:=migrateMetadataCheckpointV1(ctx,db,"anchor",name,decisionDB);!errors.Is(err,ErrCatalogDrift) { t.Fatalf("migrator accepted future migration: %v",err) }
	exec("CREATE SCHEMA legacy")
	exec("CREATE TABLE legacy.receipt_checkpoints (revision bigint)")
	if err:=migrateMetadataCheckpointV1(ctx,db,"legacy",name,decisionDB);!errors.Is(err,ErrCatalogDrift) { t.Fatalf("unversioned schema silently adopted: %v",err) }
	var absent bool
	if err:=db.QueryRowContext(ctx,"SELECT to_regclass('legacy.checkpoint_schema_migrations') IS NULL").Scan(&absent);err!=nil || !absent { t.Fatalf("legacy schema mutated: %v",err) }
}
