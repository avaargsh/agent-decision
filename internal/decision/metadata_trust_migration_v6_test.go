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

func TestMetadataTrustMigrationV6FreshAttestation(t *testing.T) {
	dsn:=os.Getenv("DATABASE_URL")
	if dsn=="" { t.Skip("DATABASE_URL is not configured") }
	ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second)
	defer cancel()
	admin,err:=sql.Open("pgx",dsn)
	if err!=nil { t.Fatal(err) }
	defer admin.Close()
	schema:="meta_v6_"+fmt.Sprint(time.Now().UnixNano())
	role:=schema+"_attest"
	exec:=func(q string,args ...any) {
		t.Helper()
		if _,err:=admin.ExecContext(ctx,q,args...);err!=nil { t.Fatal(err) }
	}
	exec("CREATE SCHEMA "+schema)
	defer func(){
		_,_=admin.Exec("DROP SCHEMA "+schema+" CASCADE")
		_,_=admin.Exec("DROP OWNED BY "+role)
		_,_=admin.Exec("DROP ROLE "+role)
	}()
	if err:=migrateMetadataSchemaV6(ctx,admin,schema);err!=nil { t.Fatal(err) }
	if err:=migrateMetadataSchemaV6(ctx,admin,schema);err!=nil { t.Fatal(err) }
	exec("CREATE ROLE "+role+" LOGIN PASSWORD 'ephemeral_"+role+"'")
	exec("GRANT USAGE ON SCHEMA "+schema+" TO "+role)
	exec("GRANT SELECT ON "+schema+".schema_migrations TO "+role)
	cfg,err:=pgx.ParseConfig(dsn)
	if err!=nil { t.Fatal(err) }
	cfg.User,cfg.Password=role,"ephemeral_"+role
	reader:=stdlib.OpenDB(*cfg)
	defer reader.Close()
	var actual string
	if err:=reader.QueryRowContext(ctx,"SELECT session_user").Scan(&actual);err!=nil || actual!=role { t.Fatalf("attestor identity: %v",err) }
	if err:=verifyInstalledMetadataCatalogV6(ctx,reader,schema);err!=nil { t.Fatalf("restricted V6 attestation: %v",err) }
	var n int
	if err:=admin.QueryRowContext(ctx,"SELECT count(*) FROM "+schema+".schema_migrations").Scan(&n);err!=nil || n!=6 { t.Fatalf("version count: %d %v",n,err) }
	for _,table:=range []string{"metadata_receipt_trust_history","metadata_receipt_trust_logins","metadata_decision_records","decision_records","outbox_events"} {
		if _,err:=reader.ExecContext(ctx,"SELECT * FROM "+schema+"."+table);err==nil { t.Fatalf("attestor data read accepted: %s",table) }
	}
	if _,err:=reader.ExecContext(ctx,"CREATE TABLE "+schema+".forbidden(id integer)");err==nil { t.Fatal("attestor DDL accepted") }
	var digest string
	if err:=admin.QueryRowContext(ctx,"SELECT checksum FROM "+schema+".schema_migrations WHERE version=6 AND name='0006_metadata_receipt_trust_history.sql'").Scan(&digest);err!=nil || !digestRe.MatchString(digest) { t.Fatalf("V6 checksum: %v",err) }
	exec("UPDATE "+schema+".schema_migrations SET checksum=repeat('0',64) WHERE version=6")
	if err:=verifyInstalledMetadataCatalogV6(ctx,reader,schema);!errors.Is(err,ErrCatalogDrift) { t.Fatal("V6 checksum drift accepted") }
	if err:=migrateMetadataSchemaV6(ctx,admin,schema);err==nil { t.Fatal("V6 migrator accepted checksum drift") }
	exec("UPDATE "+schema+".schema_migrations SET checksum=$1 WHERE version=6",digest)
	exec("ALTER TABLE "+schema+".metadata_receipt_trust_history DISABLE TRIGGER metadata_trust_no_update")
	if err:=verifyInstalledMetadataCatalogV6(ctx,reader,schema);!errors.Is(err,ErrCatalogDrift) { t.Fatal("V6 catalog drift accepted") }
	if err:=migrateMetadataSchemaV6(ctx,admin,schema);!errors.Is(err,ErrCatalogDrift) { t.Fatalf("V6 migrator accepted catalog drift: %v",err) }
	exec("ALTER TABLE "+schema+".metadata_receipt_trust_history ENABLE TRIGGER metadata_trust_no_update")
	if err:=verifyInstalledMetadataCatalogV6(ctx,reader,schema);err!=nil { t.Fatal(err) }
	if err:=VerifyInstalledCatalogInSchema(ctx,reader,schema);!errors.Is(err,ErrCatalogDrift) { t.Fatal("V4 accepted V6") }
	if err:=verifyInstalledMetadataCatalogV5(ctx,reader,schema);!errors.Is(err,ErrCatalogDrift) { t.Fatal("V5 accepted V6") }
}
