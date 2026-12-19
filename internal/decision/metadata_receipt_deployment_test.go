package decision

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestPinnedPostgresPeerVerification(t *testing.T) {
	leaf:=[]byte("dedicated postgres server certificate")
	sum:=sha256.Sum256(leaf)
	want:=hex.EncodeToString(sum[:])
	cert:=&x509.Certificate{Raw:leaf}
	for _,tc:=range []struct{name string; state tls.ConnectionState; pin string; ok bool}{
		{"valid TLS 1.3 pin",tls.ConnectionState{Version:tls.VersionTLS13,PeerCertificates:[]*x509.Certificate{cert},VerifiedChains:[][]*x509.Certificate{{cert}}},want,true},
		{"wrong certificate",tls.ConnectionState{Version:tls.VersionTLS13,PeerCertificates:[]*x509.Certificate{cert},VerifiedChains:[][]*x509.Certificate{{cert}}},strings.Repeat("a",64),false},
		{"TLS 1.2",tls.ConnectionState{Version:tls.VersionTLS12,PeerCertificates:[]*x509.Certificate{cert},VerifiedChains:[][]*x509.Certificate{{cert}}},want,false},
		{"unverified chain",tls.ConnectionState{Version:tls.VersionTLS13,PeerCertificates:[]*x509.Certificate{cert}},want,false},
		{"missing peer",tls.ConnectionState{Version:tls.VersionTLS13},want,false},
	} {
		t.Run(tc.name,func(t *testing.T){
			err:=verifyPinnedPostgresPeer(tc.state,tc.pin)
			if (err==nil)!=tc.ok { t.Fatalf("verification error=%v want success=%v",err,tc.ok) }
		})
	}
}

func TestOpenPinnedPostgresRejectsDisabledOrIncompleteTLS(t *testing.T) {
	ctx:=context.Background()
	pin:=strings.Repeat("a",64)
	for _,tc:=range []struct{name,dsn,fingerprint,schema string}{
		{"missing DSN","","decision","decision"},
		{"invalid fingerprint","postgres://user:pass@localhost/db?sslmode=verify-full","not-a-pin","decision"},
		{"TLS disabled","postgres://user:pass@localhost/db?sslmode=disable",pin,"decision"},
		{"invalid schema","postgres://user:pass@localhost/db?sslmode=disable",pin,"bad-schema;drop"},
	} {
		t.Run(tc.name,func(t *testing.T){
			if db,err:=OpenPinnedPostgres(ctx,tc.dsn,tc.fingerprint,tc.schema);err==nil {
				if db!=nil { _=db.Close() }
				t.Fatal("unverified PostgreSQL connection accepted")
			}
		})
	}
}

func TestPinnedMetadataReceiptDatabaseSet(t *testing.T) {
	db:=func(fingerprint string)*PinnedPostgres{return &PinnedPostgres{db:&sql.DB{},serverCertSHA256:fingerprint,verified:true}}
	decisionPin:=strings.Repeat("a",64)
	checkpointPin:=strings.Repeat("b",64)
	good:=[]*PinnedPostgres{db(decisionPin),db(decisionPin),db(decisionPin),db(checkpointPin)}
	if err:=validatePinnedMetadataReceiptDatabaseSet(good[0],good[1],good[2],good[3]);err!=nil { t.Fatalf("valid separated pins rejected: %v",err) }
	cases:=[]struct{name string; pools []*PinnedPostgres}{
		{"missing application",[]*PinnedPostgres{nil,good[1],good[2],good[3]}},
		{"unverified history",[]*PinnedPostgres{good[0],&PinnedPostgres{db:&sql.DB{},serverCertSHA256:decisionPin},good[2],good[3]}},
		{"checkpoint shares decision identity",[]*PinnedPostgres{good[0],good[1],good[2],db(decisionPin)}},
		{"history endpoint mismatch",[]*PinnedPostgres{good[0],db(checkpointPin),good[2],good[3]}},
		{"attestor endpoint mismatch",[]*PinnedPostgres{good[0],good[1],db(checkpointPin),good[3]}},
	}
	for _,tc:=range cases {
		t.Run(tc.name,func(t *testing.T){
			if err:=validatePinnedMetadataReceiptDatabaseSet(tc.pools[0],tc.pools[1],tc.pools[2],tc.pools[3]);err==nil {
				t.Fatal("unsafe PostgreSQL identity set accepted")
			}
		})
	}
}

func TestMetadataReceiptDeploymentCatalogAttestorIsReadOnly(t *testing.T) {
	dsn:=os.Getenv("DATABASE_URL")
	if dsn=="" { t.Skip("DATABASE_URL is not configured") }
	ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second)
	defer cancel()
	admin,err:=sql.Open("pgx",dsn)
	if err!=nil { t.Fatal(err) }
	defer admin.Close()
	schema:="meta_receipt_deploy_"+fmt.Sprint(time.Now().UnixNano())
	role:=schema+"_attestor"
	if _,err:=admin.ExecContext(ctx,"CREATE SCHEMA "+schema);err!=nil { t.Fatal(err) }
	defer func(){ _,_=admin.Exec("DROP SCHEMA "+schema+" CASCADE");_,_=admin.Exec("DROP OWNED BY "+role);_,_=admin.Exec("DROP ROLE "+role) }()
	if err:=migrateMetadataSchemaV6(ctx,admin,schema);err!=nil { t.Fatal(err) }
	for _,q:=range []string{
		"CREATE ROLE "+role+" LOGIN PASSWORD 'ephemeral_"+role+"'",
		"GRANT USAGE ON SCHEMA "+schema+" TO "+role,
		"GRANT SELECT ON "+schema+".schema_migrations TO "+role,
	} { if _,err:=admin.ExecContext(ctx,q);err!=nil { t.Fatal(err) } }
	cfg,err:=pgx.ParseConfig(dsn)
	if err!=nil { t.Fatal(err) }
	cfg.User,cfg.Password=role,"ephemeral_"+role
	cfg.RuntimeParams["search_path"]=schema+", pg_catalog, pg_temp"
	attestor:=stdlib.OpenDB(*cfg)
	defer attestor.Close()
	if err:=VerifyMetadataReceiptDeploymentCatalog(ctx,attestor,schema);err!=nil { t.Fatalf("restricted catalog attestor rejected: %v",err) }
	if _,err:=admin.ExecContext(ctx,"GRANT SELECT ON "+schema+".decision_records TO "+role);err!=nil { t.Fatal(err) }
	if err:=VerifyMetadataReceiptDeploymentCatalog(ctx,attestor,schema);!errors.Is(err,ErrCatalogDrift) { t.Fatal("attestor with unreviewed table read accepted") }
	if _,err:=admin.ExecContext(ctx,"REVOKE SELECT ON "+schema+".decision_records FROM "+role);err!=nil { t.Fatal(err) }
	if _,err:=admin.ExecContext(ctx,"GRANT UPDATE ON "+schema+".schema_migrations TO "+role);err!=nil { t.Fatal(err) }
	if err:=VerifyMetadataReceiptDeploymentCatalog(ctx,attestor,schema);!errors.Is(err,ErrCatalogDrift) { t.Fatal("attestor with migration write accepted") }
	if _,err:=admin.ExecContext(ctx,"REVOKE UPDATE ON "+schema+".schema_migrations FROM "+role);err!=nil { t.Fatal(err) }
	if _,err:=admin.ExecContext(ctx,"GRANT UPDATE (checksum) ON "+schema+".schema_migrations TO "+role);err!=nil { t.Fatal(err) }
	if err:=VerifyMetadataReceiptDeploymentCatalog(ctx,attestor,schema);!errors.Is(err,ErrCatalogDrift) { t.Fatal("attestor with column-level migration write accepted") }
	if _,err:=admin.ExecContext(ctx,"REVOKE UPDATE (checksum) ON "+schema+".schema_migrations FROM "+role);err!=nil { t.Fatal(err) }
	if err:=VerifyMetadataReceiptDeploymentCatalog(ctx,attestor,schema);err!=nil { t.Fatalf("restored attestor rejected: %v",err) }
}
