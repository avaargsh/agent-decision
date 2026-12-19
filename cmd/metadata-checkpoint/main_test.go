package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestRunRejectsIncompleteOrUnsafeConfiguration(t *testing.T) {
	ctx:=context.Background()
	db,err:=sql.Open("pgx","unused")
	if err!=nil { t.Fatal(err) }
	defer db.Close()
	for _,tc:=range []struct{name,mode,schema,checkpointDB,decisionDB string}{
		{"unknown mode","repair","anchor","checkpoint","decision"},
		{"missing schema","install","","checkpoint","decision"},
		{"missing checkpoint database","install","anchor","","decision"},
		{"missing decision database","install","anchor","checkpoint",""},
		{"same database","install","anchor","same","same"},
	} {
		t.Run(tc.name,func(t *testing.T){
			if err:=run(ctx,tc.mode,db,tc.schema,tc.checkpointDB,tc.decisionDB);err==nil { t.Fatal("unsafe or incomplete configuration accepted") }
		})
	}
	if err:=run(ctx,"attest",nil,"anchor","checkpoint","decision");err==nil { t.Fatal("nil attestor database accepted") }
}

func TestCheckpointInstallAndRestrictedAttestationCommand(t *testing.T) {
	dsn:=os.Getenv("DATABASE_URL")
	if dsn=="" { t.Skip("DATABASE_URL is not configured") }
	ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second)
	defer cancel()
	admin,err:=sql.Open("pgx",dsn)
	if err!=nil { t.Fatal(err) }
	defer admin.Close()
	if err:=admin.PingContext(ctx);err!=nil { t.Fatal(err) }
	base,err:=pgx.ParseConfig(dsn)
	if err!=nil { t.Fatal(err) }
	decisionDB:=base.Database
	checkpointDB:=fmt.Sprintf("checkpoint_cli_%d",time.Now().UnixNano())
	role:=checkpointDB+"_attest"
	if _,err:=admin.ExecContext(ctx,"CREATE DATABASE "+checkpointDB);err!=nil { t.Fatal(err) }
	defer func(){
		_,_=admin.Exec("DROP DATABASE "+checkpointDB+" WITH (FORCE)")
		_,_=admin.Exec("DROP ROLE "+role)
	}()
	cfg,err:=pgx.ParseConfig(dsn)
	if err!=nil { t.Fatal(err) }
	cfg.Database=checkpointDB
	owner:=stdlib.OpenDB(*cfg)
	defer owner.Close()
	if _,err:=owner.ExecContext(ctx,"CREATE SCHEMA anchor");err!=nil { t.Fatal(err) }
	if err:=run(ctx,"install",owner,"anchor",checkpointDB,decisionDB);err!=nil { t.Fatalf("install command: %v",err) }
	if err:=run(ctx,"install",owner,"anchor",checkpointDB,decisionDB);err!=nil { t.Fatalf("idempotent install command: %v",err) }
	if err:=run(ctx,"install",owner,"anchor","not_the_connected_checkpoint_db",decisionDB);err==nil { t.Fatal("wrong connected database pin accepted") }
	if err:=run(ctx,"install",owner,"anchor",decisionDB,decisionDB);err==nil { t.Fatal("equal checkpoint and decision database names accepted") }

	if _,err:=owner.ExecContext(ctx,"CREATE ROLE "+role+" LOGIN PASSWORD 'ephemeral_"+role+"'");err!=nil { t.Fatal(err) }
	if _,err:=owner.ExecContext(ctx,"GRANT USAGE ON SCHEMA anchor TO "+role);err!=nil { t.Fatal(err) }
	if _,err:=owner.ExecContext(ctx,"GRANT SELECT ON anchor.checkpoint_schema_migrations TO "+role);err!=nil { t.Fatal(err) }
	attestCfg,err:=pgx.ParseConfig(dsn)
	if err!=nil { t.Fatal(err) }
	attestCfg.Database,attestCfg.User,attestCfg.Password=checkpointDB,role,"ephemeral_"+role
	attestor:=stdlib.OpenDB(*attestCfg)
	defer attestor.Close()
	if err:=run(ctx,"attest",attestor,"anchor",checkpointDB,decisionDB);err!=nil { t.Fatalf("restricted attestation command: %v",err) }
	if _,err:=owner.ExecContext(ctx,"ALTER TABLE anchor.receipt_checkpoints DISABLE TRIGGER checkpoint_insert_fence");err!=nil { t.Fatal(err) }
	if err:=run(ctx,"attest",attestor,"anchor",checkpointDB,decisionDB);err==nil { t.Fatal("attestor accepted disabled checkpoint fence") }
}
