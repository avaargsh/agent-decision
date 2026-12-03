package decision

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

func TestMetadataTrustHistoryPostgresCandidate(t *testing.T) {
	dsn:=os.Getenv("DATABASE_URL")
	if dsn=="" { t.Skip("DATABASE_URL is not configured") }
	ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second)
	defer cancel()
	db,err:=sql.Open("pgx",dsn)
	if err!=nil { t.Fatal(err) }
	defer db.Close()
	other,err:=sql.Open("pgx",dsn)
	if err!=nil { t.Fatal(err) }
	defer other.Close()
	schema:="meta_trust_"+fmt.Sprint(time.Now().UnixNano())
	if _,err:=db.ExecContext(ctx,"CREATE SCHEMA "+schema);err!=nil { t.Fatal(err) }
	defer db.Exec("DROP SCHEMA "+schema+" CASCADE")
	if err:=migrateMetadataSchemaV5(ctx,db,schema);err!=nil { t.Fatal(err) }
	source,err:=os.ReadFile("testdata/metadata_receipt_trust_history_candidate.sql")
	if err!=nil { t.Fatal(err) }
	tx,err:=db.BeginTx(ctx,nil)
	if err!=nil { t.Fatal(err) }
	defer tx.Rollback()
	if _,err:=tx.ExecContext(ctx,"SET LOCAL search_path TO "+schema+", pg_catalog, pg_temp");err!=nil { t.Fatal(err) }
	if _,err:=tx.ExecContext(ctx,string(source));err!=nil { t.Fatal(err) }
	if err:=tx.Commit();err!=nil { t.Fatal(err) }
	a,privateA,err:=ed25519.GenerateKey(nil)
	if err!=nil { t.Fatal(err) }
	b,privateB,err:=ed25519.GenerateKey(nil)
	if err!=nil { t.Fatal(err) }
	makeTrust:=func(keys ...metadataReceiptKey)*metadataReceiptTrust {
		t.Helper()
		trust,err:=newMetadataReceiptTrust("tenant-a","decision",keys)
		if err!=nil { t.Fatal(err) }
		return trust
	}
	initial:=makeTrust(metadataReceiptKey{a,metadataReceiptActive})
	rotated:=makeTrust(metadataReceiptKey{a,metadataReceiptVerifyOnly},metadataReceiptKey{b,metadataReceiptActive})
	revoked:=makeTrust(metadataReceiptKey{a,metadataReceiptRevoked},metadataReceiptKey{b,metadataReceiptActive})
	raw,genesis,err:=encodeMetadataTrustSnapshot(initial,1,"")
	if err!=nil { t.Fatal(err) }
	raw2,anchor2,err:=encodeMetadataTrustSnapshot(initial,1,"")
	if err!=nil || !bytes.Equal(raw,raw2) || genesis!=anchor2 { t.Fatal("non-deterministic genesis") }
	s,err:=newMetadataTrustHistoryStore(db,schema,"tenant-a","decision",genesis)
	if err!=nil { t.Fatal(err) }
	s2,err:=newMetadataTrustHistoryStore(other,schema,"tenant-a","decision",genesis)
	if err!=nil { t.Fatal(err) }
	if _,_,err:=s.load(ctx,genesis);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("missing genesis accepted") }
	if err:=s.initialize(ctx,initial);err!=nil { t.Fatal(err) }
	if err:=s.initialize(ctx,initial);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("duplicate genesis accepted") }
	type result struct{ anchor metadataTrustAnchor; err error }
	results:=make(chan result,2)
	var wg sync.WaitGroup
	for _,writer:=range []*metadataTrustHistoryStore{s,s2} {
		wg.Add(1)
		go func(w *metadataTrustHistoryStore){ defer wg.Done(); anchor,err:=w.install(ctx,genesis,rotated);results<-result{anchor,err} }(writer)
	}
	wg.Wait()
	close(results)
	var second metadataTrustAnchor
	winners:=0
	for result:=range results {
		if result.err==nil { second=result.anchor;winners++ } else if !errors.Is(result.err,ErrAuthorityRejected) { t.Fatal(result.err) }
	}
	if winners!=1 || second.Revision!=2 { t.Fatalf("CAS winners: %d",winners) }
	if _,err:=s.install(ctx,genesis,rotated);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("stale CAS accepted") }
	third,err:=s2.install(ctx,second,revoked)
	if err!=nil { t.Fatal(err) }
	if _,err:=s.install(ctx,third,rotated);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("revocation reversed") }
	// A new store and connection reconstruct current state using an external
	// minimum checkpoint. No cached in-process revision is reused.
	reopened,err:=newMetadataTrustHistoryStore(other,schema,"tenant-a","decision",genesis)
	if err!=nil { t.Fatal(err) }
	authority,head,err:=reopened.load(ctx,third)
	if err!=nil || head!=third { t.Fatalf("restart recovery: %v",err) }
	if _,err:=authority.bindSigner(privateA);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("revoked signer restored") }
	if _,err:=authority.bindSigner(privateB);err!=nil { t.Fatal(err) }
	if _,_,err:=reopened.load(ctx,metadataTrustAnchor{Revision:4,SHA256:third.SHA256});!errors.Is(err,ErrAuthorityRejected) { t.Fatal("missing minimum checkpoint accepted") }
	table:=schema+".metadata_receipt_trust_history"
	for _,q:=range []string{"UPDATE "+table+" SET payload=payload","DELETE FROM "+table,"TRUNCATE "+table} {
		if _,err:=db.ExecContext(ctx,q);err==nil { t.Fatalf("history mutation accepted: %s",q) }
	}
	// Simulate restoring a database to an older backup with owner privileges.
	// The externally retained checkpoint detects the missing committed tail.
	if _,err:=db.ExecContext(ctx,"ALTER TABLE "+table+" DISABLE TRIGGER metadata_trust_no_delete");err!=nil { t.Fatal(err) }
	if _,err:=db.ExecContext(ctx,"DELETE FROM "+table+" WHERE revision=3");err!=nil { t.Fatal(err) }
	if _,_,err:=reopened.load(ctx,third);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("rollback behind checkpoint accepted") }
	if _,err:=db.ExecContext(ctx,"ALTER TABLE "+table+" ENABLE TRIGGER metadata_trust_no_delete");err!=nil { t.Fatal(err) }
	if _,_,err:=reopened.load(ctx,second);err!=nil { t.Fatalf("older valid prefix rejected: %v",err) }
	// Same-index payload substitution must fail even with a valid prefix.
	if _,err:=db.ExecContext(ctx,"ALTER TABLE "+table+" DISABLE TRIGGER metadata_trust_no_update");err!=nil { t.Fatal(err) }
	if _,err:=db.ExecContext(ctx,"UPDATE "+table+" SET payload=$1 WHERE revision=2",raw);err!=nil { t.Fatal(err) }
	if _,_,err:=reopened.load(ctx,second);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("tampered snapshot accepted") }
}
