package decision

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func checkpointSignerCommitForTest(ctx context.Context,signer *metadataCheckpointSigner,store *PostgresStore,resolver *metadataCandidateResolver,expected metadataResolvedCandidate,now time.Time)([]byte,bool,error) {
	var wire []byte
	created,err:=signer.commitAndDeliver(ctx,store,resolver,expected,now,func(value []byte,_ bool)error{wire=bytes.Clone(value);return nil})
	return wire,created,err
}

func waitForCheckpointAdvisoryWait(t *testing.T,ctx context.Context,db *sql.DB,role,database string,key int64) {
	t.Helper()
	waitCtx,cancel:=context.WithTimeout(ctx,5*time.Second)
	defer cancel()
	ticker:=time.NewTicker(10*time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-waitCtx.Done():
			t.Fatalf("role %s did not wait on checkpoint advisory lock: %v",role,waitCtx.Err())
		case <-ticker.C:
			var waiting bool
			err:=db.QueryRowContext(waitCtx,`
				SELECT EXISTS (
				  SELECT 1 FROM pg_catalog.pg_locks l
				  JOIN pg_catalog.pg_stat_activity a ON a.pid=l.pid
				  WHERE l.locktype='advisory' AND NOT l.granted
				    AND a.usename=$1 AND a.datname=$2
				    AND l.classid::bigint=(($3::bigint >> 32) & 4294967295)
				    AND l.objid::bigint=($3::bigint & 4294967295)
				    AND l.objsubid=1
				)`,role,database,key).Scan(&waiting)
			if err!=nil { t.Fatal(err) }
			if waiting { return }
		}
	}
}

func TestMetadataTrustHistoryPostgresCandidate(t *testing.T) {
	dsn:=os.Getenv("DATABASE_URL")
	if dsn=="" { t.Skip("DATABASE_URL is not configured") }
	ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second)
	defer cancel()
	db,err:=sql.Open("pgx",dsn)
	if err!=nil { t.Fatal(err) }
	defer db.Close()
	schema:="meta_trust_"+fmt.Sprint(time.Now().UnixNano())
	if _,err:=db.ExecContext(ctx,"CREATE SCHEMA "+schema);err!=nil { t.Fatal(err) }
	pubRole,readRole,foreignRole:=schema+"_p",schema+"_r",schema+"_f"
	appRole:=schema+"_app"
	attestorRole:=schema+"_catalog_attestor"
	barrierSchema:=schema+"_barrier"
	defer func(){
		_,_=db.Exec("DROP SCHEMA IF EXISTS "+barrierSchema+" CASCADE")
		_,_=db.Exec("DROP SCHEMA "+schema+" CASCADE")
		for _,role:=range []string{pubRole,readRole,foreignRole,appRole,attestorRole} {
			_,_=db.Exec("DROP OWNED BY "+role)
			_,_=db.Exec("DROP ROLE "+role)
		}
	}()
	if err:=migrateMetadataSchemaV5(ctx,db,schema);err!=nil { t.Fatal(err) }
	if err:=verifyInstalledMetadataCatalogV6(ctx,db,schema);!errors.Is(err,ErrCatalogDrift) { t.Fatal("V6 attestor accepted V5") }
	if err:=migrateMetadataSchemaV6(ctx,db,schema);err!=nil { t.Fatal(err) }
	if err:=migrateMetadataSchemaV6(ctx,db,schema);err!=nil { t.Fatalf("V6 re-entry: %v",err) }
	if err:=verifyInstalledMetadataCatalogV6(ctx,db,schema);err!=nil { t.Fatal(err) }
	if err:=verifyInstalledMetadataCatalogV5(ctx,db,schema);!errors.Is(err,ErrCatalogDrift) { t.Fatal("V5 attestor accepted V6") }
	if err:=migrateMetadataSchemaV5(ctx,db,schema);err==nil { t.Fatal("V5 migrator accepted V6") }
	exec:=func(q string,args ...any) { t.Helper();if _,err:=db.ExecContext(ctx,q,args...);err!=nil { t.Fatal(err) } }
	exec("CREATE ROLE "+attestorRole+" LOGIN PASSWORD 'ephemeral_"+attestorRole+"'")
	exec("GRANT USAGE ON SCHEMA "+schema+" TO "+attestorRole)
	exec("GRANT SELECT ON "+schema+".schema_migrations TO "+attestorRole)
	for _,item:=range []struct{role,tenant,issuer,kind string}{
		{pubRole,"tenant-a","decision","publisher"},
		{readRole,"tenant-a","decision","reader"},
		{foreignRole,"tenant-a","other-issuer","publisher"},
	} {
		exec("CREATE ROLE "+item.role+" LOGIN PASSWORD 'ephemeral_"+item.role+"'")
		exec("GRANT USAGE ON SCHEMA "+schema+" TO "+item.role)
		exec("GRANT SELECT ON "+schema+".metadata_receipt_trust_logins TO "+item.role)
		exec("GRANT SELECT ON "+schema+".metadata_receipt_trust_history TO "+item.role)
		if item.kind=="publisher" { exec("GRANT INSERT ON "+schema+".metadata_receipt_trust_history TO "+item.role) }
		exec("INSERT INTO "+schema+".metadata_receipt_trust_logins(login_role,tenant_id,issuer,login_kind) VALUES ($1,$2,$3,$4)",item.role,item.tenant,item.issuer,item.kind)
	}
	open:=func(role string)(*sql.DB,runtimeLoginBinding){
		t.Helper()
		cfg,err:=pgx.ParseConfig(dsn)
		if err!=nil { t.Fatal(err) }
		cfg.User,cfg.Password=role,"ephemeral_"+role
		cfg.RuntimeParams["search_path"]=schema+", pg_catalog, pg_temp"
		pool:=stdlib.OpenDB(*cfg)
		pin:=runtimeLoginBinding{RoleName:role}
		if err:=db.QueryRowContext(ctx,"SELECT current_database(),oid FROM pg_catalog.pg_roles WHERE rolname=$1",role).Scan(&pin.Database,&pin.RoleOID);err!=nil { pool.Close();t.Fatal(err) }
		return pool,pin
	}
	publisher,pin:=open(pubRole)
	defer publisher.Close()
	other,pin2:=open(pubRole)
	defer other.Close()
	reader,readerPin:=open(readRole)
	defer reader.Close()
	foreign,foreignPin:=open(foreignRole)
	defer foreign.Close()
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
	s,err:=newMetadataTrustHistoryStore(publisher,schema,"tenant-a","decision",genesis,pin,metadataTrustPublisher)
	if err!=nil { t.Fatal(err) }
	s2,err:=newMetadataTrustHistoryStore(other,schema,"tenant-a","decision",genesis,pin2,metadataTrustPublisher)
	if err!=nil { t.Fatal(err) }
	if _,_,err:=s.load(ctx,genesis);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("missing genesis accepted") }
	if err:=s.initialize(ctx,initial);err!=nil { t.Fatal(err) }
	// Separate database, separate authenticated identities. Fixture databases
	// share a PostgreSQL cluster; production independent custody is not proved.
	checkDBName:=schema+"_anchor"
	checkSchema:="anchor"
	checkPub,checkRead:=schema+"_ap",schema+"_ar"
	exec("CREATE DATABASE "+checkDBName)
	defer func(){
		_,_=db.Exec("DROP DATABASE "+checkDBName+" WITH (FORCE)")
		_,_=db.Exec("DROP ROLE "+checkPub)
		_,_=db.Exec("DROP ROLE "+checkRead)
	}()
	checkCfg,err:=pgx.ParseConfig(dsn)
	if err!=nil { t.Fatal(err) }
	checkCfg.Database=checkDBName
	checkAdmin:=stdlib.OpenDB(*checkCfg)
	defer checkAdmin.Close()
	checkExec:=func(q string){t.Helper();if _,err:=checkAdmin.ExecContext(ctx,q);err!=nil { t.Fatal(err) }}
	checkExec("CREATE SCHEMA "+checkSchema)
	var decisionDatabase string
	if err:=db.QueryRowContext(ctx,"SELECT current_database()").Scan(&decisionDatabase);err!=nil { t.Fatal(err) }
	if err:=migrateMetadataCheckpointV1(ctx,checkAdmin,checkSchema,checkDBName,decisionDatabase);err!=nil { t.Fatal(err) }
	if err:=verifyInstalledMetadataCheckpointV1(ctx,checkAdmin,checkSchema,checkDBName,decisionDatabase);err!=nil { t.Fatal(err) }
	for _,role:=range []string{checkPub,checkRead} {
		checkExec("CREATE ROLE "+role+" LOGIN PASSWORD 'ephemeral_"+role+"'")
		checkExec("GRANT USAGE ON SCHEMA anchor TO "+role)
		checkExec("GRANT SELECT ON anchor.receipt_checkpoints,anchor.receipt_checkpoint_logins TO "+role)
		if role==checkRead { checkExec("GRANT SELECT ON anchor.checkpoint_schema_migrations TO "+role) }
		kind:="reader"
		if role==checkPub { kind="publisher" }
		if _,err:=checkAdmin.ExecContext(ctx,"INSERT INTO anchor.receipt_checkpoint_logins VALUES ($1,$2,$3,$4)",role,"tenant-a","decision",kind);err!=nil { t.Fatal(err) }
	}
	checkExec("GRANT INSERT ON anchor.receipt_checkpoints TO "+checkPub)
	openCheck:=func(role string,publish bool)(*metadataCheckpointStore,*sql.DB){
		t.Helper()
		cfg,err:=pgx.ParseConfig(dsn)
		if err!=nil { t.Fatal(err) }
		cfg.Database,cfg.User,cfg.Password=checkDBName,role,"ephemeral_"+role
		cfg.RuntimeParams["search_path"]="anchor, pg_catalog, pg_temp"
		pool:=stdlib.OpenDB(*cfg)
		pin:=runtimeLoginBinding{RoleName:role,Database:checkDBName}
		if err:=checkAdmin.QueryRowContext(ctx,"SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1",role).Scan(&pin.RoleOID);err!=nil { pool.Close();t.Fatal(err) }
		anchor,err:=newMetadataCheckpointStore(pool,checkSchema,"tenant-a","decision",pin,genesis,publish)
		if err!=nil { pool.Close();t.Fatal(err) }
		return anchor,pool
	}
	checkpoint,cpPool:=openCheck(checkPub,true)
	defer cpPool.Close()
	checkpoint2,cpPool2:=openCheck(checkPub,true)
	defer cpPool2.Close()
	checkReader,crPool:=openCheck(checkRead,false)
	defer crPool.Close()
	checkExec("GRANT UPDATE ON anchor.checkpoint_schema_migrations TO "+checkRead)
	if _,_,err:=checkReader.recover(ctx,s);!errors.Is(err,ErrCatalogDrift) { t.Fatal("checkpoint reader with migration ledger UPDATE accepted") }
	checkExec("REVOKE UPDATE ON anchor.checkpoint_schema_migrations FROM "+checkRead)
	var scopeLock int64
	if err:=checkAdmin.QueryRowContext(ctx,"SELECT pg_catalog.hashtextextended(pg_catalog.json_build_array($1::text,$2::text)::text,0)","tenant-a","decision").Scan(&scopeLock);err!=nil { t.Fatal(err) }
	// A raw publisher INSERT must take the trigger-enforced exclusive lock,
	// even when it bypasses metadataCheckpointStore.confirm.
	sharedFence,err:=checkReader.begin(ctx,false)
	if err!=nil { t.Fatal(err) }
	if err:=lockMetadataCheckpointScope(ctx,sharedFence,"tenant-a","decision",false);err!=nil { t.Fatal(err) }
	directTx,err:=cpPool.BeginTx(ctx,nil)
	if err!=nil { t.Fatal(err) }
	directDone:=make(chan error,1)
	go func(){
		_,err:=directTx.ExecContext(ctx,"INSERT INTO anchor.receipt_checkpoints (tenant_id,issuer,revision,digest,previous_digest) VALUES ('tenant-a','decision',256,$1,$2)",strings.Repeat("f",64),genesis.SHA256)
		directDone<-err
	}()
	waitForCheckpointAdvisoryWait(t,ctx,checkAdmin,checkPub,checkDBName,scopeLock)
	if err:=sharedFence.Rollback();err!=nil { t.Fatal(err) }
	select {
	case err:=<-directDone:
		if err!=nil { t.Fatalf("attested direct INSERT trigger: %v",err) }
	case <-ctx.Done():
		t.Fatal("direct checkpoint INSERT did not resume")
	}
	if err:=directTx.Rollback();err!=nil { t.Fatal(err) }

	// Use an actual application LOGIN and persisted Decision record alongside
	// the trust-reader and checkpoint-reader pools.
	exec("CREATE ROLE "+appRole+" LOGIN PASSWORD 'ephemeral_"+appRole+"'")
	exec("GRANT USAGE ON SCHEMA "+schema+" TO "+appRole)
	exec("GRANT SELECT ON "+schema+".decision_tenant_logins TO "+appRole)
	exec("GRANT SELECT, INSERT ON "+schema+".decision_records,"+schema+".metadata_decision_records TO "+appRole)
	exec("GRANT INSERT ON "+schema+".outbox_events TO "+appRole)
	exec("INSERT INTO "+schema+".decision_tenant_logins(login_role,tenant_id,login_kind) VALUES ($1,$2,'application')",appRole,"tenant-a")
	appDB,appPin:=open(appRole)
	defer appDB.Close()
	attestorDB,_:=open(attestorRole)
	defer attestorDB.Close()
	ledger,err:=newBoundPostgresStore(appDB,schema,"tenant-a",appPin)
	if err!=nil { t.Fatal(err) }
	p := metadataPlanFixture()
	p.TenantID = "tenant-a"
	p.Arguments.DatasetURN = "urn:li:dataset:(finance.销售<&>)"
	p.Capability.InputSchemaRef = metadataInputSchemaRef
	p.Capability.OutputSchemaRef = metadataOutputSchemaRef
	digest := "sha256:" + strings.Repeat("a", 64)
	r := RuntimeMetadataAuthority{SchemaVersion: runtimeMetadataAuthoritySchema, TenantID: p.TenantID, RunID: p.RunID, RunIntentID: p.RunAttemptID, RequestDigest: digest, WorkflowID: "agent-run/v1/" + p.RunID, ExecutionID: p.RunAttemptID, AttemptID: p.RunAttemptID, TurnID: p.TurnID, InvocationID: p.TurnID, AgentID: p.AgentID, AgentReleaseID: p.AgentReleaseID, SessionID: p.SessionID, ProjectID: p.ProjectID, SubjectID: p.SubjectID, ActorID: p.SubjectID, PolicyRevision: p.PolicyRevision, ConfigDigest: digest, Phase: "WAITING_AUTHORITY", Status: "RUNNING", BreakerState: "CLOSED", BreakerEpoch: 1, BreakerVersion: 1}
	acpObservation := metadataACPObservation{SchemaVersion: metadataACPSchema, Authority: acpWireBinding{SchemaVersion: "acp.run-authority.v1", TenantID: r.TenantID, RunID: r.RunID, RunIntentID: r.RunIntentID, RequestDigest: r.RequestDigest, ProjectID: r.ProjectID, AgentID: r.AgentID, AgentReleaseID: r.AgentReleaseID, SessionID: r.SessionID, PrincipalID: "principal-1", SubjectID: r.SubjectID, ActorID: r.ActorID, PolicyRevision: r.PolicyRevision, ConfigDigest: r.ConfigDigest}, Scope: metadataCaptureScope{ResourceRef: p.ResourceRef, Arguments: p.Arguments}, Capability: p.Capability, ToolBindingDigest: p.ToolBindingDigest}
	// An independent fixture encodes the Runtime typed input, including Go's
	// JSON HTML escaping and UTF-8. Do not derive it from a response digest.
	fixture := `{"objective":"datahub_lineage_capture","scope":{"resource_ref":"` + p.ResourceRef + `","arguments":{"dataset_urn":"urn:li:dataset:(finance.销售\u003c\u0026\u003e)","snapshot_digest":"` + p.Arguments.SnapshotDigest + `","candidate_digest":"` + p.Arguments.CandidateDigest + `","enrollment_digest":"` + p.Arguments.EnrollmentDigest + `"}}}`
	r.InputDigest = "sha256:" + acpHash(append([]byte("runtime-metadata-decision-input-v1\x00"), []byte(fixture)...))
	acpObservation.InputDigest = r.InputDigest

	resolver := &metadataCandidateResolver{runtime: &metadataRuntimeClient{tenant: r.TenantID, runtime: &authorityClient{origin: "https://runtime.example", client: &http.Client{}}}, acp: &authorityClient{origin: "https://acp.example", client: &http.Client{}}, capability: p.Capability, toolBinding: p.ToolBindingDigest}
	boundACP, plan, err := resolver.bindACP(r, acpObservation)
	if err != nil {
		t.Fatal(err)
	}
	expected := metadataResolvedCandidate{Runtime: r, ACP: boundACP, Plan: plan}
	historyReader,err:=newMetadataTrustHistoryStore(reader,schema,"tenant-a","decision",genesis,readerPin,metadataTrustReader)
	if err!=nil { t.Fatal(err) }
	gate,err:=newMetadataCheckpointReceiptGate(checkReader,historyReader)
	if err!=nil { t.Fatal(err) }
	if _,err:=newMetadataCheckpointReceiptGate(checkpoint,historyReader);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("publisher checkpoint used as receipt reader") }
	if _,err:=newMetadataCheckpointReceiptGate(checkReader,s);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("publisher history used as receipt reader") }
	if _,err:=gate.bindSigner(ctx,privateA);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("signer bound without checkpoint") }
	if _,_,err:=checkReader.recover(ctx,s);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("missing independent checkpoint accepted") }
	if err:=checkpoint.confirm(ctx,s,metadataTrustAnchor{},genesis);err!=nil { t.Fatal(err) }
	if _,head,err:=checkReader.recover(ctx,s);err!=nil || head!=genesis { t.Fatalf("confirmed genesis recovery: %v",err) }
	issuer,err:=newMetadataReceiptIssuer(ledger,resolver,gate,privateA)
	if err!=nil { t.Fatal(err) }
	now:=time.Now().UTC().Truncate(time.Microsecond)
	var oldWire []byte
	created,err:=issuer.issueResolved(ctx,expected,now,func(value []byte,_ bool)error{oldWire=bytes.Clone(value);return nil})
	if err!=nil || !created || len(oldWire)==0 { t.Fatalf("receipt issuer first commit: %v",err) }
	decisionServerPin,checkpointServerPin:=strings.Repeat("d",64),strings.Repeat("e",64)
	outboundTLS:=AuthorityTLS{Roots:x509.NewCertPool(),Certificate:tls.Certificate{Certificate:[][]byte{[]byte("test-only certificate bytes")},PrivateKey:privateA}}
	issuerConfig:=MetadataReceiptIssuerConfig{
		TenantID:"tenant-a",Issuer:"decision",DecisionSchema:schema,CheckpointSchema:checkSchema,
		ApplicationDB:&PinnedPostgres{db:appDB,serverCertSHA256:decisionServerPin,verified:true},
		HistoryReaderDB:&PinnedPostgres{db:reader,serverCertSHA256:decisionServerPin,verified:true},
		CatalogAttestorDB:&PinnedPostgres{db:attestorDB,serverCertSHA256:decisionServerPin,verified:true},
		CheckpointReaderDB:&PinnedPostgres{db:crPool,serverCertSHA256:checkpointServerPin,verified:true},
		Runtime:AuthorityEndpoint{Origin:"https://runtime.example",SPIFFEID:"spiffe://example.org/runtime/metadata"},
		ACP:AuthorityEndpoint{Origin:"https://acp.example",SPIFFEID:"spiffe://example.org/acp/metadata"},
		OutboundTLS:outboundTLS,Capability:p.Capability,ToolBindingDigest:p.ToolBindingDigest,
		GenesisPublicKey:a,SigningKey:privateA,
	}
	service,err:=NewMetadataReceiptIssuer(ctx,issuerConfig)
	if err!=nil { t.Fatalf("full receipt issuer assembly: %v",err) }
	if err:=service.Ready(ctx);err!=nil { t.Fatalf("assembled receipt issuer readiness: %v",err) }
	decisionFence,err:=service.acquireDecisionCatalogFence(ctx)
	if err!=nil { t.Fatalf("acquire Decision shared migration fence: %v",err) }
	var migrationLock bool
	if err:=admin.QueryRowContext(ctx,"SELECT pg_catalog.pg_try_advisory_xact_lock(71004,1)").Scan(&migrationLock);err!=nil || migrationLock {
		t.Fatalf("Decision migration acquired exclusive lock during receipt fence: %v",err)
	}
	_ = decisionFence.Rollback()
	if err:=admin.QueryRowContext(ctx,"SELECT pg_catalog.pg_try_advisory_xact_lock(71004,1)").Scan(&migrationLock);err!=nil || !migrationLock {
		t.Fatalf("Decision migration lock remained blocked after receipt fence: %v",err)
	}
	checkpointFence,_,_,err:=gate.checkpoint.acquireFence(ctx,gate.history)
	if err!=nil { t.Fatalf("acquire Checkpoint shared migration fence: %v",err) }
	var checkpointMigrationLock bool
	if err:=checkAdmin.QueryRowContext(ctx,"SELECT pg_catalog.pg_try_advisory_xact_lock(71003,1)").Scan(&checkpointMigrationLock);err!=nil || checkpointMigrationLock {
		t.Fatalf("Checkpoint migration acquired exclusive lock during receipt fence: %v",err)
	}
	_ = checkpointFence.Rollback()
	if err:=checkAdmin.QueryRowContext(ctx,"SELECT pg_catalog.pg_try_advisory_xact_lock(71003,1)").Scan(&checkpointMigrationLock);err!=nil || !checkpointMigrationLock {
		t.Fatalf("Checkpoint migration lock remained blocked after receipt fence: %v",err)
	}
	oldSigner,err:=gate.bindSigner(ctx,privateA)
	if err!=nil { t.Fatal(err) }
	first,err:=resolver.sealRecordCandidate(expected,now)
	if err!=nil { t.Fatal(err) }
	if err:=gate.verify(ctx,oldWire,resolver,expected,first);err!=nil { t.Fatalf("checkpoint-bound verify: %v",err) }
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
	if _,_,err:=checkReader.recover(ctx,s);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("unconfirmed history accepted") }
	if wire,created,err:=checkpointSignerCommitForTest(ctx,oldSigner,ledger,resolver,expected,now);!errors.Is(err,ErrAuthorityRejected) || created || wire!=nil { t.Fatal("unconfirmed rotation released receipt") }
	if err:=gate.verify(ctx,oldWire,resolver,expected,first);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("unconfirmed rotation allowed verification") }
	if err:=checkReader.confirm(ctx,s,genesis,second);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("checkpoint reader published") }
	confirmResults:=make(chan error,2)
	for _,writer:=range []*metadataCheckpointStore{checkpoint,checkpoint2} {
		wg.Add(1)
		go func(w *metadataCheckpointStore){defer wg.Done();confirmResults<-w.confirm(ctx,s,genesis,second)}(writer)
	}
	wg.Wait()
	close(confirmResults)
	confirmed:=0
	for err:=range confirmResults { if err==nil { confirmed++ } else if !errors.Is(err,ErrAuthorityRejected) { t.Fatal(err) } }
	if confirmed!=1 { t.Fatalf("checkpoint CAS winners: %d",confirmed) }
	if _,head,err:=checkReader.recover(ctx,s);err!=nil || head!=second { t.Fatalf("confirmed rotation recovery: %v",err) }
	issuerConfig.SigningKey=privateB
	rotatedService,err:=NewMetadataReceiptIssuer(ctx,issuerConfig)
	if err!=nil { t.Fatalf("issuer did not recover after trust rotation from pinned genesis: %v",err) }
	if err:=rotatedService.Ready(ctx);err!=nil { t.Fatalf("rotated issuer readiness: %v",err) }
	if wire,created,err:=checkpointSignerCommitForTest(ctx,oldSigner,ledger,resolver,expected,now);!errors.Is(err,ErrAuthorityRejected) || created || wire!=nil { t.Fatal("old checkpoint signer released receipt") }
	if err:=gate.verify(ctx,oldWire,resolver,expected,first);err!=nil { t.Fatalf("verify-only historical receipt rejected: %v",err) }
	rotatedSigner,err:=gate.bindSigner(ctx,privateB)
	if err!=nil { t.Fatal(err) }
	rotatedWire,created,err:=checkpointSignerCommitForTest(ctx,rotatedSigner,ledger,resolver,expected,now.Add(time.Second))
	if err!=nil || created || len(rotatedWire)==0 || bytes.Equal(rotatedWire,oldWire) { t.Fatalf("checkpoint rotation replay: %v",err) }
	if err:=gate.verify(ctx,rotatedWire,resolver,expected,first);err!=nil { t.Fatal(err) }
	if _,err:=s.install(ctx,genesis,rotated);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("stale CAS accepted") }
	// Deterministic interleaving: a deferred trigger blocks the real ledger
	// COMMIT after pre-issuance recovery. No production callback or sleep
	// is used as evidence that the signing transaction reached the barrier.
	racingRuntime:=expected.Runtime
	racingRuntime.TurnID="44444444-4444-4444-8444-444444444444"
	racingRuntime.InvocationID=racingRuntime.TurnID
	racingACP,racingPlan,err:=resolver.bindACP(racingRuntime,expected.ACP)
	if err!=nil { t.Fatal(err) }
	racingExpected:=metadataResolvedCandidate{Runtime:racingRuntime,ACP:racingACP,Plan:racingPlan}
	racingNow:=now.Add(4*time.Second)
	racingRecord,err:=resolver.sealRecordCandidate(racingExpected,racingNow)
	if err!=nil { t.Fatal(err) }
	lockID:=time.Now().UnixNano()
	ledgerTable:=schema+".metadata_decision_records"
	exec("CREATE SCHEMA "+barrierSchema)
	exec("REVOKE ALL ON SCHEMA "+barrierSchema+" FROM PUBLIC")
	exec(fmt.Sprintf("CREATE FUNCTION %s.pause_receipt_commit() RETURNS trigger LANGUAGE plpgsql AS $receipt_barrier$ BEGIN PERFORM pg_catalog.pg_advisory_xact_lock(%d::bigint); RETURN NEW; END; $receipt_barrier$",barrierSchema,lockID))
	exec("CREATE CONSTRAINT TRIGGER pause_receipt_commit AFTER INSERT ON "+ledgerTable+" DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION "+barrierSchema+".pause_receipt_commit()")
	barrier,err:=db.BeginTx(ctx,nil)
	if err!=nil { t.Fatal(err) }
	defer barrier.Rollback()
	if _,err:=barrier.ExecContext(ctx,"SELECT pg_catalog.pg_advisory_xact_lock($1)",lockID);err!=nil { t.Fatal(err) }
	type issueResult struct { wire []byte; created bool; err error }
	issued:=make(chan issueResult,1)
	go func(){
		wire,created,err:=checkpointSignerCommitForTest(ctx,rotatedSigner,ledger,resolver,racingExpected,racingNow)
		issued<-issueResult{wire,created,err}
	}()
	waitCtx,stopWait:=context.WithTimeout(ctx,5*time.Second)
	defer stopWait()
	ticker:=time.NewTicker(10*time.Millisecond)
	defer ticker.Stop()
	waiting:=false
	for !waiting {
		select {
		case early:=<-issued:
			t.Fatalf("issuance returned before real COMMIT barrier: %v",early.err)
		case <-waitCtx.Done():
			t.Fatalf("application did not reach COMMIT advisory lock: %v",waitCtx.Err())
		case <-ticker.C:
			if err:=db.QueryRowContext(waitCtx,`
				SELECT EXISTS (
				  SELECT 1 FROM pg_catalog.pg_locks l
				  JOIN pg_catalog.pg_stat_activity a ON a.pid=l.pid
				  WHERE l.locktype='advisory' AND NOT l.granted AND a.usename=$1
				    AND l.classid::bigint=($2::bigint >> 32)
				    AND l.objid::bigint=($2::bigint & 4294967295)
				    AND l.objsubid=1
				)`,appRole,lockID).Scan(&waiting);err!=nil { t.Fatal(err) }
		}
	}
	stopWait()
	third,err:=s2.install(ctx,second,revoked)
	if err!=nil { t.Fatal(err) }
	if _,_,err:=checkReader.recover(ctx,s);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("unconfirmed revocation suffix accepted") }
	confirmDone:=make(chan error,1)
	go func(){confirmDone<-checkpoint.confirm(ctx,s,second,third)}()
	// The publisher must be waiting for the signer's shared transaction fence.
	confirmCtx,stopConfirm:=context.WithTimeout(ctx,5*time.Second)
	defer stopConfirm()
	waitConfirm:=false
	for !waitConfirm {
		select {
		case err:=<-confirmDone:
			t.Fatalf("checkpoint confirmation escaped active signer fence: %v",err)
		case <-confirmCtx.Done():
			t.Fatalf("publisher did not wait on shared signer fence: %v",confirmCtx.Err())
		case <-ticker.C:
			if err:=checkAdmin.QueryRowContext(confirmCtx,`
				SELECT EXISTS (
				  SELECT 1 FROM pg_catalog.pg_locks l
				  JOIN pg_catalog.pg_stat_activity a ON a.pid=l.pid
				  WHERE l.locktype='advisory' AND NOT l.granted
				    AND a.usename=$1 AND a.datname=$2
				    AND l.classid::bigint=(($3::bigint >> 32) & 4294967295)
				    AND l.objid::bigint=($3::bigint & 4294967295)
				    AND l.objsubid=1
				)`,checkPub,checkDBName,scopeLock).Scan(&waitConfirm);err!=nil { t.Fatal(err) }
		}
	}
	if err:=barrier.Commit();err!=nil { t.Fatal(err) }
	select {
	case got:=<-issued:
		if !errors.Is(got.err,ErrAuthorityRejected) || got.created || got.wire!=nil {
			t.Fatalf("concurrent revocation leaked receipt or wrong error: %v",got.err)
		}
	case <-ctx.Done():
		t.Fatal("blocked issuance did not finish")
	}
	select {
	case err:=<-confirmDone:
		if err!=nil { t.Fatalf("serialized checkpoint confirmation: %v",err) }
	case <-ctx.Done():
		t.Fatal("checkpoint publisher did not resume after signer fence")
	}
	var committedDigest string
	if err:=db.QueryRowContext(ctx,"SELECT record_sha256 FROM "+ledgerTable+" WHERE tenant_id=$1 AND invocation_id=$2",racingRecord.TenantID,racingRecord.InvocationID).Scan(&committedDigest);err!=nil || committedDigest!=racingRecord.RecordSHA256 {
		t.Fatalf("denied release must preserve real committed record: %v",err)
	}
	exec("DROP TRIGGER pause_receipt_commit ON "+ledgerTable)
	exec("DROP SCHEMA "+barrierSchema+" CASCADE")
	if err:=checkpoint.confirm(ctx,s,second,third);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("stale checkpoint CAS accepted") }
	if err:=gate.verify(ctx,oldWire,resolver,expected,first);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("revoked receipt verified") }
	if wire,created,err:=checkpointSignerCommitForTest(ctx,rotatedSigner,ledger,resolver,expected,now);!errors.Is(err,ErrAuthorityRejected) || created || wire!=nil { t.Fatal("stale revision signer released receipt") }
	if _,err:=gate.bindSigner(ctx,privateA);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("revoked signer rebound") }
	currentSigner,err:=gate.bindSigner(ctx,privateB)
	if err!=nil { t.Fatal(err) }
	currentWire,created,err:=checkpointSignerCommitForTest(ctx,currentSigner,ledger,resolver,expected,now.Add(2*time.Second))
	if err!=nil || created || !bytes.Equal(currentWire,rotatedWire) { t.Fatalf("current revision replay changed stored receipt: %v",err) }
	if err:=gate.verify(ctx,currentWire,resolver,expected,first);err!=nil { t.Fatal(err) }
	retryWire,retryCreated,err:=checkpointSignerCommitForTest(ctx,currentSigner,ledger,resolver,racingExpected,racingNow.Add(time.Second))
	if err!=nil || retryCreated || len(retryWire)==0 { t.Fatalf("denied issuance retry must replay committed row: %v",err) }
	if err:=gate.verify(ctx,retryWire,resolver,racingExpected,racingRecord);err!=nil { t.Fatalf("recovered receipt: %v",err) }
	// Real SQL bypass and same-name catalog drift are checked independently.
	if _,err:=cpPool.ExecContext(ctx,"INSERT INTO anchor.receipt_checkpoints VALUES ('foreign-tenant','decision',1,$1,'')",genesis.SHA256);err==nil { t.Fatal("cross-tenant checkpoint inserted") }
	if _,err:=cpPool.ExecContext(ctx,"INSERT INTO anchor.receipt_checkpoints VALUES ('tenant-a','foreign-issuer',1,$1,'')",genesis.SHA256);err==nil { t.Fatal("cross-issuer checkpoint inserted") }
	checkExec("GRANT INSERT ON anchor.receipt_checkpoints TO "+checkRead)
	if _,err:=crPool.ExecContext(ctx,"INSERT INTO anchor.receipt_checkpoints VALUES ('tenant-a','decision',4,$1,$2)",third.SHA256,third.SHA256);err==nil { t.Fatal("reader RLS bypass") }
	if _,err:=checkReader.current(ctx);!errors.Is(err,ErrCatalogDrift) { t.Fatal("reader ACL drift accepted") }
	checkExec("REVOKE INSERT ON anchor.receipt_checkpoints FROM "+checkRead)
	checkExec("CREATE TABLE anchor.extra_secret(payload text)")
	for _,drift:=range []struct{weaken,restore string}{
		{"ALTER TABLE anchor.receipt_checkpoints NO FORCE ROW LEVEL SECURITY","ALTER TABLE anchor.receipt_checkpoints FORCE ROW LEVEL SECURITY"},
		{"ALTER TABLE anchor.receipt_checkpoints DISABLE TRIGGER checkpoint_no_update","ALTER TABLE anchor.receipt_checkpoints ENABLE TRIGGER checkpoint_no_update"},
		{"ALTER POLICY checkpoint_history_insert ON anchor.receipt_checkpoints WITH CHECK (true)","ALTER POLICY checkpoint_history_insert ON anchor.receipt_checkpoints WITH CHECK (EXISTS (SELECT 1 FROM anchor.receipt_checkpoint_logins AS login WHERE login.login_role=SESSION_USER AND login.login_kind='publisher' AND login.tenant_id=receipt_checkpoints.tenant_id AND login.issuer=receipt_checkpoints.issuer))"},
		{"GRANT SELECT (digest) ON anchor.receipt_checkpoints TO PUBLIC","REVOKE SELECT (digest) ON anchor.receipt_checkpoints FROM PUBLIC"},
		{"GRANT SELECT ON anchor.extra_secret TO "+checkRead,"REVOKE SELECT ON anchor.extra_secret FROM "+checkRead},
	} {
		checkExec(drift.weaken)
		if _,err:=checkReader.current(ctx);!errors.Is(err,ErrCatalogDrift) { t.Fatalf("checkpoint drift accepted: %s: %v",drift.weaken,err) }
		checkExec(drift.restore)
		if head,err:=checkReader.current(ctx);err!=nil || head!=third { t.Fatalf("restored checkpoint: %v",err) }
	}
	if _,err:=s.install(ctx,third,rotated);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("revocation reversed") }
	// A new store and connection reconstruct current state using an external
	// minimum checkpoint. No cached in-process revision is reused.
	reopened,err:=newMetadataTrustHistoryStore(reader,schema,"tenant-a","decision",genesis,readerPin,metadataTrustReader)
	if err!=nil { t.Fatal(err) }
	authority,head,err:=checkReader.recover(ctx,reopened)
	if err!=nil || head!=third { t.Fatalf("restart recovery: %v",err) }
	if _,err:=authority.bindSigner(privateA);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("revoked signer restored") }
	if _,err:=authority.bindSigner(privateB);err!=nil { t.Fatal(err) }
	if _,_,err:=reopened.load(ctx,metadataTrustAnchor{Revision:4,SHA256:third.SHA256});!errors.Is(err,ErrAuthorityRejected) { t.Fatal("missing minimum checkpoint accepted") }
	table:=schema+".metadata_receipt_trust_history"
	if _,err:=reopened.install(ctx,third,revoked);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("reader publish accepted") }
	if err:=reopened.initialize(ctx,initial);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("reader genesis accepted") }
	wrongScope,err:=newMetadataTrustHistoryStore(foreign,schema,"tenant-a","decision",genesis,foreignPin,metadataTrustPublisher)
	if err!=nil { t.Fatal(err) }
	if _,_,err:=wrongScope.load(ctx,genesis);!errors.Is(err,ErrCatalogDrift) { t.Fatal("wrong issuer LOGIN accepted") }
	var count int
	if err:=foreign.QueryRowContext(ctx,"SELECT count(*) FROM "+table).Scan(&count);err!=nil || count!=0 { t.Fatalf("cross-issuer history visible: %d %v",count,err) }
	if _,err:=foreign.ExecContext(ctx,"INSERT INTO "+table+" (tenant_id,issuer,revision,snapshot_sha256,payload) VALUES ($1,$2,4,$3,$4)","tenant-a","decision",genesis.SHA256,raw);err==nil { t.Fatal("cross-issuer INSERT accepted") }
	if _,err:=reader.ExecContext(ctx,"INSERT INTO "+table+" (tenant_id,issuer,revision,snapshot_sha256,payload) VALUES ($1,$2,4,$3,$4)","tenant-a","decision",genesis.SHA256,raw);err==nil { t.Fatal("reader raw INSERT accepted") }
	exec("GRANT INSERT ON "+table+" TO "+readRole)
	if _,_,err:=reopened.load(ctx,third);!errors.Is(err,ErrCatalogDrift) { t.Fatal("reader ACL drift accepted") }
	if _,err:=reader.ExecContext(ctx,"INSERT INTO "+table+" (tenant_id,issuer,revision,snapshot_sha256,payload) VALUES ($1,$2,4,$3,$4)","tenant-a","decision",genesis.SHA256,raw);err==nil { t.Fatal("reader RLS bypass accepted") }
	exec("REVOKE INSERT ON "+table+" FROM "+readRole)
	exec("GRANT UPDATE (payload) ON "+table+" TO "+pubRole)
	if _,_,err:=s.load(ctx,third);!errors.Is(err,ErrCatalogDrift) { t.Fatal("publisher column ACL drift accepted") }
	exec("REVOKE UPDATE (payload) ON "+table+" FROM "+pubRole)
	if _,_,err:=reopened.load(ctx,third);err!=nil { t.Fatalf("restored reader: %v",err) }

	// Trust roles must not gain business data, extra relations or callable
	// routines. The same shared audit also protects legacy runtime roles.
	extra:=schema+".trust_extra"
	view:=schema+".trust_extra_view"
	sequence:=schema+".trust_extra_seq"
	fn:=schema+".trust_extra_fn()"
	external:=schema+"_external"
	exec("CREATE TABLE "+extra+" (payload text)")
	exec("CREATE VIEW "+view+" AS SELECT payload FROM "+extra)
	exec("CREATE SEQUENCE "+sequence)
	exec("CREATE FUNCTION "+fn+" RETURNS integer LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'")
	exec("REVOKE ALL ON FUNCTION "+fn+" FROM PUBLIC")
	exec("CREATE SCHEMA "+external)
	defer db.Exec("DROP SCHEMA "+external+" CASCADE")
	exec("CREATE TABLE "+external+".hidden (payload text)")
	exec("GRANT USAGE ON SCHEMA "+external+" TO "+readRole)
	for _,drift:=range []struct{ grant,revoke string }{
		{"GRANT SELECT ON "+schema+".decision_records TO "+readRole,"REVOKE SELECT ON "+schema+".decision_records FROM "+readRole},
		{"GRANT SELECT ON "+schema+".metadata_decision_records TO "+readRole,"REVOKE SELECT ON "+schema+".metadata_decision_records FROM "+readRole},
		{"GRANT SELECT (payload) ON "+extra+" TO "+readRole,"REVOKE SELECT (payload) ON "+extra+" FROM "+readRole},
		{"GRANT SELECT ON "+view+" TO "+readRole,"REVOKE SELECT ON "+view+" FROM "+readRole},
		{"GRANT USAGE ON SEQUENCE "+sequence+" TO "+readRole,"REVOKE USAGE ON SEQUENCE "+sequence+" FROM "+readRole},
		{"GRANT EXECUTE ON FUNCTION "+fn+" TO PUBLIC","REVOKE EXECUTE ON FUNCTION "+fn+" FROM PUBLIC"},
		{"GRANT SELECT (payload) ON "+external+".hidden TO "+readRole,"REVOKE SELECT (payload) ON "+external+".hidden FROM "+readRole},
		{"GRANT CREATE ON SCHEMA "+external+" TO "+readRole,"REVOKE CREATE ON SCHEMA "+external+" FROM "+readRole},
	} {
		exec(drift.grant)
		if _,_,err:=reopened.load(ctx,third);!errors.Is(err,ErrCatalogDrift) { t.Fatalf("unexpected access accepted: %s: %v",drift.grant,err) }
		exec(drift.revoke)
		if _,_,err:=reopened.load(ctx,third);err!=nil { t.Fatalf("restored allowlist rejected: %s: %v",drift.revoke,err) }
	}

	// Exercise actual DDL drift through the same read transaction used by
	// the restricted store, not just an owner-only diagnostic.
	mapping:=schema+".metadata_receipt_trust_logins"
	constraint:="metadata_receipt_trust_history_revision_check"
	insertPredicate:="EXISTS (SELECT 1 FROM "+mapping+" AS login WHERE login.login_role=SESSION_USER AND login.login_kind='publisher' AND login.tenant_id=metadata_receipt_trust_history.tenant_id AND login.issuer=metadata_receipt_trust_history.issuer)"
	selectPredicate:="EXISTS (SELECT 1 FROM "+mapping+" AS login WHERE login.login_role=SESSION_USER AND login.tenant_id=metadata_receipt_trust_history.tenant_id AND login.issuer=metadata_receipt_trust_history.issuer)"
	for _,drift:=range []struct{ weaken,restore []string }{
		{[]string{"ALTER TABLE "+table+" NO FORCE ROW LEVEL SECURITY"},[]string{"ALTER TABLE "+table+" FORCE ROW LEVEL SECURITY"}},
		{[]string{"ALTER TABLE "+table+" DISABLE TRIGGER metadata_trust_no_delete"},[]string{"ALTER TABLE "+table+" ENABLE TRIGGER metadata_trust_no_delete"}},
		{[]string{"ALTER TABLE "+table+" DROP CONSTRAINT "+constraint,"ALTER TABLE "+table+" ADD CONSTRAINT "+constraint+" CHECK(true)"},[]string{"ALTER TABLE "+table+" DROP CONSTRAINT "+constraint,"ALTER TABLE "+table+" ADD CONSTRAINT "+constraint+" CHECK(revision BETWEEN 1 AND 256)"}},
		{[]string{"ALTER POLICY metadata_trust_login_self ON "+mapping+" USING (true)"},[]string{"ALTER POLICY metadata_trust_login_self ON "+mapping+" USING (login_role=SESSION_USER)"}},
		{[]string{"ALTER POLICY metadata_trust_history_select ON "+table+" USING (true)"},[]string{"ALTER POLICY metadata_trust_history_select ON "+table+" USING ("+selectPredicate+")"}},
		{[]string{"ALTER POLICY metadata_trust_history_insert ON "+table+" WITH CHECK (true)"},[]string{"ALTER POLICY metadata_trust_history_insert ON "+table+" WITH CHECK ("+insertPredicate+")"}},
		{[]string{"GRANT SELECT (payload) ON "+table+" TO PUBLIC"},[]string{"REVOKE SELECT (payload) ON "+table+" FROM PUBLIC"}},
		{[]string{"ALTER TABLE "+mapping+" ADD COLUMN extra text"},[]string{"ALTER TABLE "+mapping+" DROP COLUMN extra"}},
		{[]string{"CREATE OR REPLACE FUNCTION "+schema+".reject_decision_record_mutation() RETURNS trigger LANGUAGE plpgsql AS $trust_handler$ BEGIN RETURN NEW; END; $trust_handler$"},[]string{"CREATE OR REPLACE FUNCTION "+schema+".reject_decision_record_mutation() RETURNS trigger LANGUAGE plpgsql AS $trust_handler$\nBEGIN\n    RAISE EXCEPTION 'decision_records are append-only';\nEND;\n$trust_handler$"}},
	} {
		for _,q:=range drift.weaken { exec(q) }
		if _,_,err:=reopened.load(ctx,third);!errors.Is(err,ErrCatalogDrift) { t.Fatalf("trust catalog drift accepted: %v: %v",drift.weaken,err) }
		for _,q:=range drift.restore { exec(q) }
		if _,_,err:=reopened.load(ctx,third);err!=nil { t.Fatalf("restored catalog rejected: %v: %v",drift.restore,err) }
	}
	for _,q:=range []string{"UPDATE "+table+" SET payload=payload","DELETE FROM "+table,"TRUNCATE "+table} {
		if _,err:=db.ExecContext(ctx,q);err==nil { t.Fatalf("history mutation accepted: %s",q) }
	}
	// Simulate restoring a database to an older backup with owner privileges.
	// The externally retained checkpoint detects the missing committed tail.
	if _,err:=db.ExecContext(ctx,"ALTER TABLE "+table+" DISABLE TRIGGER metadata_trust_no_delete");err!=nil { t.Fatal(err) }
	if _,err:=db.ExecContext(ctx,"DELETE FROM "+table+" WHERE revision=3");err!=nil { t.Fatal(err) }
	if _,err:=db.ExecContext(ctx,"ALTER TABLE "+table+" ENABLE TRIGGER metadata_trust_no_delete");err!=nil { t.Fatal(err) }
	if _,_,err:=checkReader.recover(ctx,reopened);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("rollback behind independent checkpoint accepted") }
	if wire,created,err:=checkpointSignerCommitForTest(ctx,currentSigner,ledger,resolver,expected,now);!errors.Is(err,ErrAuthorityRejected) || created || wire!=nil { t.Fatal("rollback released receipt") }
	if _,_,err:=reopened.load(ctx,second);err!=nil { t.Fatalf("older valid prefix rejected: %v",err) }
	// Same-index payload substitution must fail even with a valid prefix.
	if _,err:=db.ExecContext(ctx,"ALTER TABLE "+table+" DISABLE TRIGGER metadata_trust_no_update");err!=nil { t.Fatal(err) }
	if _,err:=db.ExecContext(ctx,"UPDATE "+table+" SET payload=$1 WHERE revision=2",raw);err!=nil { t.Fatal(err) }
	exec("ALTER TABLE "+table+" ENABLE TRIGGER metadata_trust_no_update")
	if _,_,err:=reopened.load(ctx,second);!errors.Is(err,ErrAuthorityRejected) { t.Fatal("tampered snapshot accepted") }
}
