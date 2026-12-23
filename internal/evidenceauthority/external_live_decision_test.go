package evidenceauthority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	certpem "encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/avaargsh/agent-decision/internal/api"
	"github.com/avaargsh/agent-decision/internal/decision"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// This test requires the real ACP publication process and the real Runtime
// authority process observing the SAME recovered Temporal business Turn.
// It owns only isolated test service observations, source registry and
// Decision database. It never seeds ACP or Runtime rows.
func TestExternalLiveDecisionCore(t *testing.T) {
	if os.Getenv("DECISION_EXTERNAL_LIVE_CORE") != "1" {
		t.Skip("only the cross-repository actual business Run gate")
	}
	required := func(name string) string {
		t.Helper()
		s := os.Getenv(name)
		if s == "" { t.Fatalf("missing %s", name) }
		return s
	}
	read := func(name string) []byte {
		t.Helper()
		b,err:=os.ReadFile(required(name)); if err!=nil{t.Fatal(err)}; return b
	}
	// Report a failed independent subprocess immediately to the test controller;
	// never interpret that marker as a successful result or authority.
	if dir:=os.Getenv("DECISION_LIVE_RUNTIME_CONTINUATION_DIR");os.Getenv("GUARD_EXTERNAL_METRICS_EFFECT")=="1"&&filepath.IsAbs(dir){
		defer func(){if t.Failed(){_ = os.WriteFile(filepath.Join(dir,"decision-fixture-failed"),[]byte("failed"),0600)}}()
	}
	// Positive and unknown are separate live lanes. Allow only fixture
	// coordination to finish on instrumented runners; source and policy
	// expiration are independently enforced and remain unchanged.
	timeout:=3*time.Minute
	if os.Getenv("GUARD_EXTERNAL_KNOWN_READ")=="1" {timeout=5*time.Minute}
	ctx,cancel:=context.WithTimeout(context.Background(),timeout)
	defer cancel()
	tenant,runID,invocation:=required("DECISION_LIVE_TENANT"),required("DECISION_LIVE_RUN"),required("DECISION_LIVE_INVOCATION")
	agent:=required("DECISION_LIVE_AGENT")
	metricsSource:=os.Getenv("DECISION_LIVE_SLI_SRE_BIN")!="" || os.Getenv("DECISION_LIVE_SLI_PROM_BIN")!=""
	if metricsSource { _=required("DECISION_LIVE_SLI_SRE_BIN"); _=required("DECISION_LIVE_SLI_PROM_BIN"); _=required("DECISION_TRUSTED_TURN_BIN") }
	pem:=read("DECISION_LIVE_ROOTS")
	roots:=x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem){t.Fatal("missing trusted server roots")}
	clientRoots:=x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM(read("DECISION_LIVE_CLIENT_CA")){t.Fatal("missing Decision client CA")}
	clientCert,err:=tls.LoadX509KeyPair(required("DECISION_LIVE_CLIENT_CERT"),required("DECISION_LIVE_CLIENT_KEY"))
	if err!=nil{t.Fatal(err)}
	acpKey:=ed25519.PublicKey(read("DECISION_LIVE_ACP_PUBLIC_KEY"))
	// A separate isolated CA issues the independent source server and
	// Runtime-to-Decision test client certificates; it is not an ACP signer.
	caPub,caKey,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil{t.Fatal(err)}
	now:=time.Now().UTC()
	template:=&x509.Certificate{SerialNumber:big.NewInt(1),NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour),
		IsCA:true,BasicConstraintsValid:true,KeyUsage:x509.KeyUsageCertSign}
	der,err:=x509.CreateCertificate(rand.Reader,template,template,caPub,caKey)
	if err!=nil{t.Fatal(err)}
	ca,err:=x509.ParseCertificate(der)
	if err!=nil{t.Fatal(err)}
	roots.AddCert(ca)
	inboundRoots:=x509.NewCertPool()
	inboundRoots.AddCert(ca)
	serial:=int64(2)
	issue:=func(id string,server bool)tls.Certificate{
		t.Helper()
		pub,key,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
		uri,err:=url.Parse(id);if err!=nil{t.Fatal(err)}
		leaf:=&x509.Certificate{SerialNumber:big.NewInt(serial),NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour),
			KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},URIs:[]*url.URL{uri}}
		serial++
		if server{leaf.ExtKeyUsage=[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth};leaf.IPAddresses=[]net.IP{net.ParseIP("127.0.0.1")}}
		b,err:=x509.CreateCertificate(rand.Reader,leaf,ca,pub,caKey);if err!=nil{t.Fatal(err)}
		return tls.Certificate{Certificate:[][]byte{b,der},PrivateKey:key}
	}
	listen:=func(h http.Handler,id string,clients *x509.CertPool)*httptest.Server{
		t.Helper()
		s:=httptest.NewUnstartedServer(h)
		s.TLS=&tls.Config{MinVersion:tls.VersionTLS13,ClientAuth:tls.RequireAndVerifyClientCert,ClientCAs:clients,Certificates:[]tls.Certificate{issue(id,true)}}
		s.StartTLS();t.Cleanup(s.Close);return s
	}
	dsn:=required("DECISION_LIVE_DATABASE_URL")
	admin,err:=sql.Open("pgx",dsn);if err!=nil{t.Fatal(err)}
	t.Cleanup(func(){_ = admin.Close()})
	sqlRun:=func(q string){
		t.Helper()
		if _,err:=admin.ExecContext(ctx,q);err!=nil{t.Fatalf("isolated database provisioning: %v",err)}
	}
	base,err:=pgx.ParseConfig(dsn);if err!=nil{t.Fatal(err)}
	seed:=fmt.Sprintf("%d",time.Now().UnixNano())
	newSchema:=func(prefix string)string{
		schema:=prefix+"_"+seed;sqlRun("CREATE SCHEMA "+schema)
		t.Cleanup(func(){if _,err:=admin.Exec("DROP SCHEMA "+schema+" CASCADE");err!=nil{t.Error("schema cleanup failed")}})
		return schema
	}
	localDSNs:=map[*sql.DB]string{}
	login:=func(schema,kind string,grants []string)*sql.DB{
		t.Helper()
		var random [16]byte
		if _,err:=rand.Read(random[:]);err!=nil{t.Fatal(err)}
		password:=hex.EncodeToString(random[:]);name:="live_"+kind+"_"+password[:16]
		if metricsSource && strings.HasPrefix(kind,"source_") { name=kind+"_"+password[:16] }
		sqlRun("CREATE ROLE "+name+" LOGIN PASSWORD '"+password+"'")
		t.Cleanup(func(){
			if _,err:=admin.Exec("DROP OWNED BY "+name);err!=nil{t.Error("role grant cleanup failed")}
			if _,err:=admin.Exec("DROP ROLE "+name);err!=nil{t.Error("role cleanup failed")}
		})
		sqlRun("GRANT USAGE ON SCHEMA "+schema+" TO "+name)
		for _,g:=range grants{sqlRun("GRANT "+g+" TO "+name)}
		cfg:=base.Copy();cfg.User=name;cfg.Password=password;cfg.RuntimeParams["search_path"]=schema+", pg_catalog, pg_temp"
		db:=stdlib.OpenDB(*cfg);t.Cleanup(func(){_ = db.Close()})
		if u,err:=url.Parse(dsn);err==nil {u.User=url.UserPassword(name,password);u.RawQuery="sslmode=disable";localDSNs[db]=u.String()}
		if err:=db.PingContext(ctx);err!=nil{t.Fatal("independent database LOGIN unavailable")}
		return db
	}
	// Real HTTP faults plus an actual configuration change. The observed
	// counter/log/config bytes come from network reads of this service.
	var mu sync.Mutex
	failures,version:=0,1
	var log bytes.Buffer
	var lastLatency float64
	changed:=[]byte{}
	mux:=http.NewServeMux()
	mux.HandleFunc("/checkout",func(w http.ResponseWriter,_ *http.Request){
		began:=time.Now()
		if metricsSource { time.Sleep(75*time.Millisecond) }
		mu.Lock();failures++;fmt.Fprintf(&log,"checkout status=500 version=%d\n",version);mu.Unlock()
		http.Error(w,"isolated failure",500)
		mu.Lock();lastLatency=time.Since(began).Seconds();mu.Unlock()
	})
	mux.HandleFunc("/change",func(w http.ResponseWriter,r *http.Request){
		mu.Lock();defer mu.Unlock()
		if r.Method==http.MethodPost{before:=version;version++;changed=[]byte(fmt.Sprintf("version %d -> %d\n",before,version))}
		_,_=w.Write(changed)
	})
	mux.HandleFunc("/logs",func(w http.ResponseWriter,_ *http.Request){mu.Lock();defer mu.Unlock();_,_=w.Write(log.Bytes())})
	mux.HandleFunc("/metrics",func(w http.ResponseWriter,_ *http.Request){mu.Lock();defer mu.Unlock();fmt.Fprintf(w,"http_requests_failed_total %d\n",failures)})
	mux.HandleFunc("/sli-metrics",func(w http.ResponseWriter,_ *http.Request){
		mu.Lock();defer mu.Unlock()
		w.Header().Set("Content-Type","text/plain; version=0.0.4")
		fmt.Fprintf(w,"# TYPE checkout_request_latency_seconds gauge\ncheckout_request_latency_seconds %g\n# TYPE checkout_requests_total counter\ncheckout_requests_total %d\n",lastLatency,failures)
	})
	service:=httptest.NewServer(mux);defer service.Close()
	started:=time.Now().UTC()
	pulse:=func(method,path string,want int)[]byte{
		t.Helper()
		req,err:=http.NewRequestWithContext(ctx,method,service.URL+path,nil);if err!=nil{t.Fatal(err)}
		res,err:=service.Client().Do(req);if err!=nil{t.Fatal(err)}
		defer res.Body.Close()
		b,err:=io.ReadAll(res.Body);if err!=nil||res.StatusCode!=want{t.Fatalf("source observation failed %v",err)}
		return b
	}
	pulse("POST","/change",200)
	for i:=0;i<3;i++{pulse("GET","/checkout",500)}
	content:=map[string][]byte{"metrics":pulse("GET","/metrics",200),"logs":pulse("GET","/logs",200),"change":pulse("GET","/change",200)}
	observedThrough:=time.Now().UTC()
	if string(content["metrics"])!="http_requests_failed_total 3\n" ||
		strings.Count(string(content["logs"]),"checkout status=500 version=2")!=3 || string(content["change"])!="version 1 -> 2\n"{
		t.Fatal("actual source controls did not observe the requested service behavior")
	}
	cfg:=decision.LiveAuthorityConfig{
		TenantID:tenant,Runtime:decision.AuthorityEndpoint{Origin:required("DECISION_LIVE_RUNTIME_ORIGIN"),SPIFFEID:"spiffe://example.org/runtime-decision"},
		ACP:decision.AuthorityEndpoint{Origin:required("DECISION_LIVE_ACP_ORIGIN"),SPIFFEID:"spiffe://example.org/acp"},
		ACPKey:acpKey,TLS:decision.AuthorityTLS{Roots:roots,Certificate:clientCert},
	}
	var refs []decision.EvidenceRef
	var revoke func()
	var metricsProm string
	var checkPostPermitRead func()
	for _,kind:=range []string{"metrics","logs","change"}{
		schema:=newSchema("source_"+kind)
		if err:=Install(ctx,admin,schema);err!=nil{t.Fatal(err)}
		readGrants:=[]string{"SELECT ON "+schema+".evidence_publications,"+schema+".evidence_revocations"}
		readerDB:=login(schema,"source_reader",readGrants)
		pubDB:=login(schema,"source_pub",append(append([]string{},readGrants...),"INSERT ON "+schema+".evidence_publications"))
		revDB:=login(schema,"source_revoke",append(append([]string{},readGrants...),"INSERT ON "+schema+".evidence_revocations"))
		pub,key,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
		scope:=decision.EvidenceSourceScope{TenantID:tenant,AgentID:agent,RunID:runID,Service:"payments",ResourceRef:"service:payments",
			SourceID:"live-"+kind,Source:"isolated-"+kind,SourceVersion:"1.0.0",EvidenceType:kind,SchemaVersion:"1.0.0",MaxAge:time.Hour,MaxLifetime:time.Hour}
		if kind=="metrics" && metricsSource {
			scope.Source="sre-agent-prometheus-sli"
			scope.MaxAge=5*time.Minute
			scope.MaxLifetime=3*time.Minute
			id:="spiffe://evidence.example/"+kind
			ref, origin, prom, checkRead:=runActualSLISource(t,ctx,service.URL,scope,localDSNs[pubDB],localDSNs[readerDB],pubDB,readerDB,schema,pub,key,issue(id,true),read("DECISION_LIVE_CLIENT_CA"),roots,clientCert)
			metricsProm,checkPostPermitRead=prom,checkRead
			cfg.Evidence=append(cfg.Evidence,decision.EvidenceAuthorityPin{Endpoint:decision.AuthorityEndpoint{Origin:origin,SPIFFEID:id},Scope:scope,PublicKey:pub})
			refs=append(refs,ref)
			revoker,err:=New(revDB,schema,scope,pub);if err!=nil{t.Fatal(err)}
			revoke=func(){if err:=revoker.Revoke(ctx,ref,"SOURCE_REVOKED");err!=nil{t.Fatal(err)}}
			continue
		}
		collected:=observedThrough
		ref,proof,err:=decision.PublishEvidence(scope,decision.EvidenceObservation{Ref:"actual-"+kind,ObservedFrom:started,ObservedTo:collected,
			ObservedAt:collected,CollectedAt:collected,ExpiresAt:collected.Add(10*time.Minute)},content[kind],key,time.Now().UTC())
		if err!=nil{t.Fatal(err)}
		publisher,err:=New(pubDB,schema,scope,pub);if err!=nil{t.Fatal(err)}
		if err:=publisher.Publish(ctx,ref,proof,time.Now().UTC());err!=nil{t.Fatal(err)}
		reader,err:=New(readerDB,schema,scope,pub);if err!=nil{t.Fatal(err)}
		h,err:=NewReadHandler(reader,"spiffe://example.org/decision");if err!=nil{t.Fatal(err)}
		id:="spiffe://evidence.example/"+kind
		source:=listen(h,id,clientRoots)
		cfg.Evidence=append(cfg.Evidence,decision.EvidenceAuthorityPin{Endpoint:decision.AuthorityEndpoint{Origin:source.URL,SPIFFEID:id},Scope:scope,PublicKey:pub})
		refs=append(refs,ref)
		if kind=="metrics"{
			revoker,err:=New(revDB,schema,scope,pub);if err!=nil{t.Fatal(err)}
			revoke=func(){if err:=revoker.Revoke(ctx,ref,"SOURCE_REVOKED");err!=nil{t.Fatal(err)}}
		}
	}
	schema:=newSchema("live_decision")
	if err:=decision.MigrateInSchema(ctx,admin,schema);err!=nil{t.Fatal(err)}
	app:=login(schema,"decision_app",[]string{"SELECT ON "+schema+".decision_tenant_logins","SELECT, INSERT ON "+schema+".decision_records","INSERT ON "+schema+".outbox_events"})
	att:=login(schema,"decision_attest",[]string{"SELECT ON "+schema+".schema_migrations"})
	// Runtime LOGIN classification is a deployment-owned mapping, not implied by ACLs.
	// Seed the isolated application role explicitly before exercising the live authority.
	var appLogin string
	if err:=app.QueryRowContext(ctx,"SELECT session_user").Scan(&appLogin);err!=nil{t.Fatalf("inspect application LOGIN: %v",err)}
	if _,err:=admin.ExecContext(ctx,"INSERT INTO "+schema+".decision_tenant_logins (login_role,tenant_id,login_kind) VALUES ($1,$2,'application')",appLogin,tenant);err!=nil{t.Fatalf("provision application LOGIN mapping: %v",err)}
	if err:=decision.VerifyRuntimeDatabaseRole(ctx,app,schema,decision.RuntimeRoleApplication);err!=nil{t.Fatal(err)}
	authority,err:=decision.NewLiveAuthority(cfg);if err!=nil{t.Fatal(err)}
	store:=decision.NewPostgresStore(app)
	const runtimeCaller="spiffe://example.org/runtime-worker"
	const guardCaller="spiffe://example.org/ns/guard/sa/engageguard"
	handler,err:=api.NewTrustedTurnHandler(store,authority,runtimeCaller,func(ctx context.Context)error{
		return decision.VerifyInstalledCatalogInSchema(ctx,att,schema)
	})
	if err!=nil{t.Fatal(err)}
	serverURL,guardServerURL:="",""
	restartTrusted:=func(){}
	if binary:=os.Getenv("DECISION_TRUSTED_TURN_BIN");binary!=""{
		dispatcher:=login(schema,"decision_dispatch",nil)
		serverURL,guardServerURL,restartTrusted=runTrustedDecisionBinary(t,ctx,binary,schema,cfg,localDSNs[app],localDSNs[att],app,att,dispatcher,append(pem,certpem.EncodeToMemory(&certpem.Block{Type:"CERTIFICATE",Bytes:der})...),certpem.EncodeToMemory(&certpem.Block{Type:"CERTIFICATE",Bytes:der}),clientCert,issue("spiffe://example.org/decision-api",true),issue(runtimeCaller,false),issue("spiffe://example.org/decision-guard-api",true),issue(guardCaller,false))
	}else{serverURL=listen(handler,"spiffe://example.org/decision-api",inboundRoots).URL}
	makeClient:=func(id string)*http.Client{
		h:=&http.Client{Timeout:40*time.Second,Transport:&http.Transport{TLSClientConfig:&tls.Config{MinVersion:tls.VersionTLS13,RootCAs:inboundRoots,
			Certificates:[]tls.Certificate{issue(id,false)}}}}
		t.Cleanup(h.CloseIdleConnections);return h
	}
	runtime:=makeClient(runtimeCaller)
	request:=api.TurnRequest{RunID:runID,InvocationID:invocation,Evidence:refs}
	call:=func(client *http.Client,method,path string,value any,want int)[]byte{
		t.Helper()
		var b []byte;var err error
		if value!=nil{b,err=json.Marshal(value);if err!=nil{t.Fatal(err)}}
		req,err:=http.NewRequestWithContext(ctx,method,serverURL+path,bytes.NewReader(b));if err!=nil{t.Fatal(err)}
		req.Header.Set("Content-Type","application/json")
		req.Header.Set("X-Forwarded-Client-Cert",runtimeCaller)
		res,err:=client.Do(req);if err!=nil{t.Fatal(err)}
		defer res.Body.Close()
		raw,err:=io.ReadAll(res.Body);if err!=nil||res.StatusCode!=want{t.Fatalf("actual Decision endpoint %d want %d: %s %v",res.StatusCode,want,raw,err)}
		return raw
	}
	inspectPath:=api.InspectTurnPrefix+runID+"/"+invocation
	var inspection api.TurnInspection
	if err:=json.Unmarshal(call(runtime,"GET",inspectPath,nil,200),&inspection);err!=nil||inspection.Status!="ABSENT_UNCERTAIN"||inspection.Record!=nil{t.Fatal("absence was overstated")}
	// Revalidation is read-only and must never create a DecisionRecord.
	verifyPath := inspectPath + "/verify"
	call(runtime, "GET", verifyPath, nil, 404)
	if os.Getenv("DECISION_TRUSTED_TURN_BIN")!="" {
		var attLogin string
		if err:=att.QueryRowContext(ctx,"SELECT session_user").Scan(&attLogin);err!=nil{t.Fatal(err)}
		sqlRun("GRANT SELECT ON "+schema+".decision_records TO "+attLogin)
		call(runtime,"GET",verifyPath,nil,http.StatusServiceUnavailable)
		sqlRun("REVOKE SELECT ON "+schema+".decision_records FROM "+attLogin)
		call(runtime,"GET",verifyPath,nil,http.StatusNotFound)
		t.Log("TRUSTED_DECISION_ATTESTOR_ACL_DRIFT_DENIED")
	}
	call(makeClient("spiffe://example.org/agent"), "GET", verifyPath, nil, 401)
	call(makeClient("spiffe://example.org/agent"),"POST",api.PlanTurnPath,request,401)
	bad:=request;bad.Evidence=append([]decision.EvidenceRef{},refs...);bad.Evidence[0].SHA256=strings.Repeat("a",64)
	call(runtime,"POST",api.PlanTurnPath,bad,403)
	bad=request;bad.InvocationID="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	call(runtime,"POST",api.PlanTurnPath,bad,403)
	// The real network transport receives the committed 201 and drops
	// it before the Runtime caller can observe any response. The next
	// operation is authenticated Inspect, not another Plan submission.
	lost := &lostDecisionResponse{upstream: runtime.Transport}
	lostClient := &http.Client{Transport: lost, Timeout: 40 * time.Second}
	rawRequest, err := json.Marshal(request)
	if err != nil { t.Fatal(err) }
	plan, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+api.PlanTurnPath, bytes.NewReader(rawRequest))
	if err != nil { t.Fatal(err) }
	plan.Header.Set("Content-Type", "application/json")
	plan.GetBody = nil
	if res, err := lostClient.Do(plan); err == nil || res != nil || !lost.dropped || lost.calls != 1 {
		t.Fatalf("real committed response loss was not observed: %v calls=%d", err, lost.calls)
	}
	restartTrusted()
	if err:=json.Unmarshal(call(runtime,"GET",inspectPath,nil,200),&inspection);err!=nil||inspection.Status!="FOUND"||inspection.Record==nil{
		t.Fatal("committed DecisionRecord not independently recoverable")
	}
	record:=inspection.Record
	if record.RunID!=runID||record.InvocationID!=invocation||record.Status!=decision.StatusProposed||
		len(record.Plan.Steps)!=3||len(record.Evidence)!=3||record.Plan.PlanHash==""{
		t.Fatalf("real Decision Core did not create same-Run read-only proposal: %+v",record)
	}
	for _,step:=range record.Plan.Steps{if !step.ReadOnly||len(step.EvidenceRefs)==0{t.Fatal("unsafe plan")}}
	var rows,events int
	if err:=admin.QueryRowContext(ctx,"SELECT (SELECT count(*) FROM "+schema+".decision_records),(SELECT count(*) FROM "+schema+".outbox_events)").Scan(&rows,&events);err!=nil||rows!=1||events!=1{
		t.Fatalf("DecisionRecord/outbox atomic count %d/%d %v",rows,events,err)
	}
	// A fresh continuation receipt is not historical inspection or a Permit.
	type continuationReceipt struct {
		SchemaVersion string `json:"schema_version"`
		Authority decision.RuntimeDecisionAuthority `json:"authority"`
		DecisionID string `json:"decision_id"`
		RecordSHA256 string `json:"record_sha256"`
		PlanHash string `json:"plan_hash"`
	}
	var verified continuationReceipt
	if err := json.Unmarshal(call(runtime, "GET", verifyPath, nil, 200), &verified); err != nil ||
		verified.SchemaVersion != "decision.continuation.v1" || verified.Authority.RunID != runID ||
		verified.Authority.InvocationID != invocation || verified.Authority.AttemptID == "" ||
		verified.Authority.BreakerEpoch < 1 || verified.Authority.BreakerVersion < 1 ||
		verified.DecisionID != record.DecisionID || verified.PlanHash != record.Plan.PlanHash ||
		len(verified.RecordSHA256) != 64 {
		t.Fatalf("invalid fresh continuation receipt: %+v %v", verified, err)
	}
	var again continuationReceipt
	if err := json.Unmarshal(call(runtime, "GET", verifyPath, nil, 200), &again); err != nil || again != verified {
		t.Fatal("unchanged committed decision did not revalidate identically")
	}
	if err := admin.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM "+schema+".decision_records),(SELECT count(*) FROM "+schema+".outbox_events)").Scan(&rows, &events); err != nil || rows != 1 || events != 1 {
		t.Fatal("verification created mutable decision or outbox state")
	}
	// Optional same-Run external worker gate. The Runtime owns its private
	// key; only a signed CSR and public certificates cross this test fixture
	// rendezvous. No Runtime database DSN, Temporal credential or receipt
	// is supplied to this Decision process. The worker must fetch live mTLS.
	continuationDir := os.Getenv("DECISION_LIVE_RUNTIME_CONTINUATION_DIR")
	waitMarker := func(name string) {
		t.Helper()
		for {
			if _, err := os.Stat(filepath.Join(continuationDir, name)); err == nil {
				return
			} else if !os.IsNotExist(err) {
				t.Fatal(err)
			}
			select {
			case <-ctx.Done():
				t.Fatalf("Runtime continuation marker %s unavailable", name)
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	writeFixture := func(name string, data []byte) {
		t.Helper()
		target := filepath.Join(continuationDir, name)
		if err := os.WriteFile(target+".tmp", data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(target+".tmp", target); err != nil {
			t.Fatal(err)
		}
	}
	if continuationDir != "" {
		waitMarker("worker.csr")
		raw, err := os.ReadFile(filepath.Join(continuationDir, "worker.csr"))
		if err != nil {
			t.Fatal(err)
		}
		// The isolated test CA accepts only a verified CSR with the exact
		// Runtime workload identity and client-only EKU; the Runtime keeps the key.
		workerCert, err := issueRuntimeWorkerCertificate(raw, ca, caKey, time.Now().UTC())
		if err != nil {
			t.Fatalf("invalid isolated Runtime worker CSR: %v", err)
		}
		writeFixture("worker-cert.pem", workerCert)
		writeFixture("decision-ca.pem", certpem.EncodeToMemory(&certpem.Block{Type: "CERTIFICATE", Bytes: der}))
		writeFixture("origin", []byte(serverURL))
		// The original DecisionRecord and Outbox are both committed, the
		// source-backed fresh verifier has checked exact Plan/Step/Breaker,
		// and the separate Guard client has returned. Only now may the
		// same-Run Temporal workflow receive its untrusted wake hint.
		writeFixture("decision-committed", []byte(record.DecisionID))
		waitMarker("runtime-accepted")
	}
	// A distinct Guard mTLS workload, not the Runtime caller, verifies the
	// exact immutable Decision Plan/Step against the SAME recovered Run. The
	// request never supplies a tenant, identity grant or executable Permit.
	if guardServerURL=="" {
		guardHandler,err:=api.NewTrustedGuardPlanHandler(store,authority,guardCaller,tenant,func(ctx context.Context)error{return decision.VerifyInstalledCatalogInSchema(ctx,att,schema)})
		if err!=nil{t.Fatal(err)}
		guardServerURL=listen(guardHandler,"spiffe://example.org/decision-guard-api",inboundRoots).URL
	}
	guardClient := makeClient(guardCaller)
	guardStep := record.Plan.Steps[0]
	guardReq := decision.GuardPlanStepRequest{
		SchemaVersion: decision.GuardPlanStepSchema, RunID: runID,
		AgentID: record.AgentID, AgentReleaseID: verified.Authority.AgentReleaseID,
		SessionID: record.SessionID, DecisionID: record.DecisionID,
		PlanID: record.Plan.PlanID, PlanHash: record.Plan.PlanHash,
		StepID: guardStep.StepID, CapabilityID: guardStep.Capability.ID,
		CapabilityVersion: guardStep.Capability.Version,
		ResourceRef: guardStep.TargetRef, Arguments: json.RawMessage(`{}`),
		BreakerEpoch: verified.Authority.BreakerEpoch, BreakerVersion: verified.Authority.BreakerVersion,
	}
	// Independently compiled EngageGuard module binary uses the exact
	// DecisionPlanClient from its own repository. The key is generated
	// inside this isolated Decision fixture and is never supplied to ACP
	// or Runtime. Only the separate TLS Guard client subprocess gets it.
	var runExternalGuard func(expect string)
	var runComposedGuard func(expect string)
	if executable := os.Getenv("DECISION_LIVE_GUARD_BIN"); executable != "" {
		dir := t.TempDir()
		clientCredential := issue(guardCaller, false)
		var chain []byte
		for _, certificateDER := range clientCredential.Certificate {
			chain = append(chain, certpem.EncodeToMemory(&certpem.Block{
				Type: "CERTIFICATE", Bytes: certificateDER,
			})...)
		}
		secret, err := x509.MarshalPKCS8PrivateKey(clientCredential.PrivateKey)
		if err != nil { t.Fatal(err) }
		write := func(name string, raw []byte) string {
			t.Helper()
			path := filepath.Join(dir,name)
			if err := os.WriteFile(path,raw,0600); err != nil { t.Fatal(err) }
			return path
		}
		clientCertPath := write("guard-client.pem", chain)
		clientKeyPath := write("guard-key.pem",certpem.EncodeToMemory(&certpem.Block{Type:"PRIVATE KEY",Bytes:secret}))
		trustPath := write("guard-roots.pem",certpem.EncodeToMemory(&certpem.Block{Type:"CERTIFICATE",Bytes:der}))
		runExternalGuard = func(expect string) {
			t.Helper()
			cmd := exec.CommandContext(ctx,executable,"-test.v","-test.run=^TestExternalLiveDecisionPlanClient$","-test.timeout=25s")
			cmd.Env = []string{
				"PATH="+os.Getenv("PATH"), "HOME="+os.Getenv("HOME"),
				"GUARD_EXTERNAL_LIVE_PLAN=1",
				"GUARD_LIVE_EXPECT="+expect,
				"GUARD_LIVE_ORIGIN="+guardServerURL,
				"GUARD_LIVE_PEER=spiffe://example.org/decision-guard-api",
				"GUARD_LIVE_ROOTS="+trustPath,
				"GUARD_LIVE_CLIENT_CERT="+clientCertPath,
				"GUARD_LIVE_CLIENT_KEY="+clientKeyPath,
				"GUARD_LIVE_TENANT="+tenant,
				"GUARD_LIVE_RUN="+runID,
				"GUARD_LIVE_AGENT="+record.AgentID,
				"GUARD_LIVE_RELEASE="+verified.Authority.AgentReleaseID,
				"GUARD_LIVE_SESSION="+record.SessionID,
				"GUARD_LIVE_DECISION="+record.DecisionID,
				"GUARD_LIVE_PLAN="+record.Plan.PlanID,
				"GUARD_LIVE_PLAN_HASH="+record.Plan.PlanHash,
				"GUARD_LIVE_STEP="+guardStep.StepID,
				"GUARD_LIVE_CAPABILITY="+guardStep.Capability.ID,
				"GUARD_LIVE_CAPABILITY_VERSION="+guardStep.Capability.Version,
				"GUARD_LIVE_RESOURCE="+guardStep.TargetRef,
				"GUARD_LIVE_BREAKER_EPOCH="+strconv.FormatInt(verified.Authority.BreakerEpoch,10),
				"GUARD_LIVE_BREAKER_VERSION="+strconv.FormatInt(verified.Authority.BreakerVersion,10),
			}
			output, err := cmd.CombinedOutput()
			expected := "real EngageGuard DecisionPlanClient verified same-Run "+runID
			if expect=="revoked" { expected="real EngageGuard DecisionPlanClient denied revoked same-Run "+runID }
			if err != nil || !bytes.Contains(output,[]byte("--- PASS: TestExternalLiveDecisionPlanClient ")) ||
				!bytes.Contains(output,[]byte(expected)) {
				t.Fatalf("actual independently compiled Guard client failed %s: %v %s",expect,err,output)
			}
			t.Logf("independent real Guard client evidence: %s",output)
		}
		if os.Getenv("DECISION_LIVE_GUARD_COMPOSED_RUNTIME_ORIGIN") != "" {
			// The actual Guard driver has no DB handle or test-side effect
			// grant. Its four independently authenticated callers must
			// read the SAME original Runtime/ACP/Decision Run over mTLS.
			runComposedGuard = func(expect string) {
				t.Helper()
				boundConfig := os.Getenv("DECISION_LIVE_GUARD_BOUND_CONFIG")
				timeout := "35s"
				if boundConfig != "" && expect != "postflight" { timeout = "60s"; if os.Getenv("GUARD_EXTERNAL_METRICS_EFFECT")=="1" { timeout="110s" } }
				// Match the positive lane's bounded fixture coordination.
				// The child test alarm must not terminate a live read after ACK.
				if expect == "verified" && os.Getenv("GUARD_EXTERNAL_KNOWN_READ")=="1" { timeout="180s" }
				cmd := exec.CommandContext(ctx, executable, "-test.v", "-test.run=^TestExternalLiveComposedRunVerifier$", "-test.timeout="+timeout)
				cmd.Env = []string{"PATH="+os.Getenv("PATH"), "HOME="+os.Getenv("HOME"),
					"GUARD_EXTERNAL_LIVE_COMPOSED=1", "GUARD_COMPOSED_EXPECT="+expect,
					"GUARD_COMPOSED_TENANT="+tenant, "GUARD_COMPOSED_RUN="+runID,
					"GUARD_COMPOSED_DECISION_ORIGIN="+guardServerURL,
					"GUARD_COMPOSED_DECISION_PEER=spiffe://example.org/decision-guard-api",
					"GUARD_COMPOSED_DECISION_ROOTS="+trustPath,
					"GUARD_COMPOSED_DECISION_CERT="+clientCertPath,
					"GUARD_COMPOSED_DECISION_KEY="+clientKeyPath,
					"GUARD_COMPOSED_AGENT="+record.AgentID,
					"GUARD_COMPOSED_RELEASE="+verified.Authority.AgentReleaseID,
					"GUARD_COMPOSED_SESSION="+record.SessionID,
					"GUARD_COMPOSED_DECISION_ID="+record.DecisionID,
					"GUARD_COMPOSED_PLAN_ID="+record.Plan.PlanID,
					"GUARD_COMPOSED_PLAN_HASH="+record.Plan.PlanHash,
					"GUARD_COMPOSED_STEP_ID="+guardStep.StepID,
					"GUARD_COMPOSED_CAP_ID="+guardStep.Capability.ID,
					"GUARD_COMPOSED_CAP_VERSION="+guardStep.Capability.Version,
					"GUARD_COMPOSED_RESOURCE="+guardStep.TargetRef,
					"GUARD_COMPOSED_BREAKER_EPOCH="+strconv.FormatInt(verified.Authority.BreakerEpoch,10),
					"GUARD_COMPOSED_BREAKER_VERSION="+strconv.FormatInt(verified.Authority.BreakerVersion,10),
				}
				for _, name := range []string{
					"RUNTIME_ORIGIN", "RUNTIME_PEER", "RUNTIME_ROOTS",
					"RUNTIME_CERT", "RUNTIME_KEY", "ACP_ORIGIN", "ACP_PEER",
					"ACP_ROOTS", "ACP_CERT", "ACP_KEY", "SYNC_DIR",
					"EXECUTION_ORIGIN", "EXECUTION_PEER", "EXECUTION_ROOTS", "EXECUTION_CERT", "EXECUTION_KEY",
					"SUBJECT", "ACTOR", "WORKLOAD",
				} {
					value := os.Getenv("DECISION_LIVE_GUARD_COMPOSED_"+name)
					if value == "" { t.Fatalf("missing externally authenticated composed source %s",name) }
					cmd.Env = append(cmd.Env, "GUARD_COMPOSED_"+name+"="+value)
				}
				if boundConfig != "" && expect != "postflight" {
					if expect=="verified" && os.Getenv("GUARD_EXTERNAL_METRICS_EFFECT")=="1" {
						if metricsProm=="" || checkPostPermitRead==nil {t.Fatal("post-Permit actual metric source missing")}
						cmd.Env=append(cmd.Env,"GUARD_COMPOSED_METRICS_PROM="+metricsProm)
						if os.Getenv("DECISION_LIVE_FORMAL_REVIEWER_GRANT")=="1" {cmd.Env=append(cmd.Env,"GUARD_COMPOSED_FORMAL_REVIEWER=1")}
						if os.Getenv("GUARD_EXTERNAL_KNOWN_READ")=="1" {cmd.Env=append(cmd.Env,"GUARD_EXTERNAL_KNOWN_READ=1")}
					}
					if !filepath.IsAbs(boundConfig) { t.Fatal("absolute restricted bound fixture required") }
					subject, actor := os.Getenv("DECISION_LIVE_GUARD_BOUND_EXPECTED_ACP_SUBJECT"), os.Getenv("DECISION_LIVE_GUARD_BOUND_EXPECTED_ACP_ACTOR")
					if subject == "" || actor == "" { t.Fatal("missing independent ACP admission identity") }
					cmd.Env = append(cmd.Env,"GUARD_COMPOSED_BOUND_CONFIG="+boundConfig,
						"GUARD_COMPOSED_EXPECTED_ACP_SUBJECT="+subject,"GUARD_COMPOSED_EXPECTED_ACP_ACTOR="+actor)
                    if os.Getenv("DECISION_LIVE_GUARD_RUNTIME_BRIDGE")=="1" {
                        if !filepath.IsAbs(continuationDir) {t.Fatal("Runtime bridge directory missing")}
                        cmd.Env=append(cmd.Env,"GUARD_COMPOSED_RUNTIME_BRIDGE_DIR="+continuationDir,"GUARD_COMPOSED_TURN_ID="+verified.Authority.TurnID)
                    }
				}
				var output []byte
				var err error
				if os.Getenv("GUARD_EXTERNAL_KNOWN_READ")=="1" && filepath.IsAbs(continuationDir) {
					// Keep actual driver diagnostics if the parent Runtime
					// fails before this isolated child can return its output.
					logFile,e:=os.OpenFile(filepath.Join(continuationDir,"guard-"+expect+".log"),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);if e!=nil{t.Fatal(e)}
					var log bytes.Buffer
					cmd.Stdout=io.MultiWriter(&log,logFile);cmd.Stderr=cmd.Stdout
					err=cmd.Run();_ = logFile.Close();output=log.Bytes()
				} else {output,err=cmd.CombinedOutput()}
				marker := "GUARD_LIVE_FOUR_AUTHORITY_CANDIDATE_PASS phase="+expect+" run="+runID
				if err != nil || !bytes.Contains(output, []byte("--- PASS: TestExternalLiveComposedRunVerifier ")) ||
					!bytes.Contains(output, []byte(marker)) {
					t.Fatalf("real independent four-source Guard composition failed %s: %v %s",expect,err,output)
				}
				if boundConfig != "" && expect != "postflight" &&
					!bytes.Contains(output,[]byte("GUARD_LIVE_BOUND_AUTHORITY_CANDIDATE_PASS phase="+expect+" run="+runID)) {
					t.Fatal("explicit bound admission phase did not produce actual ledger evidence")
				}
				if boundConfig!="" && expect=="verified" && os.Getenv("DECISION_LIVE_GUARD_RUNTIME_BRIDGE")=="1" &&
                        !bytes.Contains(output,[]byte("GUARD_RUNTIME_SUBMISSION_LINK_PASS run="+runID)) {
                    t.Fatal("missing actual Runtime submission recovery evidence")
                }
                t.Logf("actual four-authority Guard evidence: %s", output)
			}
		}
	}
	guardCall := func(client *http.Client, request decision.GuardPlanStepRequest, want int) []byte {
		t.Helper()
		body, err := json.Marshal(request)
		if err != nil { t.Fatal(err) }
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, guardServerURL+api.GuardPlanPath, bytes.NewReader(body))
		if err != nil { t.Fatal(err) }
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Forwarded-Client-Cert", guardCaller)
		res, err := client.Do(r)
		if err != nil { t.Fatal(err) }
		defer res.Body.Close()
		got, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("real Guard mTLS Step gate: status=%d want=%d body=%s error=%v", res.StatusCode, want, got, err)
		}
		return got
	}
	// Forged forwarded peer headers never bypass certificate authentication.
	guardCall(runtime, guardReq, http.StatusUnauthorized)
	var guardVerified decision.GuardPlanStepReceipt
	if err := json.Unmarshal(guardCall(guardClient, guardReq, http.StatusOK), &guardVerified); err != nil ||
		guardVerified.Status != "VERIFIED" || guardVerified.RecordSHA256 != verified.RecordSHA256 ||
		guardVerified.DecisionID != record.DecisionID || guardVerified.StepID != guardReq.StepID ||
		guardVerified.RunAttemptID != verified.Authority.AttemptID ||
		guardVerified.TurnID != verified.Authority.InvocationID ||
		guardVerified.BreakerVersion != verified.Authority.BreakerVersion {
		t.Fatalf("mTLS Guard did not verify the committed Plan/Step: %+v %v", guardVerified, err)
	}
	badGuard := guardReq
	badGuard.PlanHash = strings.Repeat("f",64)
	guardCall(guardClient, badGuard, http.StatusForbidden)
	badGuard = guardReq
	badGuard.ResourceRef = "wrong-target"
	guardCall(guardClient, badGuard, http.StatusForbidden)
	badGuard = guardReq
	badGuard.BreakerEpoch++
	guardCall(guardClient, badGuard, http.StatusForbidden)
	badGuard = guardReq
	badGuard.CapabilityID = "workspace.write"
	guardCall(guardClient, badGuard, http.StatusForbidden)
	// Even with fresh authority, weakened PostgreSQL catalog integrity
	// cannot become an implicit Permit or a successful Step verification.
	if _, err := admin.ExecContext(ctx, "ALTER TABLE "+schema+".decision_records DISABLE TRIGGER decision_records_no_update"); err != nil { t.Fatal(err) }
	guardCall(guardClient, guardReq, http.StatusServiceUnavailable)
	if _, err := admin.ExecContext(ctx, "ALTER TABLE "+schema+".decision_records ENABLE TRIGGER decision_records_no_update"); err != nil { t.Fatal(err) }
	guardCall(guardClient, guardReq, http.StatusOK)
	if runExternalGuard != nil { runExternalGuard("verified") }
	if runComposedGuard != nil {
		runComposedGuard("verified")
		if os.Getenv("GUARD_EXTERNAL_METRICS_EFFECT")=="1" { if checkPostPermitRead==nil {t.Fatal("missing actual metric check")}; checkPostPermitRead() }
		if os.Getenv("GUARD_EXTERNAL_KNOWN_READ")!="1" {runComposedGuard("postflight")}
	}
	if err := admin.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM "+schema+".decision_records),(SELECT count(*) FROM "+schema+".outbox_events)").Scan(&rows, &events); err != nil || rows != 1 || events != 1 {
		t.Fatal("Guard read-only Step verification created extra Decision or outbox records")
	}
	// Current source revocation blocks plan replay through this trusted API.
	// Historical read remains an observation and must never authorize effect.
	revoke()
	call(runtime, "GET", verifyPath, nil, 403)
	guardCall(guardClient, guardReq, http.StatusForbidden)
	if runExternalGuard != nil { runExternalGuard("revoked") }
	if runComposedGuard != nil { runComposedGuard("revoked") }
	if continuationDir != "" {
		writeFixture("source-revoked", []byte("revoked"))
		waitMarker("runtime-denied")
	}
	call(runtime,"POST",api.PlanTurnPath,request,403)
	if os.Getenv("GUARD_EXTERNAL_KNOWN_READ")=="1" {
		// The Runtime inspection identity is execution-scoped, so the
		// actual terminal Run correctly denies even historical GET.
		// Verify immutable historical content independently in the
		// disposable Decision database, never reopen live authority.
		call(runtime,"GET",inspectPath,nil,403)
		var raw []byte
		var historical decision.Record
		if err:=admin.QueryRowContext(ctx,"SELECT record FROM "+schema+".decision_records WHERE tenant_id=$1 AND invocation_id=$2 AND decision_id=$3",tenant,invocation,record.DecisionID).Scan(&raw);err!=nil||json.Unmarshal(raw,&historical)!=nil{t.Fatal("terminal historical record missing")}
		original,err:=json.Marshal(record);if err!=nil{t.Fatal(err)}
		historicalJSON,err:=json.Marshal(historical);if err!=nil||!bytes.Equal(original,historicalJSON){t.Fatal("terminal historical record changed")}
		if err:=admin.QueryRowContext(ctx,"SELECT (SELECT count(*) FROM "+schema+".decision_records),(SELECT count(*) FROM "+schema+".outbox_events)").Scan(&rows,&events);err!=nil||rows!=1||events!=1{t.Fatal("terminal historical record/outbox count changed")}
		t.Log("DECISION_TERMINAL_HISTORICAL_RECORD_PASS runtime_inspection_denied=true database_record_unchanged=true outbox=1")
	} else if err:=json.Unmarshal(call(runtime,"GET",inspectPath,nil,200),&inspection);err!=nil||inspection.Record==nil||inspection.Record.DecisionID!=record.DecisionID{t.Fatal("historical record lost")}
	t.Logf("real Guard Plan Step mTLS verified same-Run %s and source revocation denied", runID)
	t.Logf("actual same-Run DecisionRecord %s invocation %s PROPOSED with three real observations, one outbox and inspect recovery",record.DecisionID,invocation)
}

type lostDecisionResponse struct {
	upstream http.RoundTripper
	calls int
	dropped bool
}

func (l *lostDecisionResponse) RoundTrip(r *http.Request) (*http.Response, error) {
	l.calls++
	res, err := l.upstream.RoundTrip(r)
	if err != nil { return nil, err }
	if res.StatusCode != http.StatusCreated {
		return res, nil
	}
	_, err = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	if err != nil { return nil, err }
	l.dropped = true
	return nil, io.ErrUnexpectedEOF
}
