package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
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
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-decision/internal/decision"
	"github.com/avaargsh/agent-decision/internal/evidenceauthority"
)

func sourceWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}
func sourceJSON(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	sourceWrite(t, path, raw)
}
func sourceFreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}
func sourceStartProcess(t *testing.T, bin, logPath string, args ...string) func() {
	t.Helper()
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, args...)
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "GOMAXPROCS=2"}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		log.Close()
		t.Fatal(err)
	}
	_ = log.Close()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
	t.Cleanup(stop)
	return stop
}
func sourceWait(t *testing.T, fn func() bool) {
	t.Helper()
	until := time.Now().Add(20 * time.Second)
	for time.Now().Before(until) {
		if fn() {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("real local process readiness not established")
}

func sourceTestTLS(t *testing.T, dir string) (rootPath, certPath, keyPath string, roots *x509.CertPool, client, wrong tls.Certificate) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "isolated source CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	rootPath = filepath.Join(dir, "ca.pem")
	sourceWrite(t, rootPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots = x509.NewCertPool()
	roots.AddCert(parsed)
	issue := func(id string, serial int64, server bool) (tls.Certificate, []byte, []byte) {
		pub, k, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		u, e := url.Parse(id)
		if e != nil {
			t.Fatal(e)
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, URIs: []*url.URL{u}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if server {
			cert.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		certDER, e := x509.CreateCertificate(rand.Reader, cert, parsed, pub, key)
		if e != nil {
			t.Fatal(e)
		}
		keyDER, e := x509.MarshalPKCS8PrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		pair, e := tls.X509KeyPair(certPEM, keyPEM)
		if e != nil {
			t.Fatal(e)
		}
		return pair, certPEM, keyPEM
	}
	_, cert, keyPEM := issue("spiffe://source.example/prometheus", 2, true)
	certPath = filepath.Join(dir, "server.pem")
	keyPath = filepath.Join(dir, "server.key")
	sourceWrite(t, certPath, cert)
	sourceWrite(t, keyPath, keyPEM)
	client, _, _ = issue("spiffe://source.example/decision", 3, false)
	wrong, _, _ = issue("spiffe://source.example/not-decision", 4, false)
	return
}

// Unlike the prior synthetic HTTP source fixture, this exercises the actual
// SRE Agent Go CLI, official native Prometheus, separate publisher/read processes,
// PostgreSQL restricted LOGINs and the existing live registry read contract.
// The metric values are synthetic; no ACP execution or Guard Permit is asserted.
func TestLocalSourceBinaryRealSLIRegistry(t *testing.T) {
	dsn := os.Getenv("DECISION_SOURCE_FIXTURE_DSN")
	bin := os.Getenv("DECISION_SOURCE_BINARY")
	sreBin := os.Getenv("DECISION_SOURCE_SRE_BIN")
	promBin := os.Getenv("DECISION_SOURCE_PROM_BIN")
	if dsn == "" || bin == "" || sreBin == "" || promBin == "" {
		t.Skip("opt-in actual source binaries and isolated PG required")
	}
	dsnURL, err := url.Parse(dsn)
	if err != nil || dsnURL.Hostname() != "127.0.0.1" || !strings.HasPrefix(dsnURL.Path, "/decision_source_") {
		t.Fatal("isolated source database required")
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var suffixBytes [6]byte
	if _, err = rand.Read(suffixBytes[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(suffixBytes[:])
	schema := "source_sli_" + suffix
	sqlExec := func(query string) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, query); err != nil {
			t.Fatal("fixture SQL failed:", err)
		}
	}
	sqlExec("CREATE SCHEMA " + schema)
	t.Cleanup(func() { _, _ = admin.Exec("DROP SCHEMA " + schema + " CASCADE") })
	if err := evidenceauthority.Install(ctx, admin, schema); err != nil {
		t.Fatal(err)
	}
	type login struct {
		dsn string
		pin decision.PostgresLoginIdentity
	}
	role := func(kind string) login {
		t.Helper()
		name := "source_" + kind + "_" + suffix
		var pwBytes [16]byte
		if _, err := rand.Read(pwBytes[:]); err != nil {
			t.Fatal(err)
		}
		pw := hex.EncodeToString(pwBytes[:])
		sqlExec("CREATE ROLE " + name + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '" + pw + "'")
		t.Cleanup(func() { _, _ = admin.Exec("DROP OWNED BY " + name); _, _ = admin.Exec("DROP ROLE " + name) })
		sqlExec("GRANT USAGE ON SCHEMA " + schema + " TO " + name)
		sqlExec("GRANT SELECT ON " + schema + ".evidence_publications," + schema + ".evidence_revocations TO " + name)
		if kind == "publisher" {
			sqlExec("GRANT INSERT ON " + schema + ".evidence_publications TO " + name)
		}
		if kind == "revoker" {
			sqlExec("GRANT INSERT ON " + schema + ".evidence_revocations TO " + name)
		}
		var oid uint32
		if err := admin.QueryRow("SELECT oid FROM pg_roles WHERE rolname=$1", name).Scan(&oid); err != nil {
			t.Fatal(err)
		}
		u := *dsnURL
		u.User = url.UserPassword(name, pw)
		return login{u.String(), decision.PostgresLoginIdentity{Database: strings.TrimPrefix(u.Path, "/"), RoleName: name, RoleOID: oid}}
	}
	publisher, reader, revoker := role("publisher"), role("reader"), role("revoker")
	dir := t.TempDir()
	// t.TempDir's leaf mode is normally 0700; make the fixture exact even
	// under unusual umasks.
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	metrics := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		fmt.Fprint(w, "# TYPE sre_latency_seconds gauge\nsre_latency_seconds{service=\"payments\"} 0.75\n# TYPE sre_requests_per_second gauge\nsre_requests_per_second{service=\"payments\"} 3\n")
	}))
	defer metrics.Close()
	promPort := sourceFreePort(t)
	promOrigin := fmt.Sprintf("http://127.0.0.1:%d", promPort)
	promConfig := filepath.Join(dir, "prom.yml")
	queryLog := filepath.Join(dir, "prom-queries.jsonl")
	sourceWrite(t, promConfig, []byte(fmt.Sprintf("global:\n  scrape_interval: 1s\n  query_log_file: %s\nscrape_configs:\n- job_name: isolated\n  static_configs:\n  - targets: ['%s']\n", queryLog, strings.TrimPrefix(metrics.URL, "http://"))))
	stopProm := sourceStartProcess(t, promBin, filepath.Join(dir, "prom.log"), "--config.file="+promConfig, "--storage.tsdb.path="+filepath.Join(dir, "tsdb"), "--web.listen-address="+strings.TrimPrefix(promOrigin, "http://"))
	defer stopProm()
	httpClient := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
	sourceWait(t, func() bool {
		r, e := httpClient.Get(promOrigin + "/-/ready")
		if e != nil {
			return false
		}
		defer r.Body.Close()
		return r.StatusCode == 200
	})
	// Readiness of Prometheus HTTP is not readiness of a scraped time
	// series. Wait for a real sample before the full 4-second window.
	sourceWait(t, func() bool {
		r, e := httpClient.Get(promOrigin + "/api/v1/query?query=" + url.QueryEscape(`sre_latency_seconds{service="payments"}`))
		if e != nil {
			return false
		}
		defer r.Body.Close()
		var value struct {
			Data struct {
				Result []json.RawMessage `json:"result"`
			} `json:"data"`
		}
		return r.StatusCode == 200 && json.NewDecoder(r.Body).Decode(&value) == nil && len(value.Data.Result) == 1
	})
	time.Sleep(5 * time.Second)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "source.key")
	sourceWrite(t, keyPath, key)
	binaryBytes, err := os.ReadFile(sreBin)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(binaryBytes)
	scope := decision.EvidenceSourceScope{TenantID: "tenant-a", AgentID: "sre-agent", RunID: "11111111-1111-4111-8111-111111111111", Service: "payments", ResourceRef: "service:payments", SourceID: "payments-sli", Source: "sre-agent-prometheus-sli", SourceVersion: "1.0.0", EvidenceType: "metrics", SchemaVersion: "1.0.0", MaxAge: time.Minute, MaxLifetime: 2 * time.Minute}
	c := localSourceConfig{Schema: schema, DSN: publisher.dsn, Login: publisher.pin, Scope: scope, Key: pub, SLI: &sourceSLIConfig{
		Binary: sreBin, BinarySHA256: hex.EncodeToString(digest[:]), SigningKey: keyPath, Reference: "actual-sli-v1", ReferenceOut: filepath.Join(dir, "ref.json"), Prometheus: promOrigin,
		LatencyQuery: `max(sre_latency_seconds{service="payments"})`, TrafficQuery: `sum(sre_requests_per_second{service="payments"})`, AgeQuery: `max(time()-timestamp(sre_latency_seconds{service="payments"}))`,
		MaxLatency: 0.5, MinTraffic: 1, MaxAge: 10, WindowSecs: 4, StepSecs: 1}}
	configPath := filepath.Join(dir, "collect.json")
	sourceJSON(t, configPath, c)
	process := func(path string, wantSuccess bool) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, "-trusted-source-config", path)
		cmd.Env = []string{"LANG=C", "LC_ALL=C", "GOMAXPROCS=2"}
		raw, e := cmd.CombinedOutput()
		if (e == nil) != wantSuccess {
			t.Fatalf("source process success=%v wanted=%v result=%s", e == nil, wantSuccess, string(raw))
		}
		return raw
	}
	queries := func() int {
		raw, e := os.ReadFile(queryLog)
		if os.IsNotExist(e) {
			return 0
		}
		if e != nil {
			t.Fatal(e)
		}
		return bytes.Count(raw, []byte("\n"))
	}
	// Diagnostic positive control through the same installed collector.
	probe := exec.CommandContext(ctx, sreBin, "verify-sli", "--prometheus", promOrigin, "--latency-query", c.SLI.LatencyQuery,
		"--traffic-query", c.SLI.TrafficQuery, "--age-query", c.SLI.AgeQuery, "--max-latency-seconds", "0.5",
		"--min-traffic-rps", "1", "--max-sample-age-seconds", "10", "--window", "4s", "--step", "1s", "--out", "-")
	probe.Env = []string{"LANG=C", "LC_ALL=C"}
	probeOutput, probeErr := probe.CombinedOutput()
	var probeExit *exec.ExitError
	if !errors.As(probeErr, &probeExit) || probeExit.ExitCode() != 4 {
		t.Fatalf("actual SLI positive control failed: %v %s", probeErr, probeOutput)
	}
	// Wrong restricted LOGIN and wrong binary digest fail before any read.
	bad := c
	bad.Login = reader.pin
	bad.DSN = reader.dsn
	badPath := filepath.Join(dir, "bad.json")
	sourceJSON(t, badPath, bad)
	before := queries()
	process(badPath, false)
	if queries() != before {
		t.Fatal("denied publisher queried Prometheus")
	}
	bad = c
	badSLI := *c.SLI
	badSLI.BinarySHA256 = strings.Repeat("0", 64)
	bad.SLI = &badSLI
	sourceJSON(t, badPath, bad)
	process(badPath, false)
	if queries() != before {
		t.Fatal("unpinned collector queried Prometheus")
	}
	// Intentionally ignore stdout as if the caller did not receive the ACK.
	process(configPath, true)
	rawRef, err := os.ReadFile(c.SLI.ReferenceOut)
	if err != nil {
		t.Fatal(err)
	}
	var ref decision.EvidenceRef
	if json.Unmarshal(rawRef, &ref) != nil || ref.RunID != scope.RunID || ref.SourceID != scope.SourceID {
		t.Fatal("invalid saved exact selector")
	}
	sourceWait(t, func() bool { return queries() == before+3 })
	// Restarted publisher cannot re-read this immutable ref, even with a new output path.
	after := queries()
	process(configPath, false)
	second := c
	secondCopy := *c.SLI
	secondCopy.ReferenceOut = filepath.Join(dir, "second-ref.json")
	second.SLI = &secondCopy
	secondPath := filepath.Join(dir, "second.json")
	sourceJSON(t, secondPath, second)
	process(secondPath, false)
	if queries() != after {
		t.Fatal("replay repeated actual Prometheus reads")
	}
	root, serverCert, serverKey, roots, clientCert, wrongCert := sourceTestTLS(t, dir)
	readConfig := localSourceConfig{Schema: schema, DSN: reader.dsn, Login: reader.pin, Scope: scope, Key: pub, Read: &sourceReadConfig{Peer: "spiffe://source.example/decision", ServerCert: serverCert, ServerKey: serverKey, ClientCA: root}}
	readerPath := filepath.Join(dir, "read.json")
	sourceJSON(t, readerPath, readConfig)
	readerPort := sourceFreePort(t)
	endpoint := fmt.Sprintf("https://127.0.0.1:%d%s", readerPort, evidenceauthority.ReadPath)
	newClient := func(cert tls.Certificate) *http.Client {
		return &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) != 1 || len(s.PeerCertificates[0].URIs) != 1 || s.PeerCertificates[0].URIs[0].String() != "spiffe://source.example/prometheus" {
				return fmt.Errorf("unexpected source identity")
			}
			return nil
		}}}}
	}
	client, wrong := newClient(clientCert), newClient(wrongCert)
	call := func(h *http.Client, body []byte) (int, []byte) {
		r, e := h.Post(endpoint, "application/json", bytes.NewReader(body))
		if e != nil {
			return 0, nil
		}
		defer r.Body.Close()
		b, e := io.ReadAll(io.LimitReader(r.Body, 512<<10))
		if e != nil {
			t.Fatal(e)
		}
		return r.StatusCode, b
	}
	stopRead := sourceStartProcess(t, bin, filepath.Join(dir, "reader-one.log"), "-trusted-source-config", readerPath, "-port", fmt.Sprint(readerPort))
	sourceWait(t, func() bool { status, _ := call(client, rawRef); return status == 200 })
	status, proof := call(client, rawRef)
	if status != 200 || decision.VerifyEvidencePublication(proof, pub, scope, ref, time.Now().UTC()) != nil {
		t.Fatal("actual signed source readback failed")
	}
	var envelope struct {
		Payload []byte `json:"payload"`
	}
	var payload struct {
		Content []byte `json:"content"`
	}
	if json.Unmarshal(proof, &envelope) != nil || json.Unmarshal(envelope.Payload, &payload) != nil {
		t.Fatal("missing source bytes")
	}
	assessment, err := verifySLIReport(payload.Content, *c.SLI, 4, time.Now().UTC())
	if err != nil || assessment.Status != "UNHEALTHY" {
		t.Fatal("real independent latency assessment missing")
	}
	for idx, want := range []string{"0.75", "3"} {
		var native struct {
			Data struct {
				Result []struct {
					Values [][]json.RawMessage `json:"values"`
				} `json:"result"`
			} `json:"data"`
		}
		if json.Unmarshal(assessment.Evidence[idx].Raw, &native) != nil || len(native.Data.Result) != 1 || len(native.Data.Result[0].Values) != 5 {
			t.Fatal("real scrape result incomplete")
		}
		for _, v := range native.Data.Result[0].Values {
			var value string
			if json.Unmarshal(v[1], &value) != nil || value != want {
				t.Fatal("source differs from independent fixture")
			}
		}
	}
	if status, _ := call(wrong, rawRef); status != 401 {
		t.Fatal("wrong source reader peer accepted")
	}
	foreign := ref
	foreign.RunID = "22222222-2222-4222-8222-222222222222"
	badRef, _ := json.Marshal(foreign)
	if status, _ := call(client, badRef); status != 403 {
		t.Fatal("foreign Run reference accepted")
	}
	// Actual ACL drift is fail-closed, then healthy on restored grants.
	sqlExec("GRANT INSERT ON " + schema + ".evidence_publications TO " + reader.pin.RoleName)
	if status, _ := call(client, rawRef); status != 503 {
		t.Fatal("reader ACL drift accepted")
	}
	sqlExec("REVOKE INSERT ON " + schema + ".evidence_publications FROM " + reader.pin.RoleName)
	if status, _ := call(client, rawRef); status != 200 {
		t.Fatal("restored reader denied")
	}
	sqlExec("GRANT SELECT ON " + schema + ".evidence_publications TO " + reader.pin.RoleName + " WITH GRANT OPTION")
	if status, _ := call(client, rawRef); status != 503 {
		t.Fatal("reader delegated ACL accepted")
	}
	sqlExec("REVOKE GRANT OPTION FOR SELECT ON " + schema + ".evidence_publications FROM " + reader.pin.RoleName)
	if status, _ := call(client, rawRef); status != 200 {
		t.Fatal("restored nondelegable reader denied")
	}
	stopRead()
	// New independent reader process recovers the exact committed proof from PG.
	stopRead = sourceStartProcess(t, bin, filepath.Join(dir, "reader-two.log"), "-trusted-source-config", readerPath, "-port", fmt.Sprint(readerPort))
	defer stopRead()
	sourceWait(t, func() bool { status, _ := call(client, rawRef); return status == 200 })
	if status, again := call(client, rawRef); status != 200 || !bytes.Equal(proof, again) {
		t.Fatal("source restart changed proof")
	}
	revDB, err := sql.Open("pgx", revoker.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer revDB.Close()
	revReg, err := evidenceauthority.New(revDB, schema, scope, pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := revReg.Revoke(ctx, ref, "SOURCE_REVOKED"); err != nil {
		t.Fatal(err)
	}
	if status, _ := call(client, rawRef); status != 403 {
		t.Fatal("revoked evidence disclosed")
	}
	process(secondPath, false)
	if queries() != after {
		t.Fatal("source revocation allowed fresh collection")
	}
	// A real source outage must leave only a reservation, never a signed
	// UNKNOWN reference or a second registry row.
	stopProm()
	failed := c
	failedSLI := *c.SLI
	failedSLI.Reference = "actual-sli-outage"
	failedSLI.ReferenceOut = filepath.Join(dir, "outage-ref.json")
	failed.SLI = &failedSLI
	failedPath := filepath.Join(dir, "outage.json")
	sourceJSON(t, failedPath, failed)
	process(failedPath, false)
	if _, err := os.Stat(failedSLI.ReferenceOut); !os.IsNotExist(err) {
		t.Fatal("actual source outage produced a reference")
	}
	if _, err := os.Stat(failedSLI.ReferenceOut + ".attempt"); err != nil {
		t.Fatal("actual source outage did not retain reservation")
	}
	var count, revCount int
	if err := admin.QueryRow("SELECT (SELECT count(*) FROM "+schema+".evidence_publications),(SELECT count(*) FROM "+schema+".evidence_revocations)").Scan(&count, &revCount); err != nil || count != 1 || revCount != 1 {
		t.Fatal("immutable publication/revocation counts differ")
	}
	t.Logf("ACTUAL_SLI_SOURCE_REGISTRY_PASS run=%s status=UNHEALTHY samples=15 queries=3 source_bytes=verified publish=1 revocation=1 replay=0 acl_drift=denied delegation=denied outage=no-publication mTLS=real restart=exact scope=isolated-fixture", ref.RunID)
}
