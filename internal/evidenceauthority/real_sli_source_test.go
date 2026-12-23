package evidenceauthority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-decision/internal/decision"
)

// Use the actual independent source binary for the metrics evidence of the
// existing recovered ACP/Runtime Run. Logs and change retain their original
// real isolated HTTP fixture source. Collection predates Decision; this is
// evidence provenance, not Guard tool execution, approval or a Permit.
func runActualSLISource(t *testing.T, ctx context.Context, workload string, scope decision.EvidenceSourceScope,
	pubDSN, readDSN string, pubDB, readDB *sql.DB, schema string, pub ed25519.PublicKey, key ed25519.PrivateKey,
	serverCert tls.Certificate, clientCA []byte, roots *x509.CertPool, clientCert tls.Certificate) (decision.EvidenceRef, string, string, func()) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, raw []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	config := func(name string, value map[string]any) string {
		t.Helper()
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return write(name, b)
	}
	identity := func(db *sql.DB) decision.PostgresLoginIdentity {
		t.Helper()
		var p decision.PostgresLoginIdentity
		if err := db.QueryRowContext(ctx, "SELECT current_database(),session_user,oid FROM pg_catalog.pg_roles WHERE rolname=session_user").Scan(&p.Database, &p.RoleName, &p.RoleOID); err != nil {
			t.Fatal(err)
		}
		return p
	}
	freePort := func() int {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		return port
	}
	start := func(bin, name string, args ...string) func() {
		t.Helper()
		log, err := os.OpenFile(filepath.Join(dir, name+".log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = []string{"LANG=C", "LC_ALL=C", "GOMAXPROCS=2"}
		cmd.Stdout, cmd.Stderr = log, log
		if err := cmd.Start(); err != nil {
			log.Close()
			t.Fatal(err)
		}
		_ = log.Close()
		stopped := false
		stop := func() {
			if !stopped {
				stopped = true
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		}
		t.Cleanup(stop)
		return stop
	}
	wait := func(check func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); {
			if check() {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatal("live source context ended")
			case <-time.After(200 * time.Millisecond):
			}
		}
		t.Fatal("actual source readiness not established")
	}
	// Real fixture traffic continuously exercises the same isolated checkout
	// service; the metrics path reports actual observed latency and counter.
	loadCtx, stopLoad := context.WithCancel(ctx)

	loadDone := make(chan struct{})
	go func() {
		defer close(loadDone)
		h := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
		for loadCtx.Err() == nil {
			req, e := http.NewRequestWithContext(loadCtx, http.MethodGet, workload+"/checkout", nil)
			if e == nil {
				if res, e := h.Do(req); e == nil {
					_ = res.Body.Close()
				}
			}
			select {
			case <-loadCtx.Done():
				return
			case <-time.After(200 * time.Millisecond):
			}
		}
	}()
	t.Cleanup(func() { stopLoad(); <-loadDone })
	promPort := freePort()
	prom := fmt.Sprintf("http://127.0.0.1:%d", promPort)
	queryLog := filepath.Join(dir, "query.jsonl")
	promFile := write("prom.yml", []byte(fmt.Sprintf("global:\n  scrape_interval: 1s\n  query_log_file: %s\nscrape_configs:\n- job_name: checkout\n  metrics_path: /sli-metrics\n  static_configs:\n  - targets: ['%s']\n", queryLog, strings.TrimPrefix(workload, "http://"))))
	stopProm := start(os.Getenv("DECISION_LIVE_SLI_PROM_BIN"), "prom", "--config.file="+promFile, "--storage.tsdb.path="+filepath.Join(dir, "tsdb"), "--web.listen-address="+strings.TrimPrefix(prom, "http://"))

	h := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
	wait(func() bool {
		response, err := h.Get(prom + "/api/v1/query?query=" + url.QueryEscape("checkout_request_latency_seconds"))
		if err != nil {
			return false
		}
		defer response.Body.Close()
		var r struct {
			Data struct {
				Result []json.RawMessage `json:"result"`
			} `json:"data"`
		}
		return response.StatusCode == 200 && json.NewDecoder(response.Body).Decode(&r) == nil && len(r.Data.Result) == 1
	})
	// Full observation window plus traffic rate history, not just HTTP ready.
	time.Sleep(10 * time.Second)
	before, err := os.ReadFile(queryLog)
	if err != nil {
		t.Fatal(err)
	}
	sreBin := os.Getenv("DECISION_LIVE_SLI_SRE_BIN")
	bin, err := os.ReadFile(sreBin)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(bin)
	refPath := filepath.Join(dir, "ref.json")
	common := func(dsn string, db *sql.DB) map[string]any {
		return map[string]any{"schema": schema, "dsn": dsn, "login": identity(db), "scope": scope, "public_key": pub}
	}
	publisher := common(pubDSN, pubDB)
	publisher["collect_sli"] = map[string]any{"binary": sreBin, "binary_sha256": hex.EncodeToString(hash[:]), "signing_key": write("source.key", key), "reference": "actual-metrics", "reference_out": refPath, "prometheus": prom,
		"latency_query": "max(checkout_request_latency_seconds)", "traffic_query": "sum(rate(checkout_requests_total[5s]))", "age_query": "max(time()-timestamp(checkout_request_latency_seconds))",
		"max_latency_seconds": 0.05, "min_traffic_rps": 0.1, "max_sample_age_seconds": 10, "window_seconds": 4, "step_seconds": 1}
	binary := os.Getenv("DECISION_TRUSTED_TURN_BIN")
	cmd := exec.CommandContext(ctx, binary, "-trusted-source-config", config("publish.json", publisher))
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "GOMAXPROCS=2"}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("actual SLI publisher failed: %s", output)
	}
	rawRef, err := os.ReadFile(refPath)
	if err != nil {
		t.Fatal(err)
	}
	var ref decision.EvidenceRef
	if json.Unmarshal(rawRef, &ref) != nil || ref.RunID != scope.RunID || ref.Ref != "actual-metrics" {
		t.Fatal("missing exact actual SLI reference")
	}
	after, err := os.ReadFile(queryLog)
	if err != nil || bytes.Count(after, []byte("\n"))-bytes.Count(before, []byte("\n")) != 3 {
		t.Fatal("actual SLI publisher did not read three metric queries")
	}
	// Stop source workload read and Prometheus after immutable source commit.
	// The independent reader only accesses the PostgreSQL registry.
	if os.Getenv("GUARD_EXTERNAL_METRICS_EFFECT") != "1" {
		stopLoad()
		stopProm()
	}
	var chain []byte
	for _, der := range serverCert.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	serverKey, err := x509.MarshalPKCS8PrivateKey(serverCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	reader := common(readDSN, readDB)
	reader["read"] = map[string]any{"peer": "spiffe://example.org/decision", "server_cert": write("reader.pem", chain), "server_key": write("reader.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serverKey})), "client_ca": write("reader-ca.pem", clientCA)}
	port := freePort()
	origin := fmt.Sprintf("https://127.0.0.1:%d", port)
	start(binary, "reader", "-trusted-source-config", config("reader.json", reader), "-port", fmt.Sprint(port))
	readClient := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}}}
	var proof []byte
	wait(func() bool {
		res, err := readClient.Post(origin+ReadPath, "application/json", bytes.NewReader(rawRef))
		if err != nil {
			return false
		}
		defer res.Body.Close()
		proof, err = io.ReadAll(io.LimitReader(res.Body, 512<<10))
		return err == nil && res.StatusCode == 200
	})
	if decision.VerifyEvidencePublication(proof, pub, scope, ref, time.Now().UTC()) != nil {
		t.Fatal("actual SLI source proof could not be verified")
	}
	var envelope struct {
		Payload []byte `json:"payload"`
	}
	var content struct {
		Content []byte `json:"content"`
	}
	var assessment struct {
		Status   string            `json:"status"`
		Evidence []json.RawMessage `json:"evidence"`
	}
	if json.Unmarshal(proof, &envelope) != nil || json.Unmarshal(envelope.Payload, &content) != nil || json.Unmarshal(content.Content, &assessment) != nil || assessment.Status != "UNHEALTHY" || len(assessment.Evidence) != 3 {
		t.Fatal("actual isolated workload SLI did not report the known latency fault")
	}
	t.Logf("SAME_RUN_ACTUAL_SLI_SOURCE_PASS run=%s metrics=3 status=UNHEALTHY registry=independent_process", scope.RunID)
	checkRead := func() {
		t.Helper()
		final, err := os.ReadFile(queryLog)
		if err != nil || !bytes.HasPrefix(final, after) || bytes.Count(final[len(after):], []byte("\n")) != 1 ||
			!bytes.Contains(final[len(after):], []byte("max(checkout_request_latency_seconds)")) {
			t.Fatal("expected exactly one new fixed Prometheus query after Permit")
		}
		t.Logf("SAME_RUN_ACTUAL_POST_PERMIT_QUERY_PASS run=%s post_permit_queries=1", scope.RunID)
	}
	return ref, origin, prom, checkRead
}
