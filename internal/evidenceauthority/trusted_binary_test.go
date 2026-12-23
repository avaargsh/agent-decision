package evidenceauthority

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/avaargsh/agent-decision/internal/decision"
)

// Run the actual operator command with independently provisioned local pins.
// Only the fixture owns the migration/admin session and source signing keys.
func runTrustedDecisionBinary(t *testing.T, ctx context.Context, binary, schema string, cfg decision.LiveAuthorityConfig, appDSN, attDSN string, app, att, dispatcher *sql.DB, roots, clientCA []byte, outbound, inbound, probe, guardServer, guardProbe tls.Certificate) (string, string, func()) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, data, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	keypair := func(name string, c tls.Certificate) (string, string) {
		t.Helper()
		var chain []byte
		for _, der := range c.Certificate {
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
		der, e := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
		if e != nil {
			t.Fatal(e)
		}
		return write(name+".pem", chain), write(name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	identity := func(db *sql.DB) decision.PostgresLoginIdentity {
		t.Helper()
		var p decision.PostgresLoginIdentity
		if e := db.QueryRowContext(ctx, "SELECT current_database(), session_user, oid FROM pg_catalog.pg_roles WHERE rolname=session_user").Scan(&p.Database, &p.RoleName, &p.RoleOID); e != nil {
			t.Fatal(e)
		}
		return p
	}
	outCert, outKey := keypair("out", outbound)
	inCert, inKey := keypair("in", inbound)
	guardCert, guardKey := keypair("guard", guardServer)
	guardListen, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	guardAddr := guardListen.Addr().String()
	guardPort := guardListen.Addr().(*net.TCPAddr).Port
	defer guardListen.Close()
	wire, e := json.Marshal(map[string]any{"tenant_id": cfg.TenantID, "schema": schema, "app_dsn": appDSN, "attestor_dsn": attDSN, "app_login": identity(app), "attestor_login": identity(att), "dispatcher_login": identity(dispatcher), "runtime": cfg.Runtime, "acp": cfg.ACP, "acp_key": cfg.ACPKey, "evidence": cfg.Evidence, "outbound_ca": write("server-roots.pem", roots), "outbound_cert": outCert, "outbound_key": outKey, "server_cert": inCert, "server_key": inKey, "client_ca": write("client-ca.pem", clientCA), "runtime_peer": "spiffe://example.org/runtime-worker", "guard": map[string]any{"port": guardPort, "peer": "spiffe://example.org/ns/guard/sa/engageguard", "server_cert": guardCert, "server_key": guardKey, "client_ca": write("guard-client-ca.pem", clientCA)}})
	if e != nil {
		t.Fatal(e)
	}
	path := write("config.json", wire)
	// Allocate a disposable port; the actual listener must still bind it and
	// demonstrate a successful real mTLS handshake before requests are sent.
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.Addr().String()
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	_ = guardListen.Close()
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM(clientCA) {
		t.Fatal("invalid fixture CA")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca, Certificates: []tls.Certificate{probe}}
	guardTLS := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca, Certificates: []tls.Certificate{guardProbe}}
	var cmd *exec.Cmd
	var log bytes.Buffer
	stop := func() error {
		if cmd == nil {
			return nil
		}
		_ = cmd.Process.Signal(os.Interrupt)
		err := cmd.Wait()
		cmd = nil
		return err
	}
	t.Cleanup(func() {
		_ = stop()
		if t.Failed() {
			t.Logf("trusted Decision command: %s", log.String())
		}
	})
	startProcess := func() int {
		t.Helper()
		cmd = exec.CommandContext(ctx, binary, "-port", fmt.Sprint(port), "-trusted-turn-config", path)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
		cmd.Stdout, cmd.Stderr = &log, &log
		if e := cmd.Start(); e != nil {
			t.Fatal(e)
		}
		deadline := time.Now().Add(25 * time.Second)
		for time.Now().Before(deadline) {
			c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr, tlsCfg)
			if e == nil {
				_ = c.Close()
				g, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", guardAddr, guardTLS)
				if err == nil {
					_ = g.Close()
					t.Log("TRUSTED_DECISION_PROCESS_MTLS_READY")
					return cmd.Process.Pid
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("actual trusted Decision process did not return mTLS handshake")
		return 0
	}
	pid := startProcess()
	restart := func() {
		t.Helper()
		if e := stop(); e != nil {
			t.Fatal("trusted Decision process failed to stop")
		}
		if startProcess() == pid {
			t.Fatal("trusted Decision process was not restarted")
		}
		t.Log("TRUSTED_DECISION_PROCESS_RESTART_PASS")
	}
	return "https://" + addr, "https://" + guardAddr, restart
}
