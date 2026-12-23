package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/avaargsh/agent-decision/internal/decision"
)

func TestTrustedLocalBoundary(t *testing.T) {
	pin := decision.PostgresLoginIdentity{Database: "decision_dev", RoleName: "application", RoleOID: 101}
	good := "postgres://application:fixture@127.0.0.1:5432/decision_dev?sslmode=disable"
	for _, tc := range []struct {
		raw   string
		valid bool
	}{
		{good, true}, {strings.Replace(good, "127.0.0.1", "localhost", 1), false}, {strings.Replace(good, "127.0.0.1", "10.0.0.1", 1), false}, {strings.Replace(good, "5432", "05432", 1), false}, {strings.Replace(good, "application:", "owner:", 1), false}, {strings.Replace(good, "decision_dev", "postgres", 1), false}, {good + "&search_path=public", false}, {good + "&sslmode=disable", false}, {strings.Replace(good, "sslmode=disable", "sslmode=prefer", 1), false},
	} {
		c, e := localDBConfig(tc.raw, "decision_test", pin, true)
		if (e == nil) != tc.valid {
			t.Fatal("unexpected connection acceptance")
		}
		if tc.valid && (c.RuntimeParams["search_path"] != "decision_test, pg_catalog, pg_temp" || c.RuntimeParams["default_transaction_read_only"] != "on") {
			t.Fatal("unsafe read-only connection settings")
		}
	}
	for _, raw := range []string{"http://127.0.0.1:443", "https://localhost:443", "https://127.0.0.1:0443", "https://127.0.0.1:443/", "https://127.0.0.1:443?target=x", "https://user@127.0.0.1:443", "https://127.0.0.1:443#path"} {
		if localHTTPSOrigin(raw) {
			t.Fatal("untrusted authority origin accepted")
		}
	}
	if !localHTTPSOrigin("https://127.0.0.1:443") {
		t.Fatal("local authority refused")
	}
}
func TestPrivateConfigurationFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	// The process may be launched with umask 077; make the denial case exact.
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readLocalFile(p, true, 32); err == nil {
		t.Fatal("world-readable secret configuration accepted")
	}
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readLocalFile(p, true, 32); err != nil {
		t.Fatal(err)
	}
	if _, err := readTrustedConfig(p); err == nil {
		t.Fatal("incomplete configuration accepted")
	}
	link := p + ".link"
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readLocalFile(link, true, 32); err == nil {
		t.Fatal("symlink secret accepted")
	}
	if _, err := readLocalFile(p, true, 1); err == nil {
		t.Fatal("oversized input accepted")
	}
}
