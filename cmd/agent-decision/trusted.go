package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/avaargsh/agent-decision/internal/api"
	"github.com/avaargsh/agent-decision/internal/decision"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Explicit, single-tenant local development composition. This uses the existing
// trusted turn API and storage/authority contracts; it never provisions DDL,
// credentials, grants, authorities, or evidence. No protected action is executed.
type trustedTurnConfig struct {
	TenantID        string                          `json:"tenant_id"`
	Schema          string                          `json:"schema"`
	AppDSN          string                          `json:"app_dsn"`
	AttestorDSN     string                          `json:"attestor_dsn"`
	AppLogin        decision.PostgresLoginIdentity  `json:"app_login"`
	AttestorLogin   decision.PostgresLoginIdentity  `json:"attestor_login"`
	DispatcherLogin decision.PostgresLoginIdentity  `json:"dispatcher_login"`
	Runtime         decision.AuthorityEndpoint      `json:"runtime"`
	ACP             decision.AuthorityEndpoint      `json:"acp"`
	ACPKey          ed25519.PublicKey               `json:"acp_key"`
	Evidence        []decision.EvidenceAuthorityPin `json:"evidence"`
	OutboundCA      string                          `json:"outbound_ca"`
	OutboundCert    string                          `json:"outbound_cert"`
	OutboundKey     string                          `json:"outbound_key"`
	ServerCert      string                          `json:"server_cert"`
	ServerKey       string                          `json:"server_key"`
	ClientCA        string                          `json:"client_ca"`
	RuntimePeer     string                          `json:"runtime_peer"`
	Guard           *localGuardConfig               `json:"guard,omitempty"`
}

type localGuardConfig struct {
	Port       int    `json:"port"`
	Peer       string `json:"peer"`
	ServerCert string `json:"server_cert"`
	ServerKey  string `json:"server_key"`
	ClientCA   string `json:"client_ca"`
}

type trustedListeners struct {
	Turn      http.Handler
	TurnTLS   *tls.Config
	Guard     http.Handler
	GuardTLS  *tls.Config
	GuardPort int
	Close     func()
}

var errTrustedConfig = errors.New("invalid isolated trusted Decision configuration")
var safeSchema = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

func readLocalFile(path string, private bool, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit || (private && info.Mode().Perm()&0077 != 0) {
		return nil, errTrustedConfig
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errTrustedConfig
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() || (private && opened.Mode().Perm()&0077 != 0) {
		return nil, errTrustedConfig
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) == 0 || int64(len(b)) > limit {
		return nil, errTrustedConfig
	}
	return b, nil
}
func readTrustedConfig(path string) (trustedTurnConfig, error) {
	var c trustedTurnConfig
	b, err := readLocalFile(path, true, 128*1024)
	if err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF || !safeSchema.MatchString(c.Schema) {
		return trustedTurnConfig{}, errTrustedConfig
	}
	if c.AppLogin.Database != c.AttestorLogin.Database || c.AppLogin.Database != c.DispatcherLogin.Database || !strings.HasPrefix(c.AppLogin.Database, "decision_") ||
		c.AppLogin.RoleName == c.AttestorLogin.RoleName || c.AppLogin.RoleName == c.DispatcherLogin.RoleName || c.AttestorLogin.RoleName == c.DispatcherLogin.RoleName ||
		c.AppLogin.RoleOID == c.AttestorLogin.RoleOID || c.AppLogin.RoleOID == c.DispatcherLogin.RoleOID || c.AttestorLogin.RoleOID == c.DispatcherLogin.RoleOID {
		return trustedTurnConfig{}, errTrustedConfig
	}
	for _, e := range append([]decision.AuthorityEndpoint{c.Runtime, c.ACP}, evidenceEndpoints(c.Evidence)...) {
		if !localHTTPSOrigin(e.Origin) {
			return trustedTurnConfig{}, errTrustedConfig
		}
	}
	return c, nil
}
func evidenceEndpoints(pins []decision.EvidenceAuthorityPin) []decision.AuthorityEndpoint {
	out := make([]decision.AuthorityEndpoint, 0, len(pins))
	for _, p := range pins {
		out = append(out, p.Endpoint)
	}
	return out
}
func localAddress(addr string) bool {
	h, p, err := net.SplitHostPort(addr)
	n, e := strconv.Atoi(p)
	return err == nil && e == nil && h == "127.0.0.1" && n > 0 && n <= 65535 && strconv.Itoa(n) == p
}
func localHTTPSOrigin(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && localAddress(u.Host) && u.User == nil && u.Path == "" && u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == "" && u.String() == raw
}
func localDBConfig(raw, schema string, pin decision.PostgresLoginIdentity, readOnly bool) (*pgx.ConnConfig, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "postgres" || !localAddress(u.Host) || u.User == nil || u.User.Username() != pin.RoleName || u.Path != "/"+pin.Database || u.RawPath != "" || u.Opaque != "" || u.Fragment != "" {
		return nil, errTrustedConfig
	}
	pw, ok := u.User.Password()
	q, e := url.ParseQuery(u.RawQuery)
	if !ok || pw == "" || e != nil || len(q) != 1 || len(q["sslmode"]) != 1 || q.Get("sslmode") != "disable" || !safeSchema.MatchString(schema) {
		return nil, errTrustedConfig
	}
	port, _ := strconv.Atoi(u.Port())
	cfg, err := pgx.ParseConfig(raw)
	if err != nil || cfg.Host != "127.0.0.1" || int(cfg.Port) != port || cfg.Database != pin.Database || cfg.User != pin.RoleName || cfg.Password != pw || cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 {
		return nil, errTrustedConfig
	}
	cfg.ConnectTimeout = 5 * time.Second
	cfg.RuntimeParams = map[string]string{"search_path": schema + ", pg_catalog, pg_temp", "options": ""}
	if readOnly {
		cfg.RuntimeParams["default_transaction_read_only"] = "on"
	}
	return cfg, nil
}
func certRoots(path string) (*x509.CertPool, error) {
	b, e := readLocalFile(path, false, 1<<20)
	p := x509.NewCertPool()
	if e != nil || !p.AppendCertsFromPEM(b) {
		return nil, errTrustedConfig
	}
	return p, nil
}
func certPair(cert, key string) (tls.Certificate, error) {
	c, e := readLocalFile(cert, false, 1<<20)
	if e != nil {
		return tls.Certificate{}, e
	}
	k, e := readLocalFile(key, true, 1<<20)
	if e != nil {
		return tls.Certificate{}, e
	}
	p, e := tls.X509KeyPair(c, k)
	if e != nil {
		return tls.Certificate{}, errTrustedConfig
	}
	return p, nil
}

func composeTrustedTurn(ctx context.Context, c trustedTurnConfig) (trustedListeners, error) {
	fail := func() (trustedListeners, error) { return trustedListeners{}, errTrustedConfig }
	appC, e := localDBConfig(c.AppDSN, c.Schema, c.AppLogin, false)
	if e != nil {
		return fail()
	}
	attC, e := localDBConfig(c.AttestorDSN, c.Schema, c.AttestorLogin, true)
	if e != nil {
		return fail()
	}
	if appC.Host != attC.Host || appC.Port != attC.Port {
		return fail()
	}
	outboundRoots, e := certRoots(c.OutboundCA)
	if e != nil {
		return fail()
	}
	outbound, e := certPair(c.OutboundCert, c.OutboundKey)
	if e != nil {
		return fail()
	}
	inboundRoots, e := certRoots(c.ClientCA)
	if e != nil {
		return fail()
	}
	inbound, e := certPair(c.ServerCert, c.ServerKey)
	if e != nil {
		return fail()
	}
	authority, e := decision.NewLiveAuthority(decision.LiveAuthorityConfig{TenantID: c.TenantID, Runtime: c.Runtime, ACP: c.ACP, ACPKey: c.ACPKey, Evidence: c.Evidence, TLS: decision.AuthorityTLS{Roots: outboundRoots, Certificate: outbound}})
	if e != nil {
		return fail()
	}
	att := stdlib.OpenDB(*attC)
	att.SetMaxOpenConns(2)
	att.SetMaxIdleConns(2)
	attest := func(ctx context.Context) error {
		return decision.VerifyBoundInstalledCatalogInSchema(ctx, att, c.Schema, c.AttestorLogin)
	}
	if e := attest(ctx); e != nil {
		att.Close()
		return trustedListeners{}, errors.New("trusted Decision catalog attestation failed")
	}
	store, e := decision.NewTenantPoolStore(ctx, decision.TenantPoolStoreConfig{Schema: c.Schema, DispatcherLogin: c.DispatcherLogin, Tenants: []decision.TenantPostgresLogin{{TenantID: c.TenantID, Login: c.AppLogin}}, MaxOpenPerTenant: 4, MaxOpenTotal: 4}, func(_ context.Context, _ decision.PostgresLoginIdentity) (*sql.DB, error) {
		return stdlib.OpenDB(*appC), nil
	})
	if e != nil {
		att.Close()
		return trustedListeners{}, errors.New("trusted Decision application identity or permissions failed")
	}
	closeAll := func() { _ = store.Close(); _ = att.Close() }
	handler, e := api.NewTrustedTurnHandler(store, authority, c.RuntimePeer, attest)
	if e != nil {
		closeAll()
		return fail()
	}
	result := trustedListeners{Turn: handler, TurnTLS: &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: inboundRoots, Certificates: []tls.Certificate{inbound}}, Close: closeAll}
	if c.Guard != nil {
		g := c.Guard
		if g.Port <= 0 || g.Port > 65535 || g.Peer == c.RuntimePeer || g.ServerKey == c.ServerKey || g.ServerCert == c.ServerCert {
			closeAll()
			return fail()
		}
		ca, e := certRoots(g.ClientCA)
		if e != nil {
			closeAll()
			return fail()
		}
		pair, e := certPair(g.ServerCert, g.ServerKey)
		if e != nil {
			closeAll()
			return fail()
		}
		// The two listeners must have distinct certificate keys and workload pins.
		guardLeaf, guardErr := x509.ParseCertificate(pair.Certificate[0])
		turnLeaf, turnErr := x509.ParseCertificate(inbound.Certificate[0])
		if guardErr != nil || turnErr != nil || bytes.Equal(guardLeaf.RawSubjectPublicKeyInfo, turnLeaf.RawSubjectPublicKeyInfo) {
			closeAll()
			return fail()
		}
		guard, e := api.NewTrustedGuardPlanHandler(store, authority, g.Peer, c.TenantID, attest)
		if e != nil {
			closeAll()
			return fail()
		}
		result.Guard, result.GuardTLS, result.GuardPort = guard, &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca, Certificates: []tls.Certificate{pair}}, g.Port
	}
	return result, nil
}

func startTrustedTurn(ctx context.Context, path string) (trustedListeners, error) {
	startup, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c, e := readTrustedConfig(path)
	if e != nil {
		return trustedListeners{}, e
	}
	return composeTrustedTurn(startup, c)
}
