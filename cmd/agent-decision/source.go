package main

// Explicit isolated source-owner process. It reuses the existing signed
// evidence contract, source registry and SRE Agent's real SLI collector.
// It is not Run admission, a model tool permission, approval, or a Permit.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/avaargsh/agent-decision/internal/decision"
	"github.com/avaargsh/agent-decision/internal/evidenceauthority"
	"github.com/jackc/pgx/v5/stdlib"
)

type localSourceConfig struct {
	Schema string                         `json:"schema"`
	DSN    string                         `json:"dsn"`
	Login  decision.PostgresLoginIdentity `json:"login"`
	Scope  decision.EvidenceSourceScope   `json:"scope"`
	Key    ed25519.PublicKey              `json:"public_key"`
	Read   *sourceReadConfig              `json:"read,omitempty"`
	SLI    *sourceSLIConfig               `json:"collect_sli,omitempty"`
}

type sourceReadConfig struct {
	Peer       string `json:"peer"`
	ServerCert string `json:"server_cert"`
	ServerKey  string `json:"server_key"`
	ClientCA   string `json:"client_ca"`
}

type sourceSLIConfig struct {
	Binary       string  `json:"binary"`
	BinarySHA256 string  `json:"binary_sha256"`
	SigningKey   string  `json:"signing_key"`
	Reference    string  `json:"reference"`
	ReferenceOut string  `json:"reference_out"`
	Prometheus   string  `json:"prometheus"`
	LatencyQuery string  `json:"latency_query"`
	TrafficQuery string  `json:"traffic_query"`
	AgeQuery     string  `json:"age_query"`
	MaxLatency   float64 `json:"max_latency_seconds"`
	MinTraffic   float64 `json:"min_traffic_rps"`
	MaxAge       float64 `json:"max_sample_age_seconds"`
	WindowSecs   int     `json:"window_seconds"`
	StepSecs     int     `json:"step_seconds"`
}

var errSourceConfig = errors.New("invalid or unavailable isolated source configuration")
var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var sourceRef = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
var sourceRun = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func strictSourceJSON(raw []byte, out any) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(out) == nil && d.Decode(new(any)) == io.EOF
}
func isolatedSourceScope(s decision.EvidenceSourceScope) bool {
	return sourceRef.MatchString(s.TenantID) && sourceRef.MatchString(s.AgentID) && sourceRun.MatchString(s.RunID) &&
		sourceRef.MatchString(s.Service) && sourceRef.MatchString(s.SourceID) && s.ResourceRef == "service:"+s.Service &&
		s.Source == "sre-agent-prometheus-sli" && s.SourceVersion == "1.0.0" && s.SchemaVersion == "1.0.0" &&
		s.EvidenceType == "metrics" && s.MaxAge > 0 && s.MaxAge <= 10*time.Minute &&
		s.MaxLifetime > 0 && s.MaxLifetime <= 5*time.Minute
}
func readSourceConfig(path string) (localSourceConfig, error) {
	var c localSourceConfig
	raw, err := readLocalFile(path, true, 128<<10)
	if err != nil || !strictSourceJSON(raw, &c) || !safeSchema.MatchString(c.Schema) ||
		!strings.HasPrefix(c.Schema, "source_") || !strings.HasPrefix(c.Login.Database, "decision_source_") ||
		c.Login.RoleOID == 0 || !strings.HasPrefix(c.Login.RoleName, "source_") ||
		len(c.Key) != ed25519.PublicKeySize || !isolatedSourceScope(c.Scope) || (c.Read == nil) == (c.SLI == nil) {
		return localSourceConfig{}, errSourceConfig
	}
	return c, nil
}

// Check a dedicated provisioned source LOGIN instead of assuming that a DSN
// name or a read-only transaction proves least privilege. This is a local
// point-in-time preflight, not a production catalog/cluster attestation.
func checkSourceRole(ctx context.Context, db *sql.DB, c localSourceConfig) error {
	var database, session, current string
	var oid uint32
	var elevated, member, schemaCreate, schemaUsage, roleOwner, dbCreate, schemaGrant bool
	err := db.QueryRowContext(ctx, `SELECT current_database(), session_user, current_user, r.oid,
		r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls OR NOT r.rolcanlogin,
		EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid),
		pg_catalog.has_schema_privilege(r.oid,$1,'CREATE'),pg_catalog.has_schema_privilege(r.oid,$1,'USAGE'),
		(SELECT n.nspowner=r.oid FROM pg_catalog.pg_namespace n WHERE n.nspname=$1) OR
		(SELECT d.datdba=r.oid FROM pg_catalog.pg_database d WHERE d.datname=current_database()),
		pg_catalog.has_database_privilege(r.oid,current_database(),'CREATE'),
		pg_catalog.has_schema_privilege(r.oid,$1,'USAGE WITH GRANT OPTION')
		FROM pg_catalog.pg_roles r WHERE r.rolname=current_user`, c.Schema).Scan(&database, &session, &current, &oid, &elevated, &member, &schemaCreate, &schemaUsage, &roleOwner, &dbCreate, &schemaGrant)
	if err != nil || database != c.Login.Database || session != c.Login.RoleName || current != session ||
		oid != c.Login.RoleOID || elevated || member || schemaCreate || !schemaUsage || roleOwner || dbCreate || schemaGrant {
		return errSourceConfig
	}
	for _, relation := range []string{"evidence_publications", "evidence_revocations"} {
		var sel, ins, mutate, owner, delegation bool
		err := db.QueryRowContext(ctx, `SELECT pg_catalog.has_table_privilege(current_user,c.oid,'SELECT'),
			pg_catalog.has_table_privilege(current_user,c.oid,'INSERT') OR pg_catalog.has_any_column_privilege(current_user,c.oid,'INSERT'),
			pg_catalog.has_table_privilege(current_user,c.oid,'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
			pg_catalog.has_any_column_privilege(current_user,c.oid,'UPDATE,REFERENCES'),c.relowner=$3,
			pg_catalog.has_table_privilege(current_user,c.oid,'SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION') OR
			pg_catalog.has_any_column_privilege(current_user,c.oid,'SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')
			FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
			WHERE n.nspname=$1 AND c.relname=$2 AND c.relkind='r'`, c.Schema, relation, oid).Scan(&sel, &ins, &mutate, &owner, &delegation)
		if err != nil || !sel || mutate || owner || delegation || ins != (c.SLI != nil && relation == "evidence_publications") {
			return errSourceConfig
		}
	}
	return nil
}

func localPrometheus(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "http" && localAddress(u.Host) && u.User == nil && u.Path == "" &&
		u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == "" && u.String() == s
}
func validateSLI(c sourceSLIConfig, scope decision.EvidenceSourceScope) bool {
	finite := func(n float64) bool { return n > 0 && !math.IsNaN(n) && !math.IsInf(n, 0) }
	if !filepath.IsAbs(c.Binary) || !filepath.IsAbs(c.SigningKey) || !filepath.IsAbs(c.ReferenceOut) ||
		!hexDigest.MatchString(c.BinarySHA256) || !sourceRef.MatchString(c.Reference) || !localPrometheus(c.Prometheus) ||
		c.StepSecs < 1 || c.StepSecs > 60 || c.WindowSecs < 2*c.StepSecs || c.WindowSecs > 120 || c.WindowSecs%c.StepSecs != 0 ||
		time.Duration(c.WindowSecs)*time.Second >= scope.MaxAge || !finite(c.MaxLatency) || !finite(c.MinTraffic) || !finite(c.MaxAge) || c.MaxAge > 120 {
		return false
	}
	seen := map[string]bool{}
	for _, q := range []string{c.LatencyQuery, c.TrafficQuery, c.AgeQuery} {
		if strings.TrimSpace(q) != q || q == "" || len(q) > 512 || seen[q] {
			return false
		}
		seen[q] = true
	}
	return true
}

const maxSLIBytes = 256 << 10

type sliReport struct {
	Status   string    `json:"status"`
	Reason   string    `json:"reason"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Step     int       `json:"step_seconds"`
	Latency  float64   `json:"max_latency_seconds"`
	Traffic  float64   `json:"min_traffic_per_second"`
	Age      float64   `json:"max_sample_age_seconds"`
	Evidence []struct {
		Query   string `json:"query"`
		SHA256  string `json:"response_sha256"`
		Raw     []byte `json:"raw_response_base64"`
		Series  int    `json:"series"`
		Samples int    `json:"samples"`
	} `json:"evidence"`
}

// Validate the existing collector's output and bind its actual observation
// window, exact query set, thresholds and raw source digests before signing.
// The trusted pinned collector owns the SLI calculation; no second evaluator.
func verifySLIReport(raw []byte, c sourceSLIConfig, exit int, now time.Time) (sliReport, error) {
	var r sliReport
	if len(raw) == 0 || len(raw) > maxSLIBytes || !strictSourceJSON(raw, &r) ||
		(exit != 0 && exit != 4) || (exit == 0 && r.Status != "HEALTHY") || (exit == 4 && r.Status != "UNHEALTHY") ||
		r.Reason == "" || r.Start.IsZero() || r.End.After(now) || now.Sub(r.End) > 30*time.Second ||
		r.End.Sub(r.Start) != time.Duration(c.WindowSecs)*time.Second || r.Step != c.StepSecs ||
		r.Latency != c.MaxLatency || r.Traffic != c.MinTraffic || r.Age != c.MaxAge || len(r.Evidence) != 3 {
		return sliReport{}, errSourceConfig
	}
	for i, q := range []string{c.LatencyQuery, c.TrafficQuery, c.AgeQuery} {
		e := r.Evidence[i]
		h := sha256.Sum256(e.Raw)
		if e.Query != q || len(e.Raw) == 0 || e.SHA256 != hex.EncodeToString(h[:]) || e.Series < 1 || e.Series > 16 ||
			e.Samples != (c.WindowSecs/c.StepSecs+1)*e.Series {
			return sliReport{}, errSourceConfig
		}
	}
	return r, nil
}

type boundedSourceOutput struct{ buffer bytes.Buffer }

func (b *boundedSourceOutput) Write(p []byte) (int, error) {
	if b.buffer.Len()+len(p) > maxSLIBytes {
		return 0, errSourceConfig
	}
	return b.buffer.Write(p)
}

// Open and pin the actual executable inode on an isolated Linux host.
// Execute through the inherited fd so a path replacement after hashing
// cannot change the collector selected for this attempt.
func openSourceBinary(c sourceSLIConfig) (*os.File, error) {
	before, err := os.Lstat(c.Binary)
	if err != nil || !before.Mode().IsRegular() {
		return nil, errSourceConfig
	}
	f, err := os.Open(c.Binary)
	if err != nil {
		return nil, errSourceConfig
	}
	fail := func() (*os.File, error) { _ = f.Close(); return nil, errSourceConfig }
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 ||
		info.Mode().Perm()&0022 != 0 || info.Size() <= 0 || info.Size() > 128<<20 {
		return fail()
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, (128<<20)+1))
	if err != nil || n != info.Size() || hex.EncodeToString(hash.Sum(nil)) != c.BinarySHA256 {
		return fail()
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return fail()
	}
	return f, nil
}

func writeSourceFile(path string, bytes []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errSourceConfig
	}
	n, err := f.Write(bytes)
	if err == nil && n != len(bytes) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return errSourceConfig
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return errSourceConfig
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return errSourceConfig
	}
	return nil
}
func privateSourceOut(path string) bool {
	parent := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(parent)
	info, statErr := os.Stat(parent)
	_, outErr := os.Lstat(path)
	return err == nil && resolved == parent && statErr == nil && info.IsDir() && info.Mode().Perm() == 0700 && os.IsNotExist(outErr)
}

func collectSLI(ctx context.Context, cfg localSourceConfig, reg *evidenceauthority.Registry, postflight func(context.Context) error, out io.Writer) error {
	c := *cfg.SLI
	if !validateSLI(c, cfg.Scope) || !privateSourceOut(c.ReferenceOut) {
		return fmt.Errorf("%w: collector configuration, binary pin or private output rejected", errSourceConfig)
	}
	binary, err := openSourceBinary(c)
	if err != nil {
		return fmt.Errorf("%w: collector executable pin rejected", errSourceConfig)
	}
	defer binary.Close()
	key, err := readLocalFile(c.SigningKey, true, ed25519.PrivateKeySize)
	if err != nil || len(key) != ed25519.PrivateKeySize || !bytes.Equal(key, ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])) ||
		!bytes.Equal(ed25519.PrivateKey(key).Public().(ed25519.PublicKey), cfg.Key) {
		return fmt.Errorf("%w: source signing key rejected", errSourceConfig)
	}
	// Existing published/revoked refs cannot trigger another network read.
	existsCtx, cancelExists := context.WithTimeout(ctx, 5*time.Second)
	exists, err := reg.ReferenceExists(existsCtx, c.Reference)
	cancelExists()
	if err != nil || exists {
		return fmt.Errorf("%w: source reference unavailable or already exists", errSourceConfig)
	}
	// Persist a one-shot reservation before any source request. An unknown
	// outcome is never permission to collect again using the same output.
	if writeSourceFile(c.ReferenceOut+".attempt", []byte("isolated SLI source attempt reserved\n")) != nil {
		return fmt.Errorf("%w: source attempt reservation failed", errSourceConfig)
	}
	observeCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(observeCtx, "/proc/self/fd/3", "verify-sli",
		"--prometheus", c.Prometheus, "--latency-query", c.LatencyQuery, "--traffic-query", c.TrafficQuery, "--age-query", c.AgeQuery,
		"--max-latency-seconds", strconv.FormatFloat(c.MaxLatency, 'g', -1, 64), "--min-traffic-rps", strconv.FormatFloat(c.MinTraffic, 'g', -1, 64),
		"--max-sample-age-seconds", strconv.FormatFloat(c.MaxAge, 'g', -1, 64), "--window", fmt.Sprintf("%ds", c.WindowSecs),
		"--step", fmt.Sprintf("%ds", c.StepSecs), "--timeout", "15s", "--out", "-")
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	cmd.ExtraFiles = []*os.File{binary}
	var output boundedSourceOutput
	cmd.Stdout, cmd.Stderr = &output, io.Discard
	err = cmd.Run()
	exit := 0
	if err != nil {
		var code *exec.ExitError
		if !errors.As(err, &code) || code.ExitCode() != 4 {
			return fmt.Errorf("%w: collector did not complete a bounded SLI observation", errSourceConfig)
		}
		exit = code.ExitCode()
	}
	now := time.Now().UTC()
	r, err := verifySLIReport(output.buffer.Bytes(), c, exit, now)
	if err != nil || ctx.Err() != nil {
		return fmt.Errorf("%w: collector receipt not verified", errSourceConfig)
	}
	// Recheck the source-owner LOGIN after network observation. It is a
	// separate current read, not a cross-system atomic authorization fence.
	checkCtx, cancelCheck := context.WithTimeout(ctx, 5*time.Second)
	err = postflight(checkCtx)
	cancelCheck()
	if err != nil {
		return fmt.Errorf("%w: source LOGIN/ACL postflight failed", errSourceConfig)
	}
	ref, proof, err := decision.PublishEvidence(cfg.Scope, decision.EvidenceObservation{
		Ref: c.Reference, ObservedFrom: r.Start, ObservedTo: r.End, ObservedAt: r.End, CollectedAt: now, ExpiresAt: now.Add(cfg.Scope.MaxLifetime),
	}, output.buffer.Bytes(), ed25519.PrivateKey(key), now)
	if err != nil {
		return fmt.Errorf("%w: source proof rejected", errSourceConfig)
	}
	raw, err := json.Marshal(ref)
	// Save the exact selector before publication so a lost process/DB ACK
	// can be reconciled against the independent reader without re-reading.
	if err != nil || writeSourceFile(c.ReferenceOut, raw) != nil {
		return fmt.Errorf("%w: source reference persistence failed", errSourceConfig)
	}
	persistCtx, cancelPersist := context.WithTimeout(ctx, 10*time.Second)
	defer cancelPersist()
	if reg.Publish(persistCtx, ref, proof, now) != nil {
		return fmt.Errorf("%w: source publication uncertain", errSourceConfig)
	}
	current, err := reg.ReadCurrent(persistCtx, ref, time.Now().UTC())
	if err != nil || !bytes.Equal(current, proof) {
		return fmt.Errorf("%w: source publication readback unavailable", errSourceConfig)
	}
	_, err = fmt.Fprintln(out, string(raw))
	return err
}

func runTrustedSource(ctx context.Context, path string, port int, out io.Writer) error {
	c, err := readSourceConfig(path)
	if err != nil {
		return err
	}
	conn, err := localDBConfig(c.DSN, c.Schema, c.Login, c.Read != nil)
	if err != nil {
		return fmt.Errorf("%w: database connection configuration rejected", errSourceConfig)
	}
	db := stdlib.OpenDB(*conn)
	db.SetMaxOpenConns(2)
	defer db.Close()
	preflight, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if checkSourceRole(preflight, db, c) != nil {
		return fmt.Errorf("%w: source LOGIN/ACL check failed", errSourceConfig)
	}
	reg, err := evidenceauthority.New(db, c.Schema, c.Scope, c.Key)
	if err != nil {
		return fmt.Errorf("%w: source registry configuration rejected", errSourceConfig)
	}
	if c.SLI != nil {
		return collectSLI(ctx, c, reg, func(ctx context.Context) error { return checkSourceRole(ctx, db, c) }, out)
	}
	ca, err := certRoots(c.Read.ClientCA)
	if err != nil {
		return fmt.Errorf("%w: reader CA rejected", errSourceConfig)
	}
	pair, err := certPair(c.Read.ServerCert, c.Read.ServerKey)
	if err != nil {
		return fmt.Errorf("%w: reader TLS keypair rejected", errSourceConfig)
	}
	handler, err := evidenceauthority.NewAttestedReadHandler(reg, c.Read.Peer, func(ctx context.Context) error {
		return checkSourceRole(ctx, db, c)
	})
	if err != nil {
		return fmt.Errorf("%w: reader peer rejected", errSourceConfig)
	}
	server := &http.Server{
		Handler:           handler,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca, Certificates: []tls.Certificate{pair}},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192,
	}
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return fmt.Errorf("%w: reader listener unavailable", errSourceConfig)
	}
	defer listener.Close()
	fmt.Fprintf(out, "trusted local source reader ready on %s\n", listener.Addr())
	served := make(chan error, 1)
	go func() { served <- server.ServeTLS(listener, "", "") }()
	select {
	case err = <-served:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("%w: reader server failed", errSourceConfig)
	case <-ctx.Done():
		drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if server.Shutdown(drain) != nil {
			_ = server.Close()
			return fmt.Errorf("%w: reader shutdown failed", errSourceConfig)
		}
		return nil
	}
}
