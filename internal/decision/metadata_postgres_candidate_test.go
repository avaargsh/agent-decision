package decision

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestMetadataPostgresCandidateRejectsUnboundStore(t *testing.T) {
	for _, store := range []*PostgresStore{nil, NewPostgresStore(nil), {db: new(sql.DB)}} {
		got, created, err := store.saveOrGetMetadataCandidate(context.Background(), nil, metadataResolvedCandidate{}, time.Now())
		if !errors.Is(err, ErrStoreUnavailable) || created || got != (metadataRecordCandidate{}) {
			t.Fatal("unbound store accepted metadata write")
		}
	}
}

func TestMetadataPostgresCandidateDraftTransaction(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	p := metadataPlanFixture()
	p.Arguments.DatasetURN = "urn:li:dataset:(finance.销售<&>)"
	p.Capability.InputSchemaRef = metadataInputSchemaRef
	p.Capability.OutputSchemaRef = metadataOutputSchemaRef
	digest := "sha256:" + strings.Repeat("a", 64)
	r := RuntimeMetadataAuthority{SchemaVersion: runtimeMetadataAuthoritySchema, TenantID: p.TenantID, RunID: p.RunID, RunIntentID: p.RunAttemptID, RequestDigest: digest, WorkflowID: "agent-run/v1/" + p.RunID, ExecutionID: p.RunAttemptID, AttemptID: p.RunAttemptID, TurnID: p.TurnID, InvocationID: p.TurnID, AgentID: p.AgentID, AgentReleaseID: p.AgentReleaseID, SessionID: p.SessionID, ProjectID: p.ProjectID, SubjectID: p.SubjectID, ActorID: p.SubjectID, PolicyRevision: p.PolicyRevision, ConfigDigest: digest, Phase: "WAITING_AUTHORITY", Status: "RUNNING", BreakerState: "CLOSED", BreakerEpoch: 1, BreakerVersion: 1}
	a := metadataACPObservation{SchemaVersion: metadataACPSchema, Authority: acpWireBinding{SchemaVersion: "acp.run-authority.v1", TenantID: r.TenantID, RunID: r.RunID, RunIntentID: r.RunIntentID, RequestDigest: r.RequestDigest, ProjectID: r.ProjectID, AgentID: r.AgentID, AgentReleaseID: r.AgentReleaseID, SessionID: r.SessionID, PrincipalID: "principal-1", SubjectID: r.SubjectID, ActorID: r.ActorID, PolicyRevision: r.PolicyRevision, ConfigDigest: r.ConfigDigest}, Scope: metadataCaptureScope{ResourceRef: p.ResourceRef, Arguments: p.Arguments}, Capability: p.Capability, ToolBindingDigest: p.ToolBindingDigest}
	// An independent fixture encodes the Runtime typed input, including Go's
	// JSON HTML escaping and UTF-8. Do not derive it from a response digest.
	fixture := `{"objective":"datahub_lineage_capture","scope":{"resource_ref":"` + p.ResourceRef + `","arguments":{"dataset_urn":"urn:li:dataset:(finance.销售\u003c\u0026\u003e)","snapshot_digest":"` + p.Arguments.SnapshotDigest + `","candidate_digest":"` + p.Arguments.CandidateDigest + `","enrollment_digest":"` + p.Arguments.EnrollmentDigest + `"}}}`
	r.InputDigest = "sha256:" + acpHash(append([]byte("runtime-metadata-decision-input-v1\x00"), []byte(fixture)...))
	a.InputDigest = r.InputDigest

	resolver := &metadataCandidateResolver{runtime: &metadataRuntimeClient{tenant: r.TenantID}, capability: p.Capability, toolBinding: p.ToolBindingDigest}
	boundACP, plan, err := resolver.bindACP(r, a)
	if err != nil {
		t.Fatal(err)
	}
	expected := metadataResolvedCandidate{Runtime: r, ACP: boundACP, Plan: plan}
	seed := fmt.Sprint(time.Now().UnixNano())
	schema, roleA, roleB := "metadata_" + seed, "metadata_a_" + seed, "metadata_b_" + seed
	password := func(role string) string { return "ephemeral_" + role }
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("setup SQL: %v", err)
		}
	}
	exec("CREATE SCHEMA " + schema)
	defer func() {
		_, _ = admin.Exec("DROP SCHEMA " + schema + " CASCADE")
		for _, role := range []string{roleA, roleB} {
			_, _ = admin.Exec("DROP OWNED BY " + role)
			_, _ = admin.Exec("DROP ROLE " + role)
		}
	}()
	for _, role := range []string{roleA, roleB} {
		exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + password(role) + "'")
	}
	if err := MigrateInSchema(ctx, admin, schema); err != nil {
		t.Fatal(err)
	}
	// Intentionally do not register V5 in schema_migrations: this SQL is
	// test-only until catalog and ACL attestation are extended together.
	source, err := os.ReadFile("testdata/metadata_ledger_v5_candidate.sql")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := admin.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SET LOCAL search_path TO " + schema + ", pg_catalog, pg_temp"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, string(source)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	table := schema + ".metadata_decision_records"
	for _, role := range []string{roleA, roleB} {
		exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
		exec("GRANT SELECT ON " + schema + ".decision_tenant_logins TO " + role)
		exec("GRANT SELECT, INSERT ON " + table + " TO " + role)
	}
	otherTenant := "metadata-other"
	exec("INSERT INTO " + schema + ".decision_tenant_logins(login_role, tenant_id, login_kind) VALUES ($1,$2,'application'),($3,$4,'application')", roleA, r.TenantID, roleB, otherTenant)
	open := func(role string) (*sql.DB, runtimeLoginBinding) {
		t.Helper()
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		cfg.User, cfg.Password = role, password(role)
		cfg.RuntimeParams["search_path"] = schema + ", pg_catalog, pg_temp"
		db := stdlib.OpenDB(*cfg)
		db.SetMaxOpenConns(4)
		t.Cleanup(func() { db.Close() })
		pin := runtimeLoginBinding{RoleName: role}
		if err := admin.QueryRowContext(ctx, "SELECT current_database(), oid FROM pg_catalog.pg_roles WHERE rolname=$1", role).Scan(&pin.Database, &pin.RoleOID); err != nil {
			t.Fatal(err)
		}
		return db, pin
	}
	dbA, pinA := open(roleA)
	defer dbA.Close()
	dbB, _ := open(roleB)
	defer dbB.Close()
	store, err := newBoundPostgresStore(dbA, schema, r.TenantID, pinA)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	type outcome struct {
		record metadataRecordCandidate
		created bool
		err error
	}
	const writers = 8
	results := make(chan outcome, writers)
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			record, created, err := store.saveOrGetMetadataCandidate(ctx, resolver, expected, now.Add(time.Duration(i)*time.Microsecond))
			results <- outcome{record, created, err}
		}(i)
	}
	wg.Wait()
	close(results)
	var first metadataRecordCandidate
	creates := 0
	for result := range results {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if first == (metadataRecordCandidate{}) {
			first = result.record
		}
		if result.record != first {
			t.Fatal("concurrent retries returned different stored records")
		}
		if result.created {
			creates++
		}
	}
	if creates != 1 {
		t.Fatalf("expected one insert, got %d", creates)
	}
	changed := expected
	changed.ACP.Authority.PrincipalID = "principal-2"
	if got, created, err := store.saveOrGetMetadataCandidate(ctx, resolver, changed, now); !errors.Is(err, ErrConflict) || created || got != (metadataRecordCandidate{}) {
		t.Fatalf("different observation must conflict: %v", err)
	}
	var count int
	if err := admin.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 1 {
		t.Fatalf("unexpected ledger row count: %d %v", count, err)
	}
	// Restricted tenant B forges the GUC; the authenticated LOGIN still
	// cannot read tenant A's row or insert a second A row.
	foreign, err := dbB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Rollback()
	if _, err := foreign.ExecContext(ctx, "SELECT pg_catalog.set_config('decision.tenant_id',$1,true)", r.TenantID); err != nil {
		t.Fatal(err)
	}
	if err := foreign.QueryRowContext(ctx, "SELECT count(*) FROM metadata_decision_records").Scan(&count); err != nil || count != 0 {
		t.Fatalf("cross-tenant read: %d %v", count, err)
	}
	row, err := resolver.prepareMetadataLedgerRow(expected, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foreign.ExecContext(ctx, `INSERT INTO metadata_decision_records
		(schema_version, tenant_id, invocation_id, plan_hash, observation_sha256, record_sha256, created_at, payload)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, row.SchemaVersion, row.TenantID, row.InvocationID+"-foreign", row.PlanHash, row.ObservationSHA256, row.RecordSHA256, row.CreatedAt, row.Payload); err == nil {
		t.Fatal("cross-tenant insert accepted")
	}
	_ = foreign.Rollback()
	for _, query := range []string{"UPDATE "+table+" SET payload = payload", "DELETE FROM "+table, "TRUNCATE "+table} {
		if _, err := admin.ExecContext(ctx, query); err == nil {
			t.Fatalf("append-only trigger accepted mutation: %s", query)
		}
	}
	// Legacy outbox must remain untouched by metadata transactions.
	if err := admin.QueryRowContext(ctx, "SELECT count(*) FROM "+schema+".outbox_events").Scan(&count); err != nil || count != 0 {
		t.Fatalf("legacy outbox modified: %d %v", count, err)
	}
}
