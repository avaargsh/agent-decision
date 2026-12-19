package decision

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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
	schema, roleA, roleB, dispatcher := "metadata_" + seed, "metadata_a_" + seed, "metadata_b_" + seed, "metadata_d_" + seed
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
		for _, role := range []string{roleA, roleB, dispatcher} {
			_, _ = admin.Exec("DROP OWNED BY " + role)
			_, _ = admin.Exec("DROP ROLE " + role)
		}
	}()
	for _, role := range []string{roleA, roleB, dispatcher} {
		exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + password(role) + "'")
	}
	if err := MigrateInSchema(ctx, admin, schema); err != nil {
		t.Fatal(err)
	}
	// Upgrade an actual checksummed V4 schema via the private V5 path.
	if err := verifyInstalledMetadataCatalogV5(ctx, admin, schema); err == nil {
		t.Fatal("V5 attestation accepted V4")
	}
	if err := migrateMetadataSchemaV5(ctx, admin, schema); err != nil {
		t.Fatal(err)
	}
	if err := migrateMetadataSchemaV5(ctx, admin, schema); err != nil {
		t.Fatalf("V5 re-entry: %v", err)
	}
	if err := verifyInstalledMetadataCatalogV5(ctx, admin, schema); err != nil {
		t.Fatal(err)
	}
	if err := VerifyInstalledCatalogInSchema(ctx, admin, schema); err == nil {
		t.Fatal("V4 verifier accepted V5")
	}
	if err := MigrateInSchema(ctx, admin, schema); err == nil {
		t.Fatal("V4 migration accepted future version")
	}
	table := schema + ".metadata_decision_records"
	for _, role := range []string{roleA, roleB} {
		exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
		exec("GRANT SELECT ON " + schema + ".decision_tenant_logins TO " + role)
		exec("GRANT SELECT, INSERT ON " + table + " TO " + role)
		exec("GRANT SELECT, INSERT ON " + schema + ".decision_records TO " + role)
		exec("GRANT INSERT ON " + schema + ".outbox_events TO " + role)
	}
	exec("GRANT USAGE ON SCHEMA " + schema + " TO " + dispatcher)
	exec("GRANT SELECT ON " + schema + ".decision_tenant_logins TO " + dispatcher)
	exec("GRANT SELECT ON " + schema + ".outbox_events TO " + dispatcher)
	exec("GRANT UPDATE (attempts,available_at,last_error_code,lease_owner,lease_until,published_at) ON " + schema + ".outbox_events TO " + dispatcher)
	otherTenant := "metadata-other"
	exec("INSERT INTO " + schema + ".decision_tenant_logins(login_role, tenant_id, login_kind) VALUES ($1,$2,'application'),($3,$4,'application'),($5,NULL,'dispatcher')", roleA, r.TenantID, roleB, otherTenant, dispatcher)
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
	dbB, pinB := open(roleB)
	defer dbB.Close()
	dbD, pinD := open(dispatcher)
	defer dbD.Close()
	store, err := newBoundPostgresStore(dbA, schema, r.TenantID, pinA)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	issuer := "decision-metadata-test"
	trust, err := newMetadataReceiptTrust(r.TenantID, issuer, []metadataReceiptKey{{pub, metadataReceiptActive}})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := newMetadataReceiptAuthority(1, trust)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := authority.bindSigner(private)
	if err != nil {
		t.Fatal(err)
	}

	// Inject a deferred database error, not a mock commit failure. The row
	// is visible to its own transaction before COMMIT but must roll back.
	exec("CREATE FUNCTION " + schema + ".reject_metadata_commit_fixture() RETURNS trigger LANGUAGE plpgsql AS $metadata_fixture$ BEGIN RAISE EXCEPTION 'injected metadata commit failure'; END; $metadata_fixture$")
	exec("CREATE CONSTRAINT TRIGGER metadata_fail_commit AFTER INSERT ON " + table + " DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION " + schema + ".reject_metadata_commit_fixture()")
	if got, created, err := store.saveOrGetMetadataCandidate(ctx, resolver, expected, now); !errors.Is(err, ErrStoreUnavailable) || !strings.Contains(err.Error(), "commit metadata candidate") || !strings.Contains(err.Error(), "injected metadata commit failure") || created || got != (metadataRecordCandidate{}) {
		t.Fatalf("commit failure leaked record or unexpected failure: %v", err)
	}
	if wire, created, err := signer.commit(ctx, store, resolver, expected, now); !errors.Is(err, ErrStoreUnavailable) || created || wire != nil {
		t.Fatalf("failed COMMIT released receipt: %v", err)
	}
	var count int
	if err := admin.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed commit left rows: %d %v", count, err)
	}
	exec("DROP TRIGGER metadata_fail_commit ON " + table)
	exec("DROP FUNCTION " + schema + ".reject_metadata_commit_fixture()")
	// A dispatcher cannot be repurposed as a tenant store even with a valid
	// LOGIN pin and an independently valid candidate.
	dispatcherStore, err := newBoundPostgresStore(dbD, schema, r.TenantID, pinD)
	if err != nil {
		t.Fatal(err)
	}
	if got, created, err := dispatcherStore.saveOrGetMetadataCandidate(ctx, resolver, expected, now); !errors.Is(err, ErrCatalogDrift) || created || got != (metadataRecordCandidate{}) {
		t.Fatalf("dispatcher accepted as tenant store: %v", err)
	}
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
	if err := admin.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 1 {
		t.Fatalf("unexpected ledger row count: %d %v", count, err)
	}


	// Receipt is signed only after successful persistence, and replay of the
	// same stored record is deterministic for the same pinned issuer/key.
	wire, created, err := signer.commit(ctx, store, resolver, expected, now.Add(time.Second))
	if err != nil || created || len(wire) == 0 {
		t.Fatalf("receipt on committed replay: %v", err)
	}
	if err := verifyMetadataCommitReceipt(wire, pub, issuer, resolver, expected, first); err != nil {
		t.Fatalf("verify committed receipt: %v", err)
	}
	again, created, err := signer.commit(ctx, store, resolver, expected, now.Add(2*time.Second))
	if err != nil || created || !bytes.Equal(again, wire) {
		t.Fatalf("receipt replay was not deterministic: %v", err)
	}
	if got, created, err := signer.commit(ctx, store, resolver, changed, now); !errors.Is(err, ErrConflict) || created || got != nil {
		t.Fatalf("conflicting observation released receipt: %v", err)
	}
	if err := verifyMetadataCommitReceipt(wire, pub, "other-issuer", resolver, expected, first); err == nil {
		t.Fatal("wrong issuer accepted")
	}
	otherKey, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyMetadataCommitReceipt(wire, otherKey, issuer, resolver, expected, first); err == nil {
		t.Fatal("wrong key accepted")
	}
	if err := verifyMetadataCommitReceipt(wire, pub, issuer, resolver, changed, first); err == nil {
		t.Fatal("changed independent observation accepted")
	}
	later, err := resolver.sealRecordCandidate(expected, first.CreatedAt.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyMetadataCommitReceipt(wire, pub, issuer, resolver, expected, later); err == nil {
		t.Fatal("receipt accepted for another record of same observation")
	}
	var envelope metadataCommitReceipt
	if err := json.Unmarshal(wire, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Signature[0] ^= 1
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{tampered, append([]byte(" "), wire...), []byte(strings.TrimSuffix(string(wire), "}") + ",\"permit\":true}")} {
		if err := verifyMetadataCommitReceipt(invalid, pub, issuer, resolver, expected, first); err == nil {
			t.Fatal("invalid receipt accepted")
		}
	}

	// Rotate to a new active signer. Historical keys are verify-only until
	// explicitly revoked; record identity remains unchanged by key rotation.
	nextPub, nextPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := newMetadataReceiptTrust(r.TenantID, issuer, []metadataReceiptKey{{pub, metadataReceiptVerifyOnly}, {nextPub, metadataReceiptActive}})
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.install(1, 2, rotated); err != nil {
		t.Fatal(err)
	}
	if got, created, err := signer.commit(ctx, store, resolver, expected, now); !errors.Is(err, ErrAuthorityRejected) || created || got != nil {
		t.Fatalf("stale signer released receipt: %v", err)
	}
	if err := authority.verify(wire, resolver, expected, first); err != nil {
		t.Fatalf("retained receipt rejected after rotation: %v", err)
	}
	if _, err := authority.bindSigner(private); !errors.Is(err, ErrAuthorityRejected) {
		t.Fatal("verify-only key allowed to sign")
	}
	nextSigner, err := authority.bindSigner(nextPrivate)
	if err != nil {
		t.Fatal(err)
	}
	// Inputs are defensive copies, not mutable aliases to trusted key state.
	nextPrivate[0] ^= 1
	nextPub[0] ^= 1
	rotatedWire, created, err := nextSigner.commit(ctx, store, resolver, expected, now.Add(3*time.Second))
	if err != nil || created || bytes.Equal(rotatedWire, wire) {
		t.Fatalf("rotation did not re-sign original committed record: %v", err)
	}
	if err := authority.verify(rotatedWire, resolver, expected, first); err != nil {
		t.Fatalf("rotated receipt rejected: %v", err)
	}
	if err := trust.verify(rotatedWire, resolver, expected, first); !errors.Is(err, ErrAuthorityRejected) {
		t.Fatal("unknown key accepted by old snapshot")
	}
	nextPub[0] ^= 1
	revoked, err := newMetadataReceiptTrust(r.TenantID, issuer, []metadataReceiptKey{{pub, metadataReceiptRevoked}, {nextPub, metadataReceiptActive}})
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.install(2, 3, revoked); err != nil {
		t.Fatal(err)
	}
	if err := authority.install(3, 4, rotated); !errors.Is(err, ErrAuthorityRejected) {
		t.Fatal("revoked snapshot rolled back")
	}
	if got, created, err := nextSigner.commit(ctx, store, resolver, expected, now); !errors.Is(err, ErrAuthorityRejected) || created || got != nil {
		t.Fatalf("stale revision signer accepted: %v", err)
	}
	if err := authority.verify(wire, resolver, expected, first); !errors.Is(err, ErrAuthorityRejected) {
		t.Fatal("revoked key accepted")
	}
	if err := authority.verify(rotatedWire, resolver, expected, first); err != nil {
		t.Fatalf("active receipt rejected by revoked-key snapshot: %v", err)
	}
	wrongTenant, err := newMetadataReceiptTrust("other-tenant", issuer, []metadataReceiptKey{{pub, metadataReceiptActive}})
	if err != nil {
		t.Fatal(err)
	}
	if err := wrongTenant.verify(wire, resolver, expected, first); !errors.Is(err, ErrAuthorityRejected) {
		t.Fatal("cross-tenant receipt accepted")
	}
	foreignSigner, err := newMetadataReceiptSigner(wrongTenant, private)
	if err != nil {
		t.Fatal(err)
	}
	if got, created, err := foreignSigner.commit(ctx, store, resolver, expected, now); !errors.Is(err, ErrAuthorityRejected) || created || got != nil {
		t.Fatalf("foreign signer released receipt: %v", err)
	}
	// Prove BYTEA is precisely the first committed canonical envelope.
	want, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	var persisted []byte
	if err := admin.QueryRowContext(ctx, "SELECT payload FROM "+table).Scan(&persisted); err != nil || !bytes.Equal(persisted, want) {
		t.Fatalf("canonical bytes did not survive PostgreSQL: %v", err)
	}
	// Dispatcher has no ACL grant, and even an accidental SELECT grant
	// cannot turn a dispatcher mapping into a tenant RLS identity.
	if err := dbD.QueryRowContext(ctx, "SELECT count(*) FROM metadata_decision_records").Scan(&count); err == nil {
		t.Fatal("dispatcher has metadata read grant")
	} else {
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("unexpected dispatcher read failure: %v", err)
		}
	}
	exec("GRANT SELECT ON " + table + " TO " + dispatcher)
	dtx, err := dbD.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dtx.Rollback()
	if _, err := dtx.ExecContext(ctx, "SELECT pg_catalog.set_config('decision.tenant_id',$1,true)", r.TenantID); err != nil {
		t.Fatal(err)
	}
	if err := dtx.QueryRowContext(ctx, "SELECT count(*) FROM metadata_decision_records").Scan(&count); err != nil || count != 0 {
		t.Fatalf("dispatcher GUC forged read: %d %v", count, err)
	}
	_ = dtx.Rollback()
	exec("REVOKE SELECT ON " + table + " FROM " + dispatcher)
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

	// Candidate catalog shape checks are not a substitute for the complete
	// V5 catalog/role attestation. Exercise them with actual DDL drift.
	checkShape := func() error {
		tx, err := admin.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, "SET LOCAL search_path TO " + schema + ", pg_catalog, pg_temp"); err != nil {
			return err
		}
		return verifyMetadataCandidateCatalogShape(ctx, tx)
	}
	if err := checkShape(); err != nil {
		t.Fatalf("candidate catalog shape: %v", err)
	}
	for _, drift := range []struct{ weaken, restore string }{
		{"ALTER TABLE " + table + " NO FORCE ROW LEVEL SECURITY", "ALTER TABLE " + table + " FORCE ROW LEVEL SECURITY"},
		{"ALTER TABLE " + table + " DISABLE TRIGGER metadata_records_no_update", "ALTER TABLE " + table + " ENABLE TRIGGER metadata_records_no_update"},
		{"ALTER TABLE " + table + " ADD COLUMN extra text", "ALTER TABLE " + table + " DROP COLUMN extra"},
		{"CREATE POLICY unexpected_metadata ON " + table + " FOR SELECT USING (true)", "DROP POLICY unexpected_metadata ON " + table},
		{"GRANT SELECT ON " + table + " TO PUBLIC", "REVOKE SELECT ON " + table + " FROM PUBLIC"},
	} {
		exec(drift.weaken)
		if err := checkShape(); !errors.Is(err, ErrCatalogDrift) {
			t.Fatalf("catalog shape accepted drift %s: %v", drift.weaken, err)
		}
		exec(drift.restore)
		if err := checkShape(); err != nil {
			t.Fatalf("catalog shape rejected restored schema: %v", err)
		}
	}

	// Same-name constraints and same-OID handlers survive the structural
	// checks; the exact reviewed expression/source must independently reject.
	constraint := "metadata_decision_records_plan_hash_check"
	exec("ALTER TABLE " + table + " DROP CONSTRAINT " + constraint)
	exec("ALTER TABLE " + table + " ADD CONSTRAINT " + constraint + " CHECK (true)")
	if err := checkShape(); !errors.Is(err, ErrCatalogDrift) {
		t.Fatalf("same-name weakened CHECK accepted: %v", err)
	}
	exec("ALTER TABLE " + table + " DROP CONSTRAINT " + constraint)
	exec("ALTER TABLE " + table + " ADD CONSTRAINT " + constraint + " CHECK (plan_hash ~ '^[a-f0-9]{64}$')")
	if err := checkShape(); err != nil {
		t.Fatalf("restored CHECK rejected: %v", err)
	}
	handler := schema + ".reject_decision_record_mutation()"
	exec("CREATE OR REPLACE FUNCTION " + handler + " RETURNS trigger LANGUAGE plpgsql AS $metadata_handler$ BEGIN RETURN NEW; END; $metadata_handler$")
	if err := checkShape(); !errors.Is(err, ErrCatalogDrift) {
		t.Fatalf("same-OID weakened handler accepted: %v", err)
	}
	exec("CREATE OR REPLACE FUNCTION " + handler + " RETURNS trigger LANGUAGE plpgsql AS $metadata_handler$\nBEGIN\n    RAISE EXCEPTION 'decision_records are append-only';\nEND;\n$metadata_handler$")
	if err := checkShape(); err != nil {
		t.Fatalf("restored handler rejected: %v", err)
	}

	// Preserve policy names, commands and shape while weakening predicates.
	// The independently pinned expression must reject both USING and CHECK.
	predicate := "tenant_id = NULLIF(pg_catalog.current_setting('decision.tenant_id', true), '') AND EXISTS (SELECT 1 FROM " + schema + ".decision_tenant_logins AS login WHERE login.login_role = SESSION_USER AND login.login_kind = 'application' AND login.tenant_id = metadata_decision_records.tenant_id)"
	for _, policy := range []struct{ name, clause string }{
		{"metadata_records_tenant_select", "USING"},
		{"metadata_records_tenant_insert", "WITH CHECK"},
	} {
		prefix := "ALTER POLICY " + policy.name + " ON " + table + " " + policy.clause
		exec(prefix + " ((" + predicate + ") OR true)")
		if err := checkShape(); !errors.Is(err, ErrCatalogDrift) {
			t.Fatalf("same-name weakened policy %s accepted: %v", policy.name, err)
		}
		exec(prefix + " (" + predicate + ")")
		if err := checkShape(); err != nil {
			t.Fatalf("restored policy %s rejected: %v", policy.name, err)
		}
	}

	// Verify privileges on real authenticated sessions, not role names alone.
	auditA := func() error { return verifyMetadataRuntimeRoleV5(ctx, dbA, schema, RuntimeRoleApplication, pinA) }
	auditB := func() error { return verifyMetadataRuntimeRoleV5(ctx, dbB, schema, RuntimeRoleApplication, pinB) }
	auditD := func() error { return verifyMetadataRuntimeRoleV5(ctx, dbD, schema, RuntimeRoleDispatcher, pinD) }
	for _, audit := range []func() error{auditA, auditB, auditD} {
		if err := audit(); err != nil {
			t.Fatalf("baseline metadata role audit: %v", err)
		}
	}
	for _, drift := range []struct{
		weaken, restore string
		audit func() error
	}{
		{"GRANT UPDATE (payload) ON " + table + " TO " + roleA, "REVOKE UPDATE (payload) ON " + table + " FROM " + roleA, auditA},
		{"GRANT SELECT (payload) ON " + table + " TO " + dispatcher, "REVOKE SELECT (payload) ON " + table + " FROM " + dispatcher, auditD},
		{"GRANT SELECT ON " + table + " TO " + roleA + " WITH GRANT OPTION", "REVOKE GRANT OPTION FOR SELECT ON " + table + " FROM " + roleA, auditA},
		{"REVOKE INSERT ON " + table + " FROM " + roleB, "GRANT INSERT ON " + table + " TO " + roleB, auditB},
	} {
		exec(drift.weaken)
		if err := drift.audit(); !errors.Is(err, ErrCatalogDrift) {
			t.Fatalf("metadata role audit accepted drift %s: %v", drift.weaken, err)
		}
		exec(drift.restore)
		if err := drift.audit(); err != nil {
			t.Fatalf("restored metadata role rejected: %v", err)
		}
	}
	// V5 history is independent of the catalog shape; reject checksum drift.
	var checksum string
	if err := admin.QueryRowContext(ctx, "SELECT checksum FROM "+schema+".schema_migrations WHERE version=5 AND name='0005_metadata_decision_records.sql'").Scan(&checksum); err != nil || !digestRe.MatchString(checksum) {
		t.Fatalf("missing checksummed V5 history: %v", err)
	}
	exec("UPDATE "+schema+".schema_migrations SET checksum=repeat('0',64) WHERE version=5")
	if err := verifyInstalledMetadataCatalogV5(ctx, admin, schema); !errors.Is(err, ErrCatalogDrift) {
		t.Fatalf("V5 attestor accepted history drift: %v", err)
	}
	if err := migrateMetadataSchemaV5(ctx, admin, schema); err == nil {
		t.Fatal("V5 migration accepted history drift")
	}
	exec("UPDATE "+schema+".schema_migrations SET checksum=$1 WHERE version=5", checksum)
	if err := verifyInstalledMetadataCatalogV5(ctx, admin, schema); err != nil {
		t.Fatal(err)
	}

	// Upgrade a populated V5 ledger. The stored signed-record bytes and all
	// existing migration rows survive; old runtime role boundaries stay disjoint.
	var priorHistory, afterHistory []byte
	historyQuery := "SELECT jsonb_agg(to_jsonb(m) ORDER BY version)::text FROM "+schema+".schema_migrations m WHERE version<=5"
	if err := admin.QueryRowContext(ctx, historyQuery).Scan(&priorHistory); err != nil { t.Fatal(err) }
	if err := migrateMetadataSchemaV6(ctx, admin, schema); err != nil { t.Fatal(err) }
	if err := verifyInstalledMetadataCatalogV6(ctx, admin, schema); err != nil { t.Fatal(err) }
	if err := admin.QueryRowContext(ctx, historyQuery).Scan(&afterHistory); err != nil || !bytes.Equal(priorHistory,afterHistory) {
		t.Fatalf("V6 changed V1-V5 history: %v",err)
	}
	if err := admin.QueryRowContext(ctx, "SELECT payload FROM "+table).Scan(&persisted); err != nil || !bytes.Equal(persisted,want) {
		t.Fatalf("V6 changed committed metadata record: %v",err)
	}
	replay, created, err := store.saveOrGetMetadataCandidate(ctx,resolver,expected,now.Add(time.Minute))
	if err != nil || created || replay != first { t.Fatalf("V6 metadata replay: %v",err) }
	for _, audit := range []func() error{auditA,auditB,auditD} {
		if err := audit(); err != nil { t.Fatalf("V6 changed old runtime ACL boundary: %v",err) }
	}
	trustTable := schema+".metadata_receipt_trust_history"
	exec("GRANT SELECT ON "+trustTable+" TO "+roleA)
	if err := auditA(); !errors.Is(err,ErrCatalogDrift) { t.Fatal("application trust grant accepted") }
	exec("REVOKE SELECT ON "+trustTable+" FROM "+roleA)
	exec("GRANT SELECT ON "+trustTable+" TO "+dispatcher)
	if err := auditD(); !errors.Is(err,ErrCatalogDrift) { t.Fatal("dispatcher trust grant accepted") }
	exec("REVOKE SELECT ON "+trustTable+" FROM "+dispatcher)
	if err := auditA(); err != nil { t.Fatal(err) }
	if err := auditD(); err != nil { t.Fatal(err) }
	// Legacy outbox must remain untouched by metadata transactions.
	if err := admin.QueryRowContext(ctx, "SELECT count(*) FROM "+schema+".outbox_events").Scan(&count); err != nil || count != 0 {
		t.Fatalf("legacy outbox modified: %d %v", count, err)
	}
}
