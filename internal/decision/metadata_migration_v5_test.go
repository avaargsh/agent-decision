package decision

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestMetadataMigrationV5FreshInstallAndLegacyUpgrade(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL is not configured")
	}
	for _, mode := range []string{"fresh", "upgrade"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			seed := fmt.Sprint(time.Now().UnixNano())
			schema, attestorRole := "meta_upgrade_"+seed, "meta_attest_"+seed
			password := "ephemeral_"+attestorRole
			admin, err := sql.Open("pgx", dsn)
			if err != nil { t.Fatal(err) }
			defer admin.Close()
			exec := func(q string) {
				t.Helper()
				if _, err := admin.ExecContext(ctx, q); err != nil { t.Fatal(err) }
			}
			exec("CREATE SCHEMA "+schema)
			defer func() {
				_, _ = admin.Exec("DROP SCHEMA "+schema+" CASCADE")
				_, _ = admin.Exec("DROP OWNED BY "+attestorRole)
				_, _ = admin.Exec("DROP ROLE "+attestorRole)
			}()
			exec("CREATE ROLE "+attestorRole+" LOGIN PASSWORD '"+password+"'")
			cfg, err := pgx.ParseConfig(dsn)
			if err != nil { t.Fatal(err) }
			cfg.RuntimeParams["search_path"] = schema+", pg_catalog, pg_temp"
			scoped := stdlib.OpenDB(*cfg)
			defer scoped.Close()
			legacy := NewPostgresStore(scoped)
			record := Record{
				DecisionID: "dec_"+strings.Repeat("d",64),
				TenantID: "legacy-upgrade", InvocationID: "legacy-invocation",
				AgentID: "agent-1", SessionID: "session-1", RunID: "run-1",
				RequestSHA256: strings.Repeat("e",64),
				CreatedAt: time.Now().UTC().Truncate(time.Microsecond),
				Status: StatusProposed, ReasonCodes: []string{}, Evidence: []EvidenceRef{},
				Plan: PlanCandidate{PlanID:"plan_legacy", SchemaVersion:SchemaVersion, Steps:[]PlanStep{}},
			}
			var beforeRecord, beforeOutbox, beforeHistory []byte
			snapshot := func() ([]byte, []byte, []byte) {
				t.Helper()
				var rec, evt, hist []byte
				if err := scoped.QueryRowContext(ctx, "SELECT to_jsonb(d)::text FROM decision_records d WHERE tenant_id=$1 AND invocation_id=$2", record.TenantID, record.InvocationID).Scan(&rec); err != nil { t.Fatal(err) }
				if err := scoped.QueryRowContext(ctx, "SELECT to_jsonb(e)::text FROM outbox_events e WHERE tenant_id=$1 AND aggregate_id=$2", record.TenantID, record.DecisionID).Scan(&evt); err != nil { t.Fatal(err) }
				if err := scoped.QueryRowContext(ctx, "SELECT jsonb_agg(to_jsonb(m) ORDER BY version)::text FROM schema_migrations m WHERE version<=4").Scan(&hist); err != nil { t.Fatal(err) }
				return rec, evt, hist
			}
			if mode == "upgrade" {
				if err := MigrateInSchema(ctx, admin, schema); err != nil { t.Fatal(err) }
				if _, created, err := legacy.SaveOrGet(ctx, record); err != nil || !created { t.Fatalf("V4 seed: %v",err) }
				// Persist a claimed event as well as the immutable record.
				events, err := legacy.Claim(ctx, "legacy-worker", 1, time.Minute)
				if err != nil || len(events) != 1 || events[0].ID != decisionEventID(record) { t.Fatalf("V4 claim: %v", err) }
				beforeRecord, beforeOutbox, beforeHistory = snapshot()
			}
			if err := migrateMetadataSchemaV5(ctx, admin, schema); err != nil { t.Fatal(err) }
			if err := migrateMetadataSchemaV5(ctx, admin, schema); err != nil { t.Fatalf("V5 re-entry: %v",err) }
			var count int
			if err := scoped.QueryRowContext(ctx, "SELECT count(*) FROM schema_migrations").Scan(&count); err != nil || count != 5 { t.Fatalf("migration count: %d %v",count,err) }
			if err := scoped.QueryRowContext(ctx, "SELECT count(*) FROM metadata_decision_records").Scan(&count); err != nil || count != 0 { t.Fatalf("unexpected metadata records: %d %v",count,err) }
			if mode == "upgrade" {
				afterRecord, afterOutbox, afterHistory := snapshot()
				if !bytes.Equal(beforeRecord,afterRecord) || !bytes.Equal(beforeOutbox,afterOutbox) || !bytes.Equal(beforeHistory,afterHistory) {
					t.Fatal("V5 changed existing Decision, leased Outbox or migration history")
				}
				replay, created, err := legacy.SaveOrGet(ctx, record)
				if err != nil || created || replay.DecisionID != record.DecisionID { t.Fatalf("V5 legacy replay: %v",err) }
				if err := scoped.QueryRowContext(ctx, "SELECT count(*) FROM outbox_events").Scan(&count); err != nil || count != 1 { t.Fatalf("duplicate legacy outbox: %d %v",count,err) }
			}
			// Independent, actual LOGIN; no runtime data or DDL privileges.
			exec("GRANT USAGE ON SCHEMA "+schema+" TO "+attestorRole)
			exec("GRANT SELECT ON "+schema+".schema_migrations TO "+attestorRole)
			attCfg, err := pgx.ParseConfig(dsn)
			if err != nil { t.Fatal(err) }
			attCfg.User, attCfg.Password = attestorRole,password
			attestor := stdlib.OpenDB(*attCfg)
			defer attestor.Close()
			var actual string
			if err := attestor.QueryRowContext(ctx,"SELECT session_user").Scan(&actual); err != nil || actual != attestorRole { t.Fatalf("attestor LOGIN: %v",err) }
			if err := verifyInstalledMetadataCatalogV5(ctx, attestor, schema); err != nil { t.Fatalf("restricted V5 attestation: %v",err) }
			if _, err := attestor.ExecContext(ctx,"SELECT payload FROM "+schema+".metadata_decision_records"); err == nil { t.Fatal("attestor can read metadata payload") }
			if _, err := attestor.ExecContext(ctx,"SELECT record FROM "+schema+".decision_records"); err == nil { t.Fatal("attestor can read legacy payload") }
			if _, err := attestor.ExecContext(ctx,"CREATE TABLE "+schema+".attestor_forbidden(id integer)"); err == nil { t.Fatal("attestor can create table") }
			exec("ALTER TABLE "+schema+".metadata_decision_records DISABLE TRIGGER metadata_records_no_update")
			if err := verifyInstalledMetadataCatalogV5(ctx, attestor, schema); !errors.Is(err, ErrCatalogDrift) { t.Fatalf("restricted attestor accepted trigger drift: %v",err) }
			exec("ALTER TABLE "+schema+".metadata_decision_records ENABLE TRIGGER metadata_records_no_update")
			if err := verifyInstalledMetadataCatalogV5(ctx, attestor, schema); err != nil { t.Fatalf("restored attestation: %v",err) }
		})
	}
}
