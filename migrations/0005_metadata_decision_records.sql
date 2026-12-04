-- Serialize metadata catalog migration against active Receipt issuance.
SELECT pg_catalog.pg_advisory_xact_lock(71004,1);

-- V5 metadata ledger: private opt-in migration, no default startup upgrade.
CREATE TABLE metadata_decision_records (
    schema_version TEXT NOT NULL CHECK (schema_version = 'decision.metadata-record-candidate.v1'),
    tenant_id TEXT NOT NULL CHECK (tenant_id <> ''),
    invocation_id TEXT NOT NULL CHECK (invocation_id <> ''),
    plan_hash TEXT NOT NULL CHECK (plan_hash ~ '^[a-f0-9]{64}$'),
    observation_sha256 TEXT NOT NULL CHECK (observation_sha256 ~ '^[a-f0-9]{64}$'),
    record_sha256 TEXT NOT NULL CHECK (record_sha256 ~ '^[a-f0-9]{64}$'),
    created_at TIMESTAMPTZ NOT NULL CHECK (isfinite(created_at)),
    payload BYTEA NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 32768),
    PRIMARY KEY (tenant_id, invocation_id)
);
REVOKE ALL ON TABLE metadata_decision_records FROM PUBLIC;
ALTER TABLE metadata_decision_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE metadata_decision_records FORCE ROW LEVEL SECURITY;

CREATE POLICY metadata_records_tenant_select ON metadata_decision_records
FOR SELECT USING (
    tenant_id = NULLIF(pg_catalog.current_setting('decision.tenant_id', true), '')
    AND EXISTS (
        SELECT 1 FROM decision_tenant_logins AS login
        WHERE login.login_role = SESSION_USER
          AND login.login_kind = 'application'
          AND login.tenant_id = metadata_decision_records.tenant_id
    )
);
CREATE POLICY metadata_records_tenant_insert ON metadata_decision_records
FOR INSERT WITH CHECK (
    tenant_id = NULLIF(pg_catalog.current_setting('decision.tenant_id', true), '')
    AND EXISTS (
        SELECT 1 FROM decision_tenant_logins AS login
        WHERE login.login_role = SESSION_USER
          AND login.login_kind = 'application'
          AND login.tenant_id = metadata_decision_records.tenant_id
    )
);
CREATE TRIGGER metadata_records_no_update BEFORE UPDATE ON metadata_decision_records
FOR EACH ROW EXECUTE FUNCTION reject_decision_record_mutation();
CREATE TRIGGER metadata_records_no_delete BEFORE DELETE ON metadata_decision_records
FOR EACH ROW EXECUTE FUNCTION reject_decision_record_mutation();
CREATE TRIGGER metadata_records_no_truncate BEFORE TRUNCATE ON metadata_decision_records
FOR EACH STATEMENT EXECUTE FUNCTION reject_decision_record_mutation();
