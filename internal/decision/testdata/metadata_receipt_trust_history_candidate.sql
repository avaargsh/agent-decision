-- Disposable PostgreSQL candidate only; not a registered migration.
CREATE TABLE metadata_receipt_trust_history (
    tenant_id TEXT NOT NULL CHECK (tenant_id <> ''),
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    revision BIGINT NOT NULL CHECK (revision BETWEEN 1 AND 256),
    snapshot_sha256 TEXT NOT NULL CHECK (snapshot_sha256 ~ '^[a-f0-9]{64}$'),
    payload BYTEA NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 8192),
    PRIMARY KEY (tenant_id, issuer, revision)
);
REVOKE ALL ON TABLE metadata_receipt_trust_history FROM PUBLIC;
CREATE TRIGGER metadata_trust_no_update BEFORE UPDATE ON metadata_receipt_trust_history
FOR EACH ROW EXECUTE FUNCTION reject_decision_record_mutation();
CREATE TRIGGER metadata_trust_no_delete BEFORE DELETE ON metadata_receipt_trust_history
FOR EACH ROW EXECUTE FUNCTION reject_decision_record_mutation();
CREATE TRIGGER metadata_trust_no_truncate BEFORE TRUNCATE ON metadata_receipt_trust_history
FOR EACH STATEMENT EXECUTE FUNCTION reject_decision_record_mutation();
