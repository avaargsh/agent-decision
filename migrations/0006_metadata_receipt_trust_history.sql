-- Serialize trust-history catalog migration against active Receipt issuance.
SELECT pg_catalog.pg_advisory_xact_lock(71004,1);

-- Version 6: explicit opt-in receipt trust history and restricted LOGIN mapping.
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

-- The owner provisions this independent mapping; runtime credentials cannot
-- create or edit it. No caller-controlled GUC selects trust scope.
CREATE TABLE metadata_receipt_trust_logins (
    login_role NAME PRIMARY KEY,
    tenant_id TEXT NOT NULL CHECK (tenant_id <> ''),
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    login_kind TEXT NOT NULL CHECK (login_kind IN ('publisher','reader'))
);
REVOKE ALL ON TABLE metadata_receipt_trust_logins FROM PUBLIC;
ALTER TABLE metadata_receipt_trust_logins ENABLE ROW LEVEL SECURITY;
CREATE POLICY metadata_trust_login_self ON metadata_receipt_trust_logins
FOR SELECT USING (login_role = SESSION_USER);

ALTER TABLE metadata_receipt_trust_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE metadata_receipt_trust_history FORCE ROW LEVEL SECURITY;
CREATE POLICY metadata_trust_history_select ON metadata_receipt_trust_history
FOR SELECT USING (
    EXISTS (SELECT 1 FROM metadata_receipt_trust_logins AS login
        WHERE login.login_role = SESSION_USER
          AND login.tenant_id = metadata_receipt_trust_history.tenant_id
          AND login.issuer = metadata_receipt_trust_history.issuer)
);
CREATE POLICY metadata_trust_history_insert ON metadata_receipt_trust_history
FOR INSERT WITH CHECK (
    EXISTS (SELECT 1 FROM metadata_receipt_trust_logins AS login
        WHERE login.login_role = SESSION_USER
          AND login.login_kind = 'publisher'
          AND login.tenant_id = metadata_receipt_trust_history.tenant_id
          AND login.issuer = metadata_receipt_trust_history.issuer)
);
