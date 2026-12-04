-- Checkpoint V1: independent database, explicit fresh installation only.
CREATE TABLE checkpoint_schema_migrations (
    version INTEGER PRIMARY KEY CHECK (version > 0),
    name TEXT NOT NULL CHECK (name <> ''),
    checksum TEXT NOT NULL CHECK (checksum ~ '^[a-f0-9]{64}$')
);
REVOKE ALL ON TABLE checkpoint_schema_migrations FROM PUBLIC;

CREATE FUNCTION reject_checkpoint_mutation() RETURNS trigger LANGUAGE plpgsql AS $checkpoint_guard$
BEGIN
    RAISE EXCEPTION 'checkpoint is append-only';
END;
$checkpoint_guard$;
REVOKE ALL ON FUNCTION reject_checkpoint_mutation() FROM PUBLIC;
CREATE TRIGGER checkpoint_schema_migrations_no_update BEFORE UPDATE ON checkpoint_schema_migrations
FOR EACH ROW EXECUTE FUNCTION reject_checkpoint_mutation();
CREATE TRIGGER checkpoint_schema_migrations_no_delete BEFORE DELETE ON checkpoint_schema_migrations
FOR EACH ROW EXECUTE FUNCTION reject_checkpoint_mutation();
CREATE TRIGGER checkpoint_schema_migrations_no_truncate BEFORE TRUNCATE ON checkpoint_schema_migrations
FOR EACH STATEMENT EXECUTE FUNCTION reject_checkpoint_mutation();

CREATE FUNCTION lock_checkpoint_scope() RETURNS trigger LANGUAGE plpgsql AS $checkpoint_lock$
BEGIN
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(pg_catalog.json_build_array(NEW.tenant_id, NEW.issuer)::text, 0)
    );
    RETURN NEW;
END;
$checkpoint_lock$;
REVOKE ALL ON FUNCTION lock_checkpoint_scope() FROM PUBLIC;
CREATE TABLE receipt_checkpoints (
    tenant_id TEXT NOT NULL CHECK (tenant_id <> ''),
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    revision BIGINT NOT NULL CHECK (revision BETWEEN 1 AND 256),
    digest TEXT NOT NULL CHECK (digest ~ '^[a-f0-9]{64}$'),
    previous_digest TEXT NOT NULL,
    PRIMARY KEY (tenant_id, issuer, revision)
);
REVOKE ALL ON TABLE receipt_checkpoints FROM PUBLIC;
CREATE TRIGGER checkpoint_insert_fence BEFORE INSERT ON receipt_checkpoints
FOR EACH ROW EXECUTE FUNCTION lock_checkpoint_scope();
CREATE TRIGGER checkpoint_no_update BEFORE UPDATE ON receipt_checkpoints
FOR EACH ROW EXECUTE FUNCTION reject_checkpoint_mutation();
CREATE TRIGGER checkpoint_no_delete BEFORE DELETE ON receipt_checkpoints
FOR EACH ROW EXECUTE FUNCTION reject_checkpoint_mutation();
CREATE TRIGGER checkpoint_no_truncate BEFORE TRUNCATE ON receipt_checkpoints
FOR EACH STATEMENT EXECUTE FUNCTION reject_checkpoint_mutation();

-- The owner provisions this independent mapping; runtime credentials cannot
-- create or edit it. No caller-controlled GUC selects trust scope.
CREATE TABLE receipt_checkpoint_logins (
    login_role NAME PRIMARY KEY,
    tenant_id TEXT NOT NULL CHECK (tenant_id <> ''),
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    login_kind TEXT NOT NULL CHECK (login_kind IN ('publisher','reader'))
);
REVOKE ALL ON TABLE receipt_checkpoint_logins FROM PUBLIC;
ALTER TABLE receipt_checkpoint_logins ENABLE ROW LEVEL SECURITY;
CREATE POLICY checkpoint_login_self ON receipt_checkpoint_logins
FOR SELECT USING (login_role = SESSION_USER);

ALTER TABLE receipt_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE receipt_checkpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY checkpoint_history_select ON receipt_checkpoints
FOR SELECT USING (
    EXISTS (SELECT 1 FROM receipt_checkpoint_logins AS login
        WHERE login.login_role = SESSION_USER
          AND login.tenant_id = receipt_checkpoints.tenant_id
          AND login.issuer = receipt_checkpoints.issuer)
);
CREATE POLICY checkpoint_history_insert ON receipt_checkpoints
FOR INSERT WITH CHECK (
    EXISTS (SELECT 1 FROM receipt_checkpoint_logins AS login
        WHERE login.login_role = SESSION_USER
          AND login.login_kind = 'publisher'
          AND login.tenant_id = receipt_checkpoints.tenant_id
          AND login.issuer = receipt_checkpoints.issuer)
);
