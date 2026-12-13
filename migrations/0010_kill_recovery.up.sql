-- P3-M06-S01-T01 kill recovery: narrow, additive acknowledge/re-enable columns on the
-- append-only kill_records ledger (shared migration 10, R15/R28: next free number at
-- merge time; CX-M01-S03-T01 merged to main first and took 9 for outbox_quarantine, so
-- this migration renumbered from its original 9 to 10 -- migration 0008's own comment
-- names this task as the one bringing it -- "Append-only in v0: re-enable/ack
-- (P3-M06-S01-T01) brings its own migration").
--
-- The original kill fields (scope, scope_id, reason, expires_at, actor_principal_id,
-- idempotency_key, request_sha256) stay immutable at the privilege level: the base GRANT
-- (migration 0008) is SELECT, INSERT only. Only these six columns are ever UPDATEd, and
-- ack_at/reenabled_at/reenable_request_sha256 are each written exactly once
-- (application-level CAS on ... IS NULL), so the durable record of "what was killed" never
-- changes -- only "was it acknowledged / re-enabled" is appended. recovery_audit_event_id
-- is overwritten once more on re-enable (ack, then re-enable), always in the SAME
-- CAS-guarded UPDATE as the state transition it records, so it is never a stray write.
-- ActiveAt (internal/shared/kill/record.go) treats a re-enabled entry as inactive, so the
-- published snapshot stops denying that scope once recovery completes.
ALTER TABLE kill_records
    ADD COLUMN ack_at timestamptz,
    ADD COLUMN ack_principal_id uuid,
    ADD COLUMN reenabled_at timestamptz,
    ADD COLUMN reenable_principal_id uuid,
    ADD COLUMN reenable_request_sha256 text,
    ADD COLUMN recovery_audit_event_id uuid;

ALTER TABLE kill_records
    ADD CONSTRAINT kill_records_ack_consistent
        CHECK ((ack_at IS NULL) = (ack_principal_id IS NULL)),
    ADD CONSTRAINT kill_records_ack_after_created
        CHECK (ack_at IS NULL OR ack_at >= created_at),
    ADD CONSTRAINT kill_records_reenable_consistent
        CHECK ((reenabled_at IS NULL) = (reenable_principal_id IS NULL)),
    ADD CONSTRAINT kill_records_reenable_needs_ack
        CHECK (reenabled_at IS NULL OR (ack_at IS NOT NULL AND reenabled_at >= ack_at)),
    ADD CONSTRAINT kill_records_reenable_digest_format
        CHECK (reenable_request_sha256 IS NULL OR reenable_request_sha256 ~ '^[0-9a-f]{64}$'),
    ADD CONSTRAINT kill_records_reenable_digest_needs_reenable
        CHECK ((reenable_request_sha256 IS NULL) = (reenabled_at IS NULL)),
    ADD CONSTRAINT kill_records_recovery_audit_event_id_needed
        CHECK (recovery_audit_event_id IS NOT NULL OR (ack_at IS NULL AND reenabled_at IS NULL));

-- Column-level grant: tenancy_app may only ever set these six recovery columns, never the
-- original kill facts.
GRANT UPDATE (ack_at, ack_principal_id, reenabled_at, reenable_principal_id, reenable_request_sha256, recovery_audit_event_id)
    ON kill_records TO tenancy_app;
