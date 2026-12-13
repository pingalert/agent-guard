REVOKE UPDATE (ack_at, ack_principal_id, reenabled_at, reenable_principal_id, reenable_request_sha256, recovery_audit_event_id)
    ON kill_records FROM tenancy_app;

ALTER TABLE kill_records
    DROP CONSTRAINT kill_records_recovery_audit_event_id_needed,
    DROP CONSTRAINT kill_records_reenable_digest_needs_reenable,
    DROP CONSTRAINT kill_records_reenable_digest_format,
    DROP CONSTRAINT kill_records_reenable_needs_ack,
    DROP CONSTRAINT kill_records_reenable_consistent,
    DROP CONSTRAINT kill_records_ack_after_created,
    DROP CONSTRAINT kill_records_ack_consistent;

ALTER TABLE kill_records
    DROP COLUMN recovery_audit_event_id,
    DROP COLUMN reenable_request_sha256,
    DROP COLUMN reenable_principal_id,
    DROP COLUMN reenabled_at,
    DROP COLUMN ack_principal_id,
    DROP COLUMN ack_at;
