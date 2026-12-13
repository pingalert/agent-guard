-- Reverses shared migration 30 (AR-063b): the audit stream cursors and their triggers. Every stream position is
-- lost; an ocsf subscription left active then streams nothing (the publisher finds no cursor). Delete the ocsf
-- subscriptions, or roll outbox-publisher and control-api back first.
DROP TABLE audit_stream_cursors;
DROP FUNCTION audit_stream_cursors_guard();
DROP FUNCTION audit_stream_cursors_admit();
