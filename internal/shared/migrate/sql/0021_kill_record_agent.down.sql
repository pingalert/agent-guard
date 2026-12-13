-- Reverses shared migration 21 (AR-047a): kills keep every other column.
ALTER TABLE kill_records DROP CONSTRAINT kill_records_agent_id_scope;
ALTER TABLE kill_records DROP COLUMN agent_id;
