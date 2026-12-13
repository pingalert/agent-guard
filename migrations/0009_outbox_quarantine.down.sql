-- Reverses shared migration 9 (CX-M01-S03-T01). P0 outbox_events is untouched; the
-- poisoned-flag/audit path on outbox_events keeps working with or without this table.
DROP TABLE IF EXISTS outbox_quarantine;
