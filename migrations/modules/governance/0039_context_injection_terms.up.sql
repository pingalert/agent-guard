-- AR-021b (AH-0118), governance 0039: per-source injection threshold and on_injection action for the context
-- firewall (docs/context/04_architecture_review_2026-11.md, AR-021).
--
-- context_source_acls gains injection_threshold (1..100, the 0..100 scale of the injection score; default 70,
-- the platform's injection.Threshold) and on_injection (deny | quarantine | label; default deny). The retrieval
-- proxy (internal/exec/contextfw) applies them to every chunk of the source: a chunk whose score reaches the
-- threshold denies the retrieval (deny), is delivered with the injection-suspect taint label (quarantine), or is
-- delivered marked injection_suspect with its taint unchanged (label). No platform policy acts on that label yet
-- (F-0664), so today quarantine forwards the chunk to the destination just as label does and only records the
-- label. Scanner failures deny whatever the action.
-- context_retrievals records the terms the authorization carried, so an idempotent replay returns them and the
-- row stays the record of what applied; its rows stay immutable.
--
-- Expand only. Existing ACLs and retrievals take the defaults, which are today's behaviour (deny at 70). The
-- defaults stay: an older control-api that names neither column inserts today's behaviour. tenancy_app may also
-- update the two ACL columns.
ALTER TABLE context_source_acls ADD COLUMN injection_threshold integer NOT NULL DEFAULT 70;
ALTER TABLE context_source_acls ADD COLUMN on_injection text NOT NULL DEFAULT 'deny';
ALTER TABLE context_source_acls ADD CONSTRAINT context_source_acls_injection CHECK (injection_threshold BETWEEN 1 AND 100 AND on_injection IN ('deny', 'quarantine', 'label'));

ALTER TABLE context_retrievals ADD COLUMN injection_threshold integer NOT NULL DEFAULT 70;
ALTER TABLE context_retrievals ADD COLUMN on_injection text NOT NULL DEFAULT 'deny';
ALTER TABLE context_retrievals ADD CONSTRAINT context_retrievals_injection CHECK (injection_threshold BETWEEN 1 AND 100 AND on_injection IN ('deny', 'quarantine', 'label'));

GRANT UPDATE (injection_threshold, on_injection) ON context_source_acls TO tenancy_app;
