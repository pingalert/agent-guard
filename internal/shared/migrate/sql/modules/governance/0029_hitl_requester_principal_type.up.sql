-- F-0216 (batch D2), governance 0029: the requester's principal type on an approval request.
-- The worker mints an agent credential for a resumed call only for an approval an agent filed;
-- until now that rested on the create rule alone (an AGENT-typed envelope is accepted only from
-- a caller authenticated as that agent). The row now records the type the requester was
-- authenticated as ('agent', 'user' or 'service'), written once at insert (the application
-- role has UPDATE on the decision and resume columns only, 0010), and the mint requires 'agent'.
--
-- Expand only: one nullable column. Backfill rule: none. A row filed before this migration
-- keeps NULL, which means "type not recorded"; it stays readable, decidable and resumable, but
-- gets no agent credential at resume (fail closed, local environment only), because the type
-- cannot be derived from the row (the envelope lives in the object store, not in SQL).
ALTER TABLE hitl_approval_requests ADD COLUMN requester_principal_type text;

ALTER TABLE hitl_approval_requests ADD CONSTRAINT hitl_approval_requests_requester_type
    CHECK (requester_principal_type IS NULL OR requester_principal_type IN ('agent', 'user', 'service'));
