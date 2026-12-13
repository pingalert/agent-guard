-- Reverses 0036_a2a_peer_call_suspension. Kept for parity only: module migrations are repaired forward, and
-- docs/runbooks/failed-migration.md allows a down only on an empty local or CI database. A suspended row makes
-- the restored 0007 CHECK fail, so the down refuses instead of reviving or revoking it.
REVOKE UPDATE (suspended_at) ON a2a_peer_calls FROM tenancy_app;
CREATE OR REPLACE FUNCTION agp_a2a_peer_call_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'a2a peer calls are retained' USING ERRCODE = '40001';
    END IF;
    IF OLD.state <> 'active' OR NEW.state <> 'revoked' OR NEW.revoked_at IS NULL THEN
        RAISE EXCEPTION 'a2a peer call state transition not allowed' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;
DROP INDEX IF EXISTS a2a_peer_calls_caller;
ALTER TABLE a2a_peer_calls DROP CONSTRAINT a2a_peer_calls_state;
ALTER TABLE a2a_peer_calls DROP COLUMN suspended_at;
ALTER TABLE a2a_peer_calls ADD CONSTRAINT a2a_peer_calls_state CHECK (state IN ('active', 'revoked') AND (state = 'revoked') = (revoked_at IS NOT NULL));
