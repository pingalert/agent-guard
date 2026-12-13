-- AR-046b (AH-0112), governance 0036: a kill that stops an agent suspends the agent's outbound PeerCalls
-- until the kill is re-enabled (docs/context/04_architecture_review_2026-11.md, AR-046).
--
-- a2a_peer_calls gains the state suspended and suspended_at, set exactly while a row is suspended. The
-- kill service (internal/shared/kill) suspends, in the engage transaction, every active, unexpired
-- PeerCall whose caller is the agent an agent kill names (or the agent an agent_version kill's version belongs to,
-- AR-047a), and restores them in the re-enable transaction once no other live kill names that agent. The
-- Tool Gateway's PeerCallGuard denies a suspended PeerCall and every hop resting on it. Transitions:
--   active    -> suspended | revoked
--   suspended -> active | revoked
--   revoked      terminal
-- Rows are never deleted. tenancy_app may also update suspended_at.
--
-- Expand only: existing rows are active or revoked with suspended_at NULL, which the new CHECK admits. An
-- older control-api neither suspends nor restores; an older gateway denies a suspended row as inactive.
ALTER TABLE a2a_peer_calls ADD COLUMN suspended_at timestamptz;
ALTER TABLE a2a_peer_calls DROP CONSTRAINT a2a_peer_calls_state;
ALTER TABLE a2a_peer_calls ADD CONSTRAINT a2a_peer_calls_state CHECK (state IN ('active', 'suspended', 'revoked')
    AND (state = 'revoked') = (revoked_at IS NOT NULL)
    AND (state = 'suspended') = (suspended_at IS NOT NULL));

-- The kill service finds an agent's active, unexpired outbound PeerCalls by caller, under tenant RLS.
CREATE INDEX a2a_peer_calls_caller ON a2a_peer_calls (tenant_id, caller_agent_id, state, expires_at);

CREATE OR REPLACE FUNCTION agp_a2a_peer_call_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'a2a peer calls are retained' USING ERRCODE = '40001';
    END IF;
    IF NOT ((OLD.state = 'active' AND NEW.state IN ('suspended', 'revoked'))
            OR (OLD.state = 'suspended' AND NEW.state IN ('active', 'revoked'))) THEN
        RAISE EXCEPTION 'a2a peer call state transition not allowed' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$;

GRANT UPDATE (suspended_at) ON a2a_peer_calls TO tenancy_app;
