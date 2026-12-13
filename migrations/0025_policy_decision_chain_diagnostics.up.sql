-- 0025_policy_decision_chain_diagnostics (AR-082b, R847, R853, R855): the decision log (policy_decisions,
-- shared 0018) gains chain_diagnostics, what the Tool Gateway's PeerCall guard examined when it refused an
-- agent-to-agent hop: one JSON object per link it checked (the root, the agents, the named PeerCall, then the
-- sources it rests on), in order, the failing link last, with its kind, its id, how it failed and, for a
-- mismatch or a tier, the field or the tiers (decisionlog.ChainLink, ValidChainDiagnostics). The gateway writes
-- it with the row (decisionlog.InsertSignedTx); operators read it through GET /v1/policy-decisions/{id}; the
-- agent never sees it. It is not covered by the row's verdict signature.
--
-- A shared migration, not a governance one, because policy_decisions is a shared table and this change
-- touches nothing of a module.
--
-- Expand only: one nullable column with no default (no table rewrite, no UPDATE, so the append-only triggers
-- are not involved) and its check. The check is added NOT VALID, so this transaction does not scan
-- policy_decisions (one row per tool call) under ALTER TABLE's ACCESS EXCLUSIVE lock. Every pre-existing row
-- has chain_diagnostics NULL, so none can violate it; it binds every new row at once. No VALIDATE migration is
-- taken. A list is allowed only on a peer_call deny, as a JSON array of 1 to 16 objects of at most 4096 bytes.
ALTER TABLE policy_decisions ADD COLUMN chain_diagnostics jsonb;
ALTER TABLE policy_decisions ADD CONSTRAINT policy_decisions_chain_diagnostics CHECK (
    chain_diagnostics IS NULL
    OR (stage = 'peer_call' AND outcome = 'denied'
        AND jsonb_typeof(chain_diagnostics) = 'array'
        AND jsonb_array_length(chain_diagnostics) BETWEEN 1 AND 16
        AND octet_length(chain_diagnostics::text) <= 4096
        AND NOT jsonb_path_exists(chain_diagnostics, '$[*] ? (@.type() != "object")'))
) NOT VALID;
