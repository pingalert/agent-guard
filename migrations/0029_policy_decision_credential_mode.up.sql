-- 0029_policy_decision_credential_mode (AR-015a, R1102): the decision log (policy_decisions, shared 0018) records the
-- credential the executor of a live tool call uses downstream. credential_mode is 'token_exchange' (a token the Tool
-- Gateway obtained for this call alone by an OAuth 2.0 token exchange, RFC 8693, lived at most five minutes),
-- 'dynamic_secret' (a secret leased for this call and revoked after it; AR-015b) or 'static' (a credential the executor
-- holds itself, the legacy case). standing is true for 'static' alone and false for the other two, so "no standing
-- keys" is a count over the column. The gateway's executor names the mode right before the call's allowed row is
-- written, and every row of the call from that one on carries it (decisionlog.InsertSignedTx); a row written earlier
-- (every deny), a dry run's rows and a call whose executor brokers nothing have both columns NULL. Neither column is
-- covered by the row's verdict signature.
--
-- A shared migration, not a governance one, because policy_decisions is a shared table and this change touches
-- nothing of a module.
--
-- Expand only: two nullable columns with no default (no table rewrite, no UPDATE, so the append-only triggers are not
-- involved) and their check, added NOT VALID so this transaction does not scan policy_decisions under ALTER TABLE's
-- ACCESS EXCLUSIVE lock. Every pre-existing row has both columns NULL, so none can violate it; it binds every new row
-- at once. No VALIDATE migration is taken. The check is written NULL-safe: one column without the other is refused,
-- never let through as an unknown.
ALTER TABLE policy_decisions ADD COLUMN credential_mode text;
ALTER TABLE policy_decisions ADD COLUMN standing boolean;
ALTER TABLE policy_decisions ADD CONSTRAINT policy_decisions_credential_mode CHECK (
    (credential_mode IS NULL AND standing IS NULL)
    OR (credential_mode IS NOT NULL AND standing IS NOT NULL
        AND credential_mode IN ('token_exchange', 'dynamic_secret', 'static')
        AND standing = (credential_mode = 'static'))
) NOT VALID;
