-- Reverses 0046_trusted_issuer_signal_directory (drops the signals directory function; 0041's
-- agp_trusted_issuer_directory() is unchanged). Kept for parity only: module migrations are repaired forward,
-- and docs/runbooks/failed-migration.md allows a down only on an empty local or CI database.
DROP FUNCTION IF EXISTS agp_trusted_issuer_signal_directory();
