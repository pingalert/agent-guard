-- Reverses shared migration 26 (AR-002b): the role bindings table and its revoke guard.
DROP TABLE role_bindings;
DROP FUNCTION role_bindings_revoke_once();
