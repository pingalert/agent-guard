-- Reverses shared migration 33 (console P0-5): the setup state, its guard and the late-setup guard on role_mappings.
-- The runner applies a down migration only in local or CI, and only of shared version 1 (runner.go ValidateDown):
-- this file serves local and CI resets and the migration tests. Production rolls back by reverting the code and
-- keeps 0033 (repair forward); after a down every tenant's setup would read open again.
DROP TRIGGER role_mappings_setup_guard ON role_mappings;
DROP FUNCTION role_mappings_setup_guard();
DROP TABLE setup_state;
DROP FUNCTION setup_state_guard();
