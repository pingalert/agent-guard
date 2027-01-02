-- Reverses shared migration 36: the recorded sign-in principals. The cleared names are not restored: they were copies
-- of the user names, which principals still holds.
DROP TABLE login_principals;
