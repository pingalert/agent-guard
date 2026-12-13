-- Reverses 0020_role_change_approver. Kept for parity: shared downs run only on an empty local or CI database.
DELETE FROM role_definitions WHERE name IN ('change-approver', 'security-lead');
