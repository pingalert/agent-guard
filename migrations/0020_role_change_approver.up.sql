-- AR-040a (AH-0093), shared 0020: the role vocabulary gains change-approver, the checker of every
-- maker-checker kind (R633 D1), and security-lead, which the RBAC matrix has held since P4-M06-S01-T01
-- but 0002 never seeded. role_definitions is install-scoped vocabulary (no tenant data); the RBAC
-- matrix (internal/shared/rbac) stays the authority. Expand only; idempotent.
INSERT INTO role_definitions (name) VALUES ('change-approver'), ('security-lead') ON CONFLICT (name) DO NOTHING;
