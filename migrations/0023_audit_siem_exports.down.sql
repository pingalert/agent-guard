-- Reverses shared migration 23 (AR-063a): the SIEM export operations table, its triggers and the claim list.
DROP FUNCTION public.audit_siem_exports_claimable(integer);
DROP TABLE audit_siem_exports;
DROP FUNCTION audit_siem_exports_guard();
DROP FUNCTION audit_siem_exports_admit();
