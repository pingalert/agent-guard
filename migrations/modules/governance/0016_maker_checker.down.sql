DROP INDEX IF EXISTS hitl_approval_requests_call;
DROP TABLE IF EXISTS hitl_approval_co_approvals;
DROP TABLE IF EXISTS tool_high_consequence;
DROP TABLE IF EXISTS sod_change_requests;
DROP FUNCTION IF EXISTS agp_hitl_co_approval_guard();
DROP FUNCTION IF EXISTS agp_tool_high_consequence_guard();
DROP FUNCTION IF EXISTS agp_sod_change_request_guard();
