-- Reverses 0029_hitl_requester_principal_type: drops the recorded requester principal type.
ALTER TABLE hitl_approval_requests DROP CONSTRAINT hitl_approval_requests_requester_type;
ALTER TABLE hitl_approval_requests DROP COLUMN requester_principal_type;
