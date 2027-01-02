const TEXT = new Map<string, string>([
  ['setup_finished', 'Setup is already finished.'],
  ['setup_superseded', 'An approved change request has changed the role mapping, so it can now be changed only through change requests.'],
  ['setup_incomplete', 'Some setup steps are not done yet.'],
  ['setup_step_not_skippable', 'This step cannot be skipped.'],
  ['setup_step_not_ready', 'This step is not ready to be marked done yet.'],
  ['setup_step_needs_save', 'Save the role mapping before marking this step done.'],
  ['role_mapping_conflict', 'Someone else changed the role mapping since you loaded it. Reload to see the latest version.'],
  ['role_mapping_not_applicable', 'The role mapping has changed since this change was based on it. Reload and try again.'],
  ['role_mapping_no_admin', 'The mapping must give at least one group the admin role.'],
  ['role_mapping_bootstrap_group', 'The bootstrap admin group is always admin and cannot be mapped.'],
  ['role_mapping_no_checker', 'The mapping must give at least one group the change-approver role, or no later change could be approved.'],
  ['role_mapping_too_large', 'The role mapping is too large. Remove some entries and try again.'],
  // Context access.
  ['acl_version_conflict', 'Someone else changed this access list since you loaded it. Reload to see the latest version, then make your change again.'],
  ['acl_exists', 'This source already has an access list. Open that list to change it.'],
  ['self_approval', 'You cannot approve your own request. Someone else must approve it.'],
  ['conflicting_roles', 'Your roles conflict with approving this request. Someone else must approve it.'],
  ['run_ended', 'The agent run has ended, so this call will never run. The request has expired.'],
  ['arguments_integrity_failed', 'The stored arguments no longer match this request, so they cannot be shown.'],
  ['resume_failed', 'The call was approved but could not be resumed, so it has no result.'],
  ['approval_denied', 'The request was denied, so the call never ran and has no result.'],
  ['approval_expired', 'The request expired, so the call never ran and has no result.'],
  ['result_unavailable', 'The result of this call is not available.'],
  // Change-request decisions.
  ['break_glass_renewal_cap', 'This grant would run past the renewal cap, so only a security lead can approve it.'],
  ['draft_missing', 'The policy draft this change would publish no longer exists, so it cannot be approved. Reject it; the requester can propose it again.'],
  ['classification_not_pending', 'This tool version is no longer waiting for this classification, so the change cannot be approved. Reject it.'],
  ['trusted_issuer_not_applicable', 'The trusted issuers have changed since this was requested, so the change cannot apply now. Reject it; the requester can propose it again.'],
  ['tool_attributes_not_applicable', 'The tool or its attributes have changed since this was requested, so the change cannot apply now. Reject it; the requester can propose it again.'],
  ['sod_matrix_not_applicable', 'The separation-of-duties matrix has changed since this was requested, so the change cannot apply now. Reject it; the requester can propose it again.'],
  // Tools.
  ['classification_pending', 'Another version of this tool is waiting for its class to be approved. Add this version once that request is decided.'],
  // Event subscriptions and exports.
  ['endpoint_not_allowed', 'Your operator has not allowed this address. Ask them to add its host and port.'],
  // Connectors.
  ['connector_authentication_required', 'The credential is missing or was not accepted, or the certificate of the registry could not be checked. Ask your operator to check the credential this connector names.'],
  ['connector_feed_invalid', 'The registry answered with a feed that could not be read, so nothing was added.'],
  ['connector_observe_only', 'The connector tried to do more than read, so the sync was stopped and nothing was added.'],
  // Issuers and data planes.
]);

export function reasonText(reason: string | undefined): string | null {
  return reason === undefined ? null : TEXT.get(reason) ?? null;
}
