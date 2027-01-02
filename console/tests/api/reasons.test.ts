import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { reasonText } from '../../lib/api/reasons';

test('reasonText covers each listed code and returns null otherwise', () => {
  const codes = ['setup_finished', 'setup_superseded', 'setup_incomplete', 'setup_step_not_skippable',
    'setup_step_not_ready', 'setup_step_needs_save', 'role_mapping_conflict', 'role_mapping_not_applicable',
    'role_mapping_no_admin', 'role_mapping_bootstrap_group', 'role_mapping_no_checker', 'role_mapping_too_large',
    'self_approval', 'conflicting_roles'];
  const messages = codes.map(reasonText);
  for (const message of messages) expect(typeof message === 'string' && message.trim().length > 0).toBe(true);
  expect(new Set(messages).size).toBe(14);
  for (const code of [undefined, '', 'unknown_code', 'constructor', '__proto__']) expect(reasonText(code)).toBeNull();
});

test('reasonText gives the exact copy for each code', () => {
  const copy: [string, string][] = [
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
    ['self_approval', 'You cannot approve your own request. Someone else must approve it.'],
    ['conflicting_roles', 'Your roles conflict with approving this request. Someone else must approve it.'],
  ];
  for (const [code, text] of copy) expect(reasonText(code), code).toBe(text);
});

test('reasonText gives the change-request refusal copy', () => {
  expect(reasonText('break_glass_renewal_cap')).toBe('This grant would run past the renewal cap, so only a security lead can approve it.');
  expect(reasonText('draft_missing')).toBe('The policy draft this change would publish no longer exists, so it cannot be approved. Reject it; the requester can propose it again.');
  expect(reasonText('classification_not_pending')).toBe('This tool version is no longer waiting for this classification, so the change cannot be approved. Reject it.');
  for (const [code, what] of [['trusted_issuer_not_applicable', 'The trusted issuers have'], ['tool_attributes_not_applicable', 'The tool or its attributes have'],
    ['sod_matrix_not_applicable', 'The separation-of-duties matrix has']]) {
    expect(reasonText(code), code).toBe(`${what} changed since this was requested, so the change cannot apply now. Reject it; the requester can propose it again.`);
  }
});

test('reasonText gives the Set up refusal copy', () => {
  const copy: [string, string][] = [
    ['classification_pending', 'Another version of this tool is waiting for its class to be approved. Add this version once that request is decided.'],
    ['endpoint_not_allowed', 'Your operator has not allowed this address. Ask them to add its host and port.'],
    ['connector_authentication_required', 'The credential is missing or was not accepted, or the certificate of the registry could not be checked. Ask your operator to check the credential this connector names.'],
    ['connector_feed_invalid', 'The registry answered with a feed that could not be read, so nothing was added.'],
    ['connector_observe_only', 'The connector tried to do more than read, so the sync was stopped and nothing was added.'],
    ['acl_exists', 'This source already has an access list. Open that list to change it.'],
  ];
  for (const [code, text] of copy) expect(reasonText(code), code).toBe(text);
});

test('the reasons file keeps one block for each Set up area', () => {
  const source = readFileSync(new URL('../../lib/api/reasons.ts', import.meta.url), 'utf8');
  for (const block of ['Tools.', 'Event subscriptions and exports.', 'Connectors.', 'Issuers and data planes.']) {
    expect(source.split(`  // ${block}\n`), block).toHaveLength(2);
  }
});
