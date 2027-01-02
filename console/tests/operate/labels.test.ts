import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { AGENT_STATE, APPROVAL_STATE, badgeOf, COVERAGE_STATUS, KILL_STATUS, PEER_CALL_STATE, RUN_STATE, SCOPE_TEXT } from '../../areas/operate/labels';

test('badgeOf maps an unknown value to pending with its text', () => {
  for (const value of ['paused', 'constructor']) expect(badgeOf(RUN_STATE, value)).toEqual({ status: 'pending', label: value });
  expect(badgeOf(RUN_STATE, 'taint_lost')).toEqual({ status: 'tainted', label: 'Taint lost' });
});

test('operate states map to their badges', () => {
  expect(RUN_STATE).toEqual({
    running: { status: 'pending', label: 'Running' },
    succeeded: { status: 'allowed', label: 'Succeeded' },
    failed: { status: 'denied', label: 'Failed' },
    cancelled: { status: 'denied', label: 'Cancelled' },
    taint_lost: { status: 'tainted', label: 'Taint lost' },
  });
  expect(KILL_STATUS).toEqual({
    engaged: { status: 'killed', label: 'Engaged' },
    acknowledged: { status: 'killed', label: 'Acknowledged' },
    reenabled: { status: 'allowed', label: 'Re-enabled' },
    expired: { status: 'pending', label: 'Expired' },
  });
  expect(APPROVAL_STATE).toEqual({
    pending: { status: 'held', label: 'Waiting' },
    approved: { status: 'allowed', label: 'Approved' },
    denied: { status: 'denied', label: 'Denied' },
    expired: { status: 'pending', label: 'Expired' },
  });
  expect(PEER_CALL_STATE).toEqual({
    active: { status: 'allowed', label: 'Active' },
    suspended: { status: 'killed', label: 'Suspended by a kill' },
    revoked: { status: 'denied', label: 'Revoked' },
    expired: { status: 'pending', label: 'Expired' },
  });
  expect(AGENT_STATE).toEqual({
    active: { status: 'allowed', label: 'Active' },
    suspended_pending_sponsor: { status: 'held', label: 'Needs a sponsor' },
  });
  expect(COVERAGE_STATUS).toEqual({
    current: { status: 'allowed', label: 'Current' },
    stale: { status: 'pending', label: 'Stale' },
    never_reported: { status: 'pending', label: 'Never reported' },
    unknown: { status: 'pending', label: 'Unknown' },
  });
});

test('the kill scopes read as words', () => {
  expect(SCOPE_TEXT).toEqual({ agent_version: 'Agent version', agent: 'Agent', tool: 'Tool', purpose: 'Purpose', tenant: 'Whole organisation' });
  const source = readFileSync(new URL('../../areas/operate/labels.ts', import.meta.url), 'utf8');
  expect(source.match(/^import .*$/gm)).toEqual(["import type { Status } from '../../design';"]);
});
