import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import {
  CHANGE_STATE, DELEGATION_STATE, DRAFT_STATE, EXECUTION_STATE, LISTING_STATE, PROPOSAL_STATE, SIGNATURE_STATUS, SPONSOR_STATUS,
} from '../../areas/govern/labels';
import { badgeOf } from '../../areas/operate/labels';
import { STATUSES } from '../../design/status';

test('badgeOf maps each Govern state and an unknown one to pending with its text', () => {
  expect(CHANGE_STATE).toEqual({ pending: { status: 'held', label: 'Waiting' }, approved: { status: 'allowed', label: 'Approved' },
    rejected: { status: 'denied', label: 'Rejected' }, expired: { status: 'pending', label: 'Expired' } });
  expect(EXECUTION_STATE).toEqual({ waiting: { status: 'pending', label: 'Not applied yet' }, executed: { status: 'allowed', label: 'Applied' },
    recorded: { status: 'allowed', label: 'Recorded' }, failed: { status: 'denied', label: 'Not applied' } });
  expect(DRAFT_STATE).toEqual({ draft: { status: 'pending', label: 'Draft' }, proposed: { status: 'held', label: 'Proposed' },
    published: { status: 'allowed', label: 'Published' } });
  expect(SIGNATURE_STATUS).toEqual({ verified: { status: 'allowed', label: 'Signature verified' },
    invalid: { status: 'denied', label: 'Signature does not verify' }, unknown_key: { status: 'pending', label: 'Signed with an unknown key' },
    not_configured: { status: 'pending', label: 'Signature checking not set up' } });
  expect(PROPOSAL_STATE).toEqual({ pending: { status: 'held', label: 'Waiting' }, open: { status: 'held', label: 'Open' },
    approved: { status: 'allowed', label: 'Approved' }, converted: { status: 'allowed', label: 'Added to a draft' },
    rejected: { status: 'denied', label: 'Rejected' }, dismissed: { status: 'denied', label: 'Dismissed' }, expired: { status: 'pending', label: 'Expired' } });
  expect(DELEGATION_STATE).toEqual({ active: { status: 'allowed', label: 'Active' }, revoked: { status: 'denied', label: 'Revoked' },
    expired: { status: 'pending', label: 'Expired' } });
  expect(SPONSOR_STATUS).toEqual({ ok: { status: 'allowed', label: 'Sponsored' }, orphan: { status: 'held', label: 'No sponsor' } });
  expect(LISTING_STATE).toEqual({ pending: { status: 'held', label: 'Waiting for approval' }, approved: { status: 'allowed', label: 'Approved' } });
  const maps = [CHANGE_STATE, EXECUTION_STATE, DRAFT_STATE, SIGNATURE_STATUS, PROPOSAL_STATE, DELEGATION_STATE, SPONSOR_STATUS, LISTING_STATE];
  for (const map of maps) {
    for (const [value, badge] of Object.entries(map)) {
      expect(STATUSES, value).toContain(badge.status);
      expect(badge.label, value).toMatch(/^[A-Z][^_<>]*$/);
      expect(badgeOf(map, value)).toBe(badge);
    }
    for (const value of ['later_state', 'constructor', '__proto__', 'toString']) expect(badgeOf(map, value), value).toEqual({ status: 'pending', label: value });
  }
  const source = readFileSync(new URL('../../areas/govern/labels.ts', import.meta.url), 'utf8');
  expect(source.match(/^import .*$/gm)).toEqual(["import type { Badge } from '../operate/labels';"]);
});
