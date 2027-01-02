import { readFileSync } from 'node:fs';
import { renderToStaticMarkup } from 'react-dom/server';
import { expect, test } from 'vitest';
import {
  ACTOR_KIND, actorKindText, CHAIN_RESULT_TEXT, DECISION_OUTCOME, fixedText, HASH_CHECK, NOT_VERIFIED, REPLAY_REASON_TEXT,
  REPORT_VERIFY_TEXT, SIGNATURE_STATE, STAGE_TEXT, VERDICT_VERIFY_TEXT, verifyBadge,
} from '../../areas/audit/labels';
import { StatusBadge } from '../../design/components/StatusBadge';
import { statusMeta } from '../../design/status';

const VERDICT_REASONS = ['verified', 'retired_key', 'unsigned', 'unknown_key', 'key_expired', 'invalid_signature', 'verdict_key_unavailable',
  'verdict_v1_retired', 'key_tenant_mismatch'];
const REPORT_REASONS = ['verified', 'retired_key', 'unsigned', 'manifest_mismatch', 'tenant_mismatch', 'unknown_key', 'key_expired',
  'invalid_signature', 'invalid_body'];

test('verifyBadge is allowed only for verified and retired_key', () => {
  expect(verifyBadge(true, 'verified')).toEqual({ status: 'allowed', label: 'Verified' });
  expect(verifyBadge(true, 'retired_key')).toEqual({ status: 'allowed', label: 'Verified with a retired key' });
  expect(verifyBadge(false, 'unsigned')).toEqual({ status: 'pending', label: 'Not signed' });
  for (const reason of [...VERDICT_REASONS, ...REPORT_REASONS, 'constructor', 'later_reason']) {
    if (['verified', 'retired_key', 'unsigned'].includes(reason)) continue;
    expect(verifyBadge(false, reason), reason).toEqual({ status: 'denied', label: 'Not verified' });
    expect(verifyBadge(true, reason), reason).toEqual({ status: 'denied', label: 'Not verified' });
  }
  for (const reason of ['verified', 'retired_key']) expect(verifyBadge(false, reason), reason).toEqual(NOT_VERIFIED);
});

test('badges keep the status icon in light and dark', () => {
  const badges = [...Object.values(DECISION_OUTCOME), ...Object.values(HASH_CHECK), ...Object.values(SIGNATURE_STATE), NOT_VERIFIED];
  expect(badges).toHaveLength(11);
  for (const theme of ['light', 'dark']) {
    for (const badge of badges) {
      const html = renderToStaticMarkup(<div data-theme={theme}><StatusBadge status={badge.status} label={badge.label} /></div>);
      expect(html).toContain(`class="ag-badge ag-status-${badge.status}"`);
      expect(html).toContain(`data-icon="${statusMeta(badge.status).icon}"`);
      expect(html).toContain(`>${badge.label}</span>`);
      expect(html).not.toContain('style=');
    }
  }
});

test('audit labels cover the values the API sends', () => {
  expect(DECISION_OUTCOME).toEqual({
    allowed: { status: 'allowed', label: 'Allowed' },
    denied: { status: 'denied', label: 'Denied' },
    failed: { status: 'denied', label: 'Failed' },
    flagged: { status: 'pending', label: 'Flagged' },
    steered: { status: 'pending', label: 'Steered' },
  });
  expect(HASH_CHECK).toEqual({ true: { status: 'allowed', label: 'Verified' }, false: { status: 'denied', label: 'Does not verify' } });
  expect(Object.keys(STAGE_TEXT)).toEqual(['identity', 'run_token', 'run_taint', 'guardrail', 'capability', 'arguments', 'policy', 'delegation',
    'risk', 'approval', 'pre_approval', 'autonomy', 'peer_call', 'bundle', 'kill', 'observe', 'executor', 'sanitize']);
  expect(Object.keys(CHAIN_RESULT_TEXT)).toEqual(['ok', 'is_agent', 'not_live', 'missing', 'unknown', 'mismatch', 'suspended', 'revoked',
    'expired', 'not_yet_valid', 'tier', 'invalid']);
  expect(Object.keys(VERDICT_VERIFY_TEXT)).toEqual(VERDICT_REASONS);
  expect(Object.keys(REPORT_VERIFY_TEXT)).toEqual(REPORT_REASONS);
  expect(Object.keys(REPLAY_REASON_TEXT)).toEqual([...VERDICT_REASONS, 'input_unavailable', 'signature_invalid',
    'recorded_policy_unavailable', 'policy_sandbox_unavailable', 'stage_not_replayed', 'stage_outcome_mismatch']);
  for (const map of [STAGE_TEXT, CHAIN_RESULT_TEXT, VERDICT_VERIFY_TEXT, REPORT_VERIFY_TEXT, REPLAY_REASON_TEXT]) {
    for (const text of Object.values(map)) expect(text).toMatch(/^[A-Z][^_<>]*$/);
  }
  expect(STAGE_TEXT.peer_call).toBe('Peer call chain');
  expect(REPORT_VERIFY_TEXT.manifest_mismatch).toBe('The report has changed since it was exported: its contents do not match its manifest.');
  expect(REPLAY_REASON_TEXT.key_expired).toBe(VERDICT_VERIFY_TEXT.key_expired);
  expect(fixedText(STAGE_TEXT, 'kill')).toBe('Kill switch');
  for (const value of ['later_stage', 'constructor', 'toString']) expect(fixedText(STAGE_TEXT, value), value).toBeNull();
  expect(ACTOR_KIND).toEqual({ principal: 'Person', service: 'Service', system: 'System' });
  expect(['principal', 'service', 'system', 'agent', 'constructor', ''].map(actorKindText))
    .toEqual(['Person', 'Service', 'System', 'Other', 'Other', 'Other']);
  const source = readFileSync(new URL('../../areas/audit/labels.ts', import.meta.url), 'utf8');
  expect(source.match(/^import .*$/gm)).toEqual(["import type { Badge } from '../operate/labels';"]);
});
