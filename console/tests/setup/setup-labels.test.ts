import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import * as govern from '../../areas/govern/payloads';
import { CONNECTOR_TEXT } from '../../areas/operate/agents';
import { badgeOf } from '../../areas/operate/labels';
import { textOf } from '../../areas/setup/roles';
import * as labels from '../../areas/setup/setup-labels';
import { STATUSES } from '../../design/status';

test('every delivery stream export and classification code has fixed copy and an unknown one falls back to plain text', () => {
  const badges = [
    [labels.CLASSIFICATION_STATE, { legacy: 'pending', declared: 'allowed', pending_classification: 'held', approved: 'allowed' }],
    [labels.SUBSCRIPTION_STATE, { active: 'allowed', deleted: 'denied' }],
    [labels.DELIVERY_STATE, { pending: 'pending', delivered: 'allowed', dead: 'denied' }],
    [labels.STREAM_STATE, { active: 'allowed', halted: 'denied' }],
    [labels.EXPORT_STATE, { queued: 'pending', running: 'pending', succeeded: 'allowed', failed: 'denied' }],
    [labels.DATA_PLANE_STATE, { active: 'allowed', retired: 'denied' }],
  ] as const;
  for (const [map, statuses] of badges) {
    expect(Object.fromEntries(Object.entries(map).map(([value, badge]) => [value, badge.status]))).toEqual(statuses);
    for (const [value, badge] of Object.entries(map)) {
      expect(STATUSES, value).toContain(badge.status);
      expect(badge.label, value).toMatch(/^[A-Z][^_<>]*$/);
    }
    for (const value of ['later_state', 'constructor', '__proto__']) expect(badgeOf(map, value), value).toEqual({ status: 'pending', label: value });
  }
  const texts: [Readonly<Record<string, string>>, string[]][] = [
    [labels.CLASSIFICATION_STATE_TEXT, ['legacy', 'declared', 'pending_classification', 'approved']],
    [labels.FORMAT_TEXT, ['cloudevents', 'ocsf', 'sentinel', 'secops']],
    [labels.DELIVERY_REASON_TEXT, ['receiver_unavailable', 'receiver_rejected', 'redirect_refused', 'address_refused', 'endpoint_refused',
      'secret_unavailable', 'subscription_deleted', 'outbox_row_missing', 'invalid_event']],
    [labels.EXPORT_FAILURE_TEXT, ['endpoint_not_allowed', 'secret_unavailable', 'delivery_rejected', 'deadline_exceeded', 'tenant_not_active']],
    [labels.CONNECTOR_KIND_TEXT, ['http_inventory', 'aws_agent_registry', 'google_agent_registry']],
    [labels.QUARANTINE_REASON_TEXT, ['invalid_feed', 'kind_mismatch', 'too_many_items', 'missing_field', 'invalid_field', 'credential_like_content',
      'duplicate_item']],
  ];
  for (const [table, codes] of texts) {
    expect(Object.keys(table)).toEqual(codes);
    for (const text of Object.values(table)) expect(text).toMatch(/^[A-Z][^_<>]*$/);
    expect(new Set(Object.values(table)).size).toBe(codes.length);
    for (const code of ['later_code', 'constructor', '__proto__']) expect(textOf(table, code, code)).toBe(code);
  }
});

test('the setup labels say what a waiting version means and who acts on a failure', () => {
  expect(labels.CLASSIFICATION_STATE.pending_classification).toEqual({ status: 'held', label: 'Waiting for approval' });
  expect(labels.CLASSIFICATION_STATE_TEXT.pending_classification).toBe('The gateway treats this version as high risk and irreversible until a second person approves its class.');
  expect(labels.CLASSIFICATION_STATE_TEXT.declared).toBe("This class needed no approval, because it does not lower the tool's risk class.");
  expect(labels.PINNED_WAITING_TEXT).toBe('The gateway refuses every call of this version until a second person approves it.');
  expect(labels.DELIVERY_STATE.dead.label).toBe('Failed');
  expect(labels.DELIVERY_REASON_TEXT.receiver_rejected).toBe('The receiver refused it.');
  expect(labels.DELIVERY_REASON_TEXT.secret_unavailable).toBe('The named secret could not be read. Ask your operator to check it.');
  expect(labels.EXPORT_FAILURE_TEXT.tenant_not_active).toBe('This organisation was not active, so the export stopped.');
  expect(labels.STALE_HEARTBEAT_TEXT).toBe('No recent heartbeat');
});

test('the setup labels reuse the Govern and Operate words and stay safe for the browser', () => {
  expect(labels.RISK_TEXT).toBe(govern.RISK_TEXT);
  expect(labels.REVERSIBILITY_TEXT).toBe(govern.REVERSIBILITY_TEXT);
  expect(labels.CLASSIFICATION_TEXT).toBe(govern.CLASSIFICATION_TEXT);
  for (const [kind, text] of Object.entries(labels.CONNECTOR_KIND_TEXT)) expect(text, kind).toBe(CONNECTOR_TEXT[kind]);
  const source = readFileSync(new URL('../../areas/setup/setup-labels.ts', import.meta.url), 'utf8');
  expect(source.match(/from '[^']+'/g)).toEqual(["from '../operate/labels'", "from '../govern/payloads'"]);
});
