import { expect, test } from 'vitest';
import { errorOutcome, readOutcome } from '../../lib/api/errors';

test('maps 400 with field details to field', () => {
  expect(errorOutcome(400, { details: ['field:name', 'field:<b>', 'other'] }))
    .toEqual({ kind: 'field', fields: { name: 'invalid' } });
});

test('drops a malformed field name', () => {
  expect(errorOutcome(400, { details: ['field:<b>', 'field:__proto__', ['field:name']] }))
    .toEqual({ kind: 'field', fields: {} });
});

test('maps 403 to forbidden with a well-formed capability', () => {
  expect(errorOutcome(403, { details: ['other', 'capability:agent.manage'] }))
    .toEqual({ kind: 'forbidden', capability: 'agent.manage', reason: 'other' });
});

test('reads the feature id on a 403', () => {
  expect(errorOutcome(403, { details: ['feature:oversight.maker_checker'] }))
    .toStrictEqual({ kind: 'forbidden', feature: 'oversight.maker_checker' });
  expect(errorOutcome(403, { details: ['feature:Bad<b>'] })).toStrictEqual({ kind: 'forbidden' });
});

test('reads the first detail as the reason on 400 403 409 and 412', () => {
  expect(errorOutcome(409, { details: ['setup_finished'] })).toStrictEqual({ kind: 'conflict', reason: 'setup_finished' });
  expect(errorOutcome(412, { details: ['role_mapping_not_applicable'] }))
    .toStrictEqual({ kind: 'conflict', reason: 'role_mapping_not_applicable' });
  expect(errorOutcome(400, { details: ['role_mapping_too_large'] }))
    .toStrictEqual({ kind: 'field', fields: {}, reason: 'role_mapping_too_large' });
  expect(errorOutcome(403, { details: ['self_approval'] })).toStrictEqual({ kind: 'forbidden', reason: 'self_approval' });
  expect(errorOutcome(409, { details: ['step:scim', 'setup_finished'] })).toStrictEqual({ kind: 'conflict', steps: ['scim'] });
  expect(errorOutcome(409, { details: [null, 'setup_finished'] })).toStrictEqual({ kind: 'conflict' });
});

test('reads a reason=name detail as the reason', () => {
  expect(errorOutcome(409, { details: ['reason=run_ended'] })).toStrictEqual({ kind: 'conflict', reason: 'run_ended' });
  expect(errorOutcome(403, { details: ['reason=self_approval'] })).toStrictEqual({ kind: 'forbidden', reason: 'self_approval' });
  for (const value of ['reason=', 'reason=Run_ended', 'reason=reason=run_ended', 'reasons=run_ended', ' reason=run_ended']) {
    expect(errorOutcome(409, { details: [value] }), value).toStrictEqual({ kind: 'conflict' });
  }
});

test('reads step entries in order', () => {
  expect(errorOutcome(409, { details: ['setup_incomplete', 'step:identity', 'step:scim', 'step:licence', 'step:Bad'] }))
    .toStrictEqual({ kind: 'conflict', reason: 'setup_incomplete', steps: ['identity', 'scim', 'licence'] });
});

test('ignores a reason with capitals spaces or over 64 characters', () => {
  for (const value of ['Setup_finished', 'setup finished', '1setup', 'a' + 'b'.repeat(64)]) {
    expect(errorOutcome(409, { details: [value] })).toStrictEqual({ kind: 'conflict' });
  }
  const reason = 'a' + 'b'.repeat(63);
  expect(errorOutcome(409, { details: [reason] })).toStrictEqual({ kind: 'conflict', reason });
});

test('429 is retry with rateLimited', () => {
  const requestId = '01890000-0000-7000-8000-000000000001';
  expect(errorOutcome(429, null)).toStrictEqual({ kind: 'retry', rateLimited: true });
  expect(errorOutcome(429, { request_id: requestId })).toStrictEqual({ kind: 'retry', rateLimited: true, requestId });
  expect(errorOutcome(503, { request_id: requestId })).toStrictEqual({ kind: 'retry', requestId });
});

test('drops a malformed capability', () => {
  expect(errorOutcome(403, { details: ['capability:Drop <b>x</b>'] })).toStrictEqual({ kind: 'forbidden' });
});

for (const [status, kind] of [[401, 'unauthenticated'], [404, 'not_found'], [409, 'conflict'],
  [412, 'conflict']] as const) {
  test(`maps ${status} to ${kind}`, () => {
    expect(errorOutcome(status, null)).toEqual({ kind });
  });
}

test('maps 500 and 503 to retry', () => {
  for (const status of [500, 503]) expect(errorOutcome(status, {})).toEqual({ kind: 'retry' });
});

test('keeps a well-formed request id', () => {
  const requestId = '01912345-abcd-7abc-8def-0123456789ab';
  expect(errorOutcome(503, { request_id: requestId })).toEqual({ kind: 'retry', requestId });
});

test('omits an empty or malformed request id', () => {
  for (const request_id of ['', 'not-a-uuid', '01912345-abcd-4abc-8def-0123456789ab']) {
    expect(errorOutcome(500, { request_id })).toStrictEqual({ kind: 'retry' });
  }
});

test('never copies ErrorV1.message into the outcome', () => {
  for (const status of [400, 401, 403, 404, 409, 412, 429, 500]) {
    const result = errorOutcome(status, { message: 'SECRET-TEXT', details: ['field:name', 'SECRET'] });
    expect(JSON.stringify(result)).not.toContain('SECRET');
  }
});

test('reads an empty 2xx body as null', async () => {
  expect(await readOutcome(new Response(null, { status: 204 }))).toEqual({ kind: 'ok', data: null });
});

test('uses status even without JSON', async () => {
  for (const status of [200, 302, 405, 413, 503]) {
    expect(await readOutcome(new Response('bad', { status }))).toEqual({ kind: 'retry' });
  }
  expect(await readOutcome(new Response('bad', { status: 401 }))).toEqual({ kind: 'unauthenticated' });
  expect(await readOutcome(Response.error())).toEqual({ kind: 'retry' });
});

test('a 403 takes the first feature id', () => {
  expect(errorOutcome(403, { details: ['feature:a.b', 'feature:c.d'] })).toStrictEqual({ kind: 'forbidden', feature: 'a.b' });
});

test('a 400 never reads steps', () => {
  expect(errorOutcome(400, { details: ['role_mapping_too_large', 'step:scim'] }))
    .toStrictEqual({ kind: 'field', fields: {}, reason: 'role_mapping_too_large' });
});

test('a 403 licence refusal carries its reason and its feature', () => {
  const body = { code: 'ERROR_CODE_V1_PERMISSION_DENIED', message: 'enterprise licence required', details: ['feature:evidence.signed_packs'],
    reason_code: 'enterprise_licence_required' };
  expect(errorOutcome(403, body)).toStrictEqual({ kind: 'forbidden', feature: 'evidence.signed_packs', reason: 'enterprise_licence_required' });
  expect(errorOutcome(403, { ...body, reason_code: 'policy_denied' })).toStrictEqual({ kind: 'forbidden', feature: 'evidence.signed_packs' });
  expect(errorOutcome(412, { reason_code: 'enterprise_licence_required' })).toStrictEqual({ kind: 'conflict' });
});

test('a 503 keeps the reason it names and stays a retry', () => {
  const id = '01890000-0000-7000-8000-000000000001';
  expect(errorOutcome(503, { request_id: id, details: ['policy_sandbox_unavailable'] }))
    .toStrictEqual({ kind: 'retry', requestId: id, reason: 'policy_sandbox_unavailable' });
  expect(errorOutcome(503, { details: ['Not a reason'] })).toStrictEqual({ kind: 'retry' });
  for (const status of [500, 502, 504]) {
    expect(errorOutcome(status, { details: ['policy_sandbox_unavailable'] }), String(status)).toStrictEqual({ kind: 'retry' });
  }
});

test('a 400 keeps the JSON pointers that follow its reason', () => {
  expect(errorOutcome(400, { details: ['overlay_invalid', '/capabilities/0/max_risk', '/', 'field:name', '/bad pointer', '/x<y>'] }))
    .toStrictEqual({ kind: 'field', fields: { name: 'invalid' }, reason: 'overlay_invalid', pointers: ['/capabilities/0/max_risk', '/'] });
  expect(errorOutcome(400, { details: ['/first'] })).toStrictEqual({ kind: 'field', fields: {} });
  expect(errorOutcome(412, { details: ['overlay_invalid', '/mode'] })).toStrictEqual({ kind: 'conflict', reason: 'overlay_invalid' });
});

test('a conflict exposes the change request id and nothing else', () => {
  const id = '01999999-0000-7000-8000-0000000000f2';
  for (const status of [409, 412]) {
    expect(errorOutcome(status, { details: ['classification_pending', `change_request_id=${id}`, 'tenant=hidden', 'owner=hidden'], message: 'hidden' }))
      .toStrictEqual({ kind: 'conflict', reason: 'classification_pending', changeRequestId: id });
  }
  expect(errorOutcome(412, { details: [`change_request_id=${id}`, 'classification_pending'] })).toStrictEqual({ kind: 'conflict', changeRequestId: id });
  for (const detail of ['change_request_id=', 'change_request_id=not-a-uuid', `change_request_id=${id}/x`, `x change_request_id=${id}`, id]) {
    expect(errorOutcome(412, { details: ['classification_pending', detail] }), detail).toStrictEqual({ kind: 'conflict', reason: 'classification_pending' });
  }
  expect(errorOutcome(400, { details: ['classification_pending', `change_request_id=${id}`] }))
    .toStrictEqual({ kind: 'field', fields: {}, reason: 'classification_pending' });
});
