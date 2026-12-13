import { afterEach, describe, expect, it, vi } from 'vitest';
import { submitDecision } from '../../lib/api/approvals';

const ID = '01900000-0000-7000-8000-0000000000a1';

afterEach(() => { vi.unstubAllGlobals(); });

function conflict(details: string[]) {
  vi.stubGlobal('fetch', async () => new Response(JSON.stringify({ code: 'ERROR_CODE_V1_ALREADY_EXISTS', details }), { status: 409 }));
}

// approving a request whose run ended is 409 with details reason=run_ended.
describe('approve after the run ended', () => {
  it('is told apart from an ordinary 409', async () => {
    conflict(['reason=run_ended']);
    expect(await submitDecision({ base: '' }, ID, 'approve', 'k2')).toEqual({ status: 'run_ended' });
    conflict([]);
    expect(await submitDecision({ base: '' }, ID, 'approve', 'k3')).toEqual({ status: 'conflict' });
  });
});

// an approve or deny carries the approver's optional reason.
describe('decision reason', () => {
  function capture() {
    const bodies: string[] = [];
    vi.stubGlobal('fetch', async (_url: string, init: RequestInit) => { bodies.push(String(init.body)); return new Response('{}', { status: 400 }); });
    return bodies;
  }
  it('sends {} without a reason and the trimmed reason with one', async () => {
    const bodies = capture();
    await submitDecision({ base: '' }, ID, 'deny', 'k1');
    await submitDecision({ base: '' }, ID, 'deny', 'k2', '   ');
    await submitDecision({ base: '' }, ID, 'approve', 'k3', '  Within the agreed limit.  ');
    expect(bodies).toEqual(['{}', '{}', '{"reason":"Within the agreed limit."}']);
  });
  it('refuses a reason over 500 characters without calling the API', async () => {
    const bodies = capture();
    expect(await submitDecision({ base: '' }, ID, 'deny', 'k4', 'x'.repeat(501))).toEqual({ status: 'invalid' });
    expect(bodies).toEqual([]);
  });
});
