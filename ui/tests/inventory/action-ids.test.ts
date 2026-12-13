import { afterEach, describe, expect, it, vi } from 'vitest';
import { readActionIds } from '../../lib/api/agents';

// The inventory's Execute action needs the latest version of the agent (highest ordinal), or the reason there is none.

const AGENT = '018f6b2a-7c3e-7a11-9b4d-0000000000a1';
const V1 = '018f6b2a-7c3e-7a11-9b4d-0000000000b1';
const V2 = '018f6b2a-7c3e-7a11-9b4d-0000000000b2';
const BASE = 'http://api.test';

function stub(routes: Record<string, unknown>, status = 200) {
  vi.stubGlobal('fetch', async (url: string) => {
    const hit = Object.entries(routes).find(([path]) => url === BASE + path);
    return hit ? new Response(JSON.stringify(hit[1]), { status }) : new Response('{}', { status: 404 });
  });
}

afterEach(() => vi.unstubAllGlobals());

describe('readActionIds', () => {
  it('takes the version with the highest ordinal', async () => {
    stub({ [`/v1/agents/${AGENT}/versions`]: { items: [{ id: V1, ordinal: 1 }, { id: V2, ordinal: 2 }] } });
    expect(await readActionIds(BASE, {}, AGENT)).toEqual({ agent_version_id: V2, version_ordinal: 2, version_reason: '' });
  });

  it('gives a reason when the agent has no version, no registry id, or the read fails', async () => {
    stub({ [`/v1/agents/${AGENT}/versions`]: { items: [] } });
    expect((await readActionIds(BASE, {}, AGENT)).version_reason).toBe('This agent has no version yet.');
    expect((await readActionIds(BASE, {}, '')).version_reason).toBe('This agent has no registry id.');
    stub({});
    const failed = await readActionIds(BASE, {}, AGENT);
    expect(failed.agent_version_id).toBeNull();
    expect(failed.version_reason).toBe('Agent versions are not available.');
  });

  it('reads no qualification, evaluation run or attestation', async () => {
    const calls: string[] = [];
    vi.stubGlobal('fetch', async (url: string) => {
      calls.push(url.replace(BASE, ''));
      return new Response(JSON.stringify({ items: [{ id: V1, ordinal: 1 }] }), { status: 200 });
    });
    await readActionIds(BASE, {}, AGENT);
    expect(calls).toEqual([`/v1/agents/${AGENT}/versions`]);
  });
});
