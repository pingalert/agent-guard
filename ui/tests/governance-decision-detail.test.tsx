import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { DecisionDetailView } from '../components/governance/DecisionDetailView';
import { toDecisionDetail } from '../lib/api/decisions';

// S3: the decision detail shows the stored history window and the injection object.
const base = {
  id: '01999999-0000-7000-8000-000000000010', at: '2026-10-15T10:02:00Z', outcome: 'denied', stage: 'policy', reason: 'policy_prompt_injection',
  reasons: ['prompt_injection'], capability: 'kb.search', tool_version: 1, environment: 'local', dry_run: false, principal_type: 'agent',
  policy_bundle: '1@sha256:abc', request_id: 'r', audit_event_id: 'a',
};
const view = (raw: unknown) => {
  const detail = toDecisionDetail(raw);
  if (!detail) throw new Error('unparsed');
  return renderToStaticMarkup(<DecisionDetailView detail={detail} />);
};

describe('DecisionDetailView', () => {
  it('shows the history window in order and the injection with its method', () => {
    const html = view({
      ...base,
      injection: { score: 91, method: 'heuristic+model', signal: 'ignore_instructions', origin: 'web' },
      history: [
        { seq: 1, tool: 'vault.read_secret', outcome: 'allowed', taint_labels: ['secret-read'], at: '2026-10-15T10:00:00Z', run_id: '01999999-0000-7000-8000-000000000001' },
        { seq: 2, tool: 'kb.search', outcome: 'denied', taint_labels: [], at: '2026-10-15T10:01:00Z', run_id: null },
      ],
    });
    expect(html).toContain('91/100');
    expect(html).toContain('heuristic and model');
    expect(html).toContain('ignore_instructions');
    expect(html).toContain('web text');
    expect(html.indexOf('vault.read_secret')).toBeLessThan(html.indexOf('kb.search'));
    expect(html).toContain('secret-read');
    expect(html).toContain('2026-10-15 10:00:00 UTC');
    expect(html).toContain('01999999-0000-7000-8000-000000000001');
  });
  it('says so when the row stored neither', () => {
    const html = view({ ...base, injection: null, history: [] });
    expect(html).toContain('decision-detail-no-injection');
    expect(html).toContain('This decision stored no history window.');
  });
  it('parses tolerantly: a malformed history entry is dropped, a missing method is null', () => {
    const detail = toDecisionDetail({ ...base, injection: { score: 70, signal: null, origin: 'file' }, history: [{ seq: 'x' }, { seq: 3, tool: 'a.b', at: '2026-10-15T10:00:00Z' }] });
    expect(detail?.history.map((h) => h.seq)).toEqual([3]);
    expect(detail?.history[0].outcome).toBe('unknown');
    expect(detail?.injection?.method).toBeNull();
  });
});
