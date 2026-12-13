import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { DecisionsList } from '../../components/governance/DecisionsList';
import { toDecision } from '../../lib/api/decisions';
import { reasonWords } from '../../lib/api/runs';

// S3: the decisions list shows the injection score on the scale of the overlay's
// threshold, hundredths ("85/100", never "0.85"), and names the model fallback in words.
const base = {
  id: '01900000-0000-7000-8000-0000000000a1', at: '2026-10-15T10:00:00Z', outcome: 'denied', stage: 'policy', reason: 'policy_prompt_injection',
  reasons: ['prompt_injection'], capability: 'kb.search', request_id: 'r-1', audit_event_id: 'e-1',
};
const html = (raw: Record<string, unknown>[]) => {
  const items = raw.map((r) => toDecision(r)).filter((d) => d !== null);
  return renderToStaticMarkup(<DecisionsList initial={items} nextCursor={null} filter={{}} filtered={false} />);
};

describe('decisions list injection score', () => {
  it('shows the score in hundredths, like the overlay threshold', () => {
    const out = html([{ ...base, injection: { score: 85, origin: 'web', signal: 'ignore_instructions' } }]);
    expect(out).toContain('Injection score 85/100');
    expect(out).toContain('ignore_instructions');
    expect(out).not.toMatch(/0\.85|\b0\.\d\d\b/);
  });

  it('shows a tenant threshold below 70 as it is', () => {
    const out = html([{ ...base, injection: { score: 55, origin: 'file', signal: null } }]);
    expect(out).toContain('Injection score 55/100');
    expect(out).not.toContain('0.55');
  });

  it('shows nothing for a row without an injection mark', () => {
    expect(html([{ ...base, outcome: 'allowed', reason: 'policy_allow', reasons: ['capability_allowed'] }])).not.toContain('Injection score');
  });

  it('keeps the score as the server sent it', () => {
    expect(toDecision({ ...base, injection: { score: 70, origin: 'tool_output', signal: 'role_override' } })?.injection).toEqual({ score: 70, origin: 'tool_output', signal: 'role_override' });
  });
});

describe('model fallback wording', () => {
  it('words the deny of an unscored segment', () => {
    expect(reasonWords('policy_injection_model_unavailable')).toMatch(/model/i);
    expect(reasonWords('policy_prompt_injection')).toMatch(/prompt injection/);
  });
});
