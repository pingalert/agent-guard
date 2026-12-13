import { afterEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { renderToStaticMarkup } from 'react-dom/server';
import { FACTOR_LABELS, RiskBreakdown, toRiskView } from '../../components/approvals/RiskBreakdown';
import fixture from '../../e2e/fixtures/hitl-inbox-redact.json';

// unit requirement "Risk breakdown render". RiskBreakdown renders the
// merged public contract of: top-level risk_score (0..100) and
// risk_breakdown[] items of exactly {factor, points} (at most 16; factor
// ^[a-z][a-z0-9_]{0,31}$; points -100..100). The spec's {factor,delta,score} item shape does
// not exist on the wire (recorded spec conflict). The score is the requester-reported
// display value from the server; the UI never recomputes it from tool metadata and never
// calls a model (scores in pure Go). Anything unverifiable is null.

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const recorded = fixture.recorded_item;
const item = (patch: Record<string, unknown>) => ({ ...recorded, ...patch });
const html = (raw: unknown) => {
  const risk = toRiskView(raw);
  if (!risk) throw new Error('unverifiable');
  return renderToStaticMarkup(<RiskBreakdown risk={risk} />);
};

describe('toRiskView', () => {
  it('maps the recorded wire item: score and factors in server order', () => {
    const risk = toRiskView(recorded);
    expect(risk).toEqual({
      score: 85, total: 85, consistent: true,
      factors: recorded.risk_breakdown.map(({ factor, points }) => ({ factor, points })),
    });
  });

  it('fails closed on every unverifiable score or breakdown', () => {
    const bad: Record<string, unknown>[] = [
      { risk_score: undefined }, { risk_score: null }, { risk_score: '85' }, { risk_score: 85.5 }, { risk_score: -1 }, { risk_score: 101 },
      { risk_breakdown: undefined }, { risk_breakdown: null }, { risk_breakdown: {} }, { risk_breakdown: 'base_risk' },
      { risk_breakdown: Array.from({ length: 17 }, (_, i) => ({ factor: `f${i}`, points: 1 })) },
      { risk_breakdown: [null] }, { risk_breakdown: [['base_risk', 12]] },
      { risk_breakdown: [{ factor: 'base_risk' }] }, { risk_breakdown: [{ points: 12 }] },
      { risk_breakdown: [{ factor: 'base_risk', points: '12' }] }, { risk_breakdown: [{ factor: 'base_risk', points: 1.5 }] },
      { risk_breakdown: [{ factor: 'base_risk', points: 101 }] }, { risk_breakdown: [{ factor: 'base_risk', points: -101 }] },
      { risk_breakdown: [{ factor: 'Base_Risk', points: 12 }] }, { risk_breakdown: [{ factor: '', points: 12 }] },
      { risk_breakdown: [{ factor: 'a'.repeat(33), points: 12 }] },
      { risk_breakdown: [{ factor: 'base_risk', points: 12, delta: 12 }] },
      { risk_breakdown: [{ factor: 'base_risk', points: 12 }, { factor: 'base_risk', points: 3 }] },
    ];
    for (const patch of bad) expect(toRiskView(item(patch)), JSON.stringify(patch)).toBeNull();
    for (const raw of [undefined, null, 'x', 85, [], [recorded]]) expect(toRiskView(raw)).toBeNull();
  });

  it('rejects the proposed item shape {factor,delta,score} that the merged API does not emit', () => {
    expect(toRiskView(item({ risk_breakdown: [{ factor: 'base_risk', delta: 12, score: 12 }] }))).toBeNull();
  });

  it('accepts the documented edges: empty breakdown, 16 factors, points -100 and 100', () => {
    expect(toRiskView(item({ risk_score: 0, risk_breakdown: [] }))?.factors).toEqual([]);
    const sixteen = Array.from({ length: 16 }, (_, i) => ({ factor: `f${i}`, points: 0 }));
    expect(toRiskView(item({ risk_score: 0, risk_breakdown: sixteen }))?.factors).toHaveLength(16);
    expect(toRiskView(item({ risk_score: 0, risk_breakdown: [{ factor: 'trust', points: -100 }, { factor: 'labels', points: 100 }] }))?.consistent).toBe(true);
  });
});

describe('RiskBreakdown render', () => {
  it('renders the reported score and every factor with its label and signed points, in order', () => {
    const markup = html(recorded);
    expect(markup).toContain('data-testid="risk-score"');
    expect(markup).toMatch(/data-testid="risk-score"[^>]*>85</);
    const rows = [...markup.matchAll(/<tr data-factor="([a-z_]+)" data-points="(-?\d+)"/g)].map((m) => [m[1], Number(m[2])]);
    expect(rows).toEqual(recorded.risk_breakdown.map(({ factor, points }) => [factor, points]));
    for (const [factor, label] of Object.entries(fixture.expect.factor_labels)) {
      expect(FACTOR_LABELS[factor]).toBe(label);
      expect(markup).toContain(label);
    }
    expect(markup).toContain('+25');
    expect(markup).toContain('+0');
    expect(markup).not.toContain('data-testid="risk-mismatch"');
  });

  it('renders negative points with a minus sign', () => {
    expect(html(item({ risk_score: 0, risk_breakdown: [{ factor: 'trust', points: -5 }] }))).toContain('−5');
  });

  it('shows the server score as reported and flags a breakdown that does not add up, without recomputing', () => {
    const markup = html(item({ risk_score: 85, risk_breakdown: [{ factor: 'base_risk', points: 12 }, { factor: 'environment', points: 15 }] }));
    expect(markup).toMatch(/data-testid="risk-score"[^>]*>85</);
    expect(markup).toContain('data-testid="risk-mismatch"');
    // The total is clamped to 0..100 like the Go score, so a clamped breakdown is consistent.
    expect(html(item({ risk_score: 100, risk_breakdown: [{ factor: 'base_risk', points: 60 }, { factor: 'reversibility', points: 70 }] }))).not.toContain('risk-mismatch');
  });

  it('never renders an unrecognized factor name (the breakdown is requester-reported)', () => {
    const markup = html(item({ risk_score: 12, risk_breakdown: [{ factor: 'password_hunter2x', points: 12 }] }));
    expect(markup).not.toContain('password_hunter2x');
    expect(markup).toContain('Unrecognized factor');
    expect(markup).toContain('data-factor="unrecognized"');
  });

  it('renders an empty breakdown as such', () => {
    expect(html(item({ risk_score: 0, risk_breakdown: [] }))).toContain('data-testid="risk-empty"');
  });

  it('makes no network or model call while mapping and rendering', () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    html(recorded);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('is not an LLM or scoring call: RiskBreakdown.tsx imports only react and contains no network call', () => {
    const source = readFileSync(path.resolve(__dirname, '../../components/approvals/RiskBreakdown.tsx'), 'utf8');
    const imports = [...source.matchAll(/^import\s.*?from\s+'([^']+)'/gm)].map((m) => m[1]);
    expect(imports.every((spec) => spec === 'react')).toBe(true);
    expect(source).not.toMatch(/\bfetch\(|XMLHttpRequest|WebSocket|EventSource|model[-_]?gateway|anthropic|openai/i);
  });
});
