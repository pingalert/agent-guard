/** @jsxImportSource react */
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { CoverageBadge } from './CoverageBadge';
import { toA2ACoverage, type A2ACoverageV1 } from '../../lib/api/a2a';
import rawFixtures from '../../e2e/fixtures/a2a-coverage.json';

interface Fixture {
  name: string;
  coverage: unknown;
  expected_status: string;
  expected_percent: string;
  expected_mode_label: string;
  expected_rows: number;
}
const fixtures = rawFixtures as Fixture[];

function render(coverage: A2ACoverageV1): string {
  return renderToStaticMarkup(<CoverageBadge coverage={coverage} />);
}

// DoD "Coverage shown in UI": the A2A coverage badge shows the
// observe/enforce coverage of live peer calls from the public A2A HTTP shape
// (GET /v1/a2a/coverage), and fails closed on anything it cannot verify.
describe('A2A CoverageBadge', () => {
  for (const fixture of fixtures) {
    it(`${fixture.name}: ${fixture.expected_status} ${fixture.expected_percent}`, () => {
      const html = render(toA2ACoverage(fixture.coverage));
      expect(html).toContain('class="a2a-coverage-badge"');
      expect(html).toContain(`data-status="${fixture.expected_status}"`);
      expect(html).toContain(`data-mode-label="${fixture.expected_mode_label}"`);
      expect(html).toContain(`<span class="a2a-coverage-badge__percent">${fixture.expected_percent}</span>`);
      expect(html.split('class="a2a-coverage-row"').length - 1).toBe(fixture.expected_rows);
    });
  }

  it('shows enforce and observe counts and per-hop mode and tier', () => {
    const html = render(toA2ACoverage(fixtures[0].coverage));
    expect(html).toContain('data-enforce="1"');
    expect(html).toContain('data-observe="1"');
    expect(html).toContain('data-row-mode="enforce"');
    expect(html).toContain('data-row-mode="observe"');
    expect(html).toContain('prod-write');
    expect(html).toContain('80%');
  });

  it('fails closed on missing, malformed or out-of-vocabulary input', () => {
    for (const bad of [null, undefined, 'x', [], {}, { total: '2', enforce: 1, observe: 1, unknown: 0, enforce_percent: 50, items: [] },
      { total: 1, enforce: 1, observe: 0, unknown: 0, enforce_percent: 100, items: [{ mode: 'root', trust_tier: 'prod-write' }] },
      { total: 1, enforce: -1, observe: 2, unknown: 0, enforce_percent: 0, items: [] },
      { total: 2, enforce: 1, observe: 1, unknown: 0, enforce_percent: 99, items: [] }]) {
      const coverage = toA2ACoverage(bad);
      expect(coverage.status).toBe('unknown');
      const html = render(coverage);
      expect(html).toContain('data-status="unknown"');
      expect(html).toContain('<span class="a2a-coverage-badge__percent">—</span>');
    }
  });

  it('never renders an unknown hop as covered', () => {
    const coverage = toA2ACoverage({
      total: 1, enforce: 0, observe: 0, unknown: 1, enforce_percent: 0,
      items: [{ peer_call_id: 'p', caller_agent_id: 'a', callee_agent_id: 'b', capability: 'github.pr.merge', environment: 'prod-saas',
        trust_tier: 'internal', chain_depth: 2, mode: 'unknown', coverage_percent: null }],
    });
    const html = render(coverage);
    expect(html).toContain('data-row-mode="unknown"');
    expect(html).toContain('data-status="partial"');
    expect(html).not.toContain('null%');
  });
});
