import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { AppRouterContext } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import {
  KNOWN_ORIGINS,
  toInventoryRow,
  type AgentRecordV1,
} from '../../lib/api/agents';
import { InventoryList } from '../../components/agents/InventoryList';
import { ATTACHMENT_MODES } from '../../lib/coverage/mapping';
import rawFixtures from '../../e2e/fixtures/inventory-origins.json';

// The rows hold client controls that call useRouter; a static render has no router, so a stub that never navigates stands in.
const STATIC_ROUTER = { push() {}, replace() {}, refresh() {}, back() {}, forward() {}, prefetch() {} } as never;

interface InventoryFixture {
  name: string;
  agent: AgentRecordV1;
  expected_coverage_percent: number | null;
  expected_coverage_status: string;
  expected_mode_label: string;
  expected_available_actions: string[];
}

// Widen the JSON module's per-literal inferred type (e.g. an all-empty
// `expected_available_actions: []` fixture would otherwise narrow to
// `never[]`) to the honest common shape above.
const fixtures = rawFixtures as InventoryFixture[];

// origin-honest agent estate list. Discovered and shadow
// rows -- and any origin value outside the closed vocabulary -- are
// observe-only: available_actions is forced empty *structurally*
// (toInventoryRow is the single choke point), and InventoryList must not render an execute control element
// into the DOM for those rows at all (never merely CSS-hidden).

describe('KNOWN_ORIGINS does not fork the CX coverage mapping vocabulary', () => {
  it('shadow is not part of the reused CX ATTACHMENT_MODES closed vocabulary', () => {
    expect(ATTACHMENT_MODES).not.toContain('shadow');
  });

  it('every registry attachment mode from CX mapping is a known origin', () => {
    for (const mode of ATTACHMENT_MODES) {
      expect(KNOWN_ORIGINS).toContain(mode);
    }
  });
});

describe('toInventoryRow — origin-honest mapping (fixture-driven)', () => {
  for (const fixture of fixtures) {
    it(`${fixture.name}: coverage ${fixture.expected_coverage_percent}%, actions=${JSON.stringify(fixture.expected_available_actions)}`, () => {
      const row = toInventoryRow(fixture.agent as AgentRecordV1);
      expect(row.available_actions.slice().sort()).toEqual([...fixture.expected_available_actions].sort());
      expect(row.origin).toBe(fixture.agent.origin === 'sidecar' ? 'unknown' : fixture.agent.origin);
    });
  }

  it('discovered and shadow cannot expose execute, even when the wire record claims qualify_eligible=true (structural override, not trusting the payload)', () => {
    const discovered = toInventoryRow({ origin: 'discovered', attachment_mode: 'discovered', control_mode: 'observe', observation_traces: 'off', qualify_eligible: true } as AgentRecordV1);
    expect(discovered.available_actions).toEqual([]);

    const shadow = toInventoryRow({ origin: 'shadow', attachment_mode: 'discovered', control_mode: 'observe', observation_traces: 'off', qualify_eligible: true } as AgentRecordV1);
    expect(shadow.available_actions).toEqual([]);
  });

  it('an unrecognized origin value fails closed to observe-only (no execute) instead of defaulting to mediated', () => {
    const row = toInventoryRow({ origin: 'sidecar', attachment_mode: 'sidecar', control_mode: 'enforce', observation_traces: 'required', qualify_eligible: true } as AgentRecordV1);
    expect(row.origin).toBe('unknown');
    expect(row.available_actions).toEqual([]);
  });

  it('missing origin fails closed to observe-only without throwing', () => {
    const row = toInventoryRow({ attachment_mode: 'hosted', control_mode: 'enforce', qualify_eligible: true } as AgentRecordV1);
    expect(row.origin).toBe('unknown');
    expect(row.available_actions).toEqual([]);
  });

  it('null/undefined input fails closed without throwing', () => {
    expect(() => toInventoryRow(null)).not.toThrow();
    expect(() => toInventoryRow(undefined)).not.toThrow();
    expect(toInventoryRow(null).origin).toBe('unknown');
    expect(toInventoryRow(null).available_actions).toEqual([]);
  });

  it('a mediated agent gets an execute action whatever qualify_eligible the wire says, and no qualify action', () => {
    for (const eligible of [true, false]) {
      const row = toInventoryRow({ origin: 'attached', attachment_mode: 'attached', control_mode: 'observe', observation_traces: 'off', qualify_eligible: eligible } as AgentRecordV1);
      expect(row.available_actions).toEqual(['execute']);
    }
  });

  it('coverage percent matches attachment mode per the coverage table, copied verbatim via the shared mapping (never forked)', () => {
    for (const fixture of fixtures) {
      const row = toInventoryRow(fixture.agent as AgentRecordV1);
      // coverage_input feeds the reused, unforked CX mapCoverage/CoverageBadge.
      const html = renderToStaticMarkup(<AppRouterContext.Provider value={STATIC_ROUTER}><InventoryList rows={[row]} /></AppRouterContext.Provider>);
      if (fixture.expected_coverage_percent === null) {
        expect(html).not.toMatch(/\d+%/);
      } else {
        expect(html).toContain(`${fixture.expected_coverage_percent}%`);
      }
    }
  });
});

describe('InventoryList — structural enforcement, not CSS-hidden', () => {
  const rows = fixtures.map((f) => toInventoryRow(f.agent as AgentRecordV1));

  it('renders no qualify control and no qualify eligibility column for any row', () => {
    const html = renderToStaticMarkup(<AppRouterContext.Provider value={STATIC_ROUTER}><InventoryList rows={rows} /></AppRouterContext.Provider>);
    expect(html).not.toContain('data-action="qualify"');
    expect(html).not.toContain('Qualify');
    expect(html).not.toContain('data-qualify-eligible');
  });

  it('renders no execute control element at all for discovered, shadow, or unknown-origin rows (structural absence, not display:none)', () => {
    for (const origin of ['discovered', 'shadow', 'unknown']) {
      const row = rows.find((r) => r.origin === origin);
      expect(row).toBeDefined();
      const html = renderToStaticMarkup(<AppRouterContext.Provider value={STATIC_ROUTER}><InventoryList rows={[row!]} /></AppRouterContext.Provider>);
      expect(html).not.toContain('data-action="qualify"');
      expect(html).not.toContain('data-action="execute"');
      expect(html).not.toContain('<button');
      // Not merely hidden with CSS: no display:none / hidden attribute standing in for a real control.
      expect(html).not.toMatch(/display:\s*none/);
      expect(html).not.toContain('hidden');
    }
  });

  it('renders an execute control for mediated rows', () => {
    const attached = rows.find((r) => r.attachment_mode === 'attached');
    expect(attached).toBeDefined();
    const html = renderToStaticMarkup(<AppRouterContext.Provider value={STATIC_ROUTER}><InventoryList rows={[attached!]} /></AppRouterContext.Provider>);
    expect(html).toContain('data-action="execute"');
    expect(html).not.toContain('data-action="qualify"');
  });

  it('never claims hosted control or Copilot mediation for external/SaaS-sourced rows', () => {
    const html = renderToStaticMarkup(<AppRouterContext.Provider value={STATIC_ROUTER}><InventoryList rows={rows} /></AppRouterContext.Provider>);
    const lower = html.toLowerCase();
    expect(lower).not.toContain('hosted control');
    expect(lower).not.toContain('copilot control');
    expect(lower).not.toContain('copilot mediation');
  });
});
