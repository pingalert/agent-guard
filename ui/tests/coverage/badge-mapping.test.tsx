import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  ATTACHMENT_MODES,
  CONTROL_MODES,
  OBSERVATION_TRACES,
  mapCoverage,
  type AgentCoverageInput,
} from '../../lib/coverage/mapping';
import { CoverageBadge } from '../../components/agents/CoverageBadge';
import { ModeBadge } from '../../components/agents/ModeBadge';

const FORBIDDEN = ['hosted control', 'copilot control'];

function expectHonest(html: string) {
  const lower = html.toLowerCase();
  for (const phrase of FORBIDDEN) expect(lower).not.toContain(phrase);
}

describe('mapCoverage — the coverage table copied verbatim', () => {
  it('hosted + enforce = 100, covered', () => {
    expect(mapCoverage({ attachment_mode: 'hosted', control_mode: 'enforce', observation_traces: 'required' }))
      .toEqual({ attachment_mode: 'hosted', observation_traces: 'required', coverage_percent: 100, mode_label: 'enforce', status: 'covered' });
  });

  it('hosted + observe has no table entry and fails closed (never inflated to 100)', () => {
    const result = mapCoverage({ attachment_mode: 'hosted', control_mode: 'observe', observation_traces: 'required' });
    expect(result.coverage_percent).toBeNull();
    expect(result.status).toBe('unknown');
    expect(result.mode_label).toBe('observe');
  });

  it('attached + observation_traces=required = 80, covered', () => {
    expect(mapCoverage({ attachment_mode: 'attached', control_mode: 'enforce', observation_traces: 'required' }))
      .toEqual({ attachment_mode: 'attached', observation_traces: 'required', coverage_percent: 80, mode_label: 'enforce', status: 'covered' });
  });

  it.each(['off', 'optional'] as const)('attached + observation_traces=%s (missing SDK) = 40, covered', (traces) => {
    expect(mapCoverage({ attachment_mode: 'attached', control_mode: 'observe', observation_traces: traces }))
      .toEqual({ attachment_mode: 'attached', observation_traces: traces, coverage_percent: 40, mode_label: 'observe', status: 'covered' });
  });

  it('protocol = 40, covered, regardless of control_mode/traces', () => {
    expect(mapCoverage({ attachment_mode: 'protocol', control_mode: 'observe', observation_traces: 'off' }))
      .toEqual({ attachment_mode: 'protocol', observation_traces: 'off', coverage_percent: 40, mode_label: 'observe', status: 'covered' });
  });

  it('external = 20, output_only (vendor SaaS, never hosted control)', () => {
    expect(mapCoverage({ attachment_mode: 'external', control_mode: 'observe', observation_traces: 'off' }))
      .toEqual({ attachment_mode: 'external', observation_traces: 'off', coverage_percent: 20, mode_label: 'observe', status: 'output_only' });
  });

  it('discovered = 0, not_covered', () => {
    expect(mapCoverage({ attachment_mode: 'discovered', control_mode: 'observe', observation_traces: 'off' }))
      .toEqual({ attachment_mode: 'discovered', observation_traces: 'off', coverage_percent: 0, mode_label: 'observe', status: 'not_covered' });
  });
});

describe('mapCoverage — fails closed on unknown, missing, and malformed registry values', () => {
  it('unrecognized attachment_mode string fails closed to unknown, not zero-inflated or dropped', () => {
    const result = mapCoverage({ attachment_mode: 'vendor_beta', control_mode: 'enforce', observation_traces: 'required' });
    expect(result.coverage_percent).toBeNull();
    expect(result.status).toBe('unknown');
    expect(result.mode_label).toBe('enforce');
  });

  it('missing attachment_mode fails closed', () => {
    const result = mapCoverage({ control_mode: 'enforce', observation_traces: 'required' });
    expect(result.coverage_percent).toBeNull();
    expect(result.status).toBe('unknown');
    expect(result.attachment_mode).toBe('');
  });

  it('null input fails closed without throwing', () => {
    const result = mapCoverage(null);
    expect(result).toEqual({ attachment_mode: '', observation_traces: '', coverage_percent: null, mode_label: 'unknown', status: 'unknown' });
  });

  it('undefined input fails closed without throwing', () => {
    expect(mapCoverage(undefined).status).toBe('unknown');
  });

  it('non-string attachment_mode (wrong type) fails closed', () => {
    const result = mapCoverage({ attachment_mode: 123 as unknown as string, control_mode: 'enforce', observation_traces: 'required' });
    expect(result.status).toBe('unknown');
    expect(result.coverage_percent).toBeNull();
  });

  it('attached with an unrecognized observation_traces value fails closed instead of defaulting to 40', () => {
    const result = mapCoverage({ attachment_mode: 'attached', control_mode: 'enforce', observation_traces: 'partial' });
    expect(result.coverage_percent).toBeNull();
    expect(result.status).toBe('unknown');
  });

  it('missing control_mode yields mode_label unknown while a valid attachment_mode still resolves its percent', () => {
    const result = mapCoverage({ attachment_mode: 'protocol', observation_traces: 'off' });
    expect(result.mode_label).toBe('unknown');
    expect(result.coverage_percent).toBe(40);
  });

  it('unrecognized control_mode value yields mode_label unknown', () => {
    const result = mapCoverage({ attachment_mode: 'external', control_mode: 'enforcing', observation_traces: 'off' });
    expect(result.mode_label).toBe('unknown');
    expect(result.coverage_percent).toBe(20);
  });
});

describe('mapCoverage — exhaustive registry vocabulary matrix', () => {
  const inputs: AgentCoverageInput[] = [];
  for (const attachment_mode of ATTACHMENT_MODES) {
    for (const control_mode of CONTROL_MODES) {
      for (const observation_traces of OBSERVATION_TRACES) {
        inputs.push({ attachment_mode, control_mode, observation_traces });
      }
    }
  }
  // Plus unknown/missing values, per every mode dimension the registry defines.
  inputs.push({ attachment_mode: 'unknown_mode', control_mode: 'enforce', observation_traces: 'required' });
  inputs.push({ attachment_mode: 'hosted', control_mode: 'unknown_control', observation_traces: 'required' });
  inputs.push({ attachment_mode: 'attached', control_mode: 'enforce', observation_traces: 'unknown_traces' });
  inputs.push({});

  it('every combination of defined and undefined registry values is either covered/output-only/not-covered by the coverage table or fails closed — never inflated', () => {
    for (const input of inputs) {
      const result = mapCoverage(input);
      expect(['covered', 'output_only', 'not_covered', 'unknown']).toContain(result.status);
      if (result.status === 'unknown') {
        expect(result.coverage_percent).toBeNull();
      } else {
        expect(typeof result.coverage_percent).toBe('number');
        expect(result.coverage_percent).toBeGreaterThanOrEqual(0);
        expect(result.coverage_percent).toBeLessThanOrEqual(100);
      }
    }
  });
});

describe('ModeBadge', () => {
  it.each([
    ['observe', 'Observe'],
    ['enforce', 'Enforce'],
    ['unknown', 'Unknown'],
  ] as const)('renders %s as %s', (mode_label, text) => {
    const html = renderToStaticMarkup(<ModeBadge mode_label={mode_label} />);
    expect(html).toContain(text);
    expect(html).toContain(`data-mode-label="${mode_label}"`);
  });
});

describe('CoverageBadge — copy honesty', () => {
  it('renders the measured percentage and an honest covered statement for a registered attached agent', () => {
    const html = renderToStaticMarkup(<CoverageBadge agent={{ attachment_mode: 'attached', control_mode: 'enforce', observation_traces: 'required' }} />);
    expect(html).toContain('80%');
    expect(html).toContain('Registered agent coverage.');
    expectHonest(html);
  });

  it('renders output-only copy for external/vendor SaaS agents and never claims control of the vendor agent', () => {
    const html = renderToStaticMarkup(<CoverageBadge agent={{ attachment_mode: 'external', control_mode: 'observe', observation_traces: 'off' }} />);
    expect(html).toContain('20%');
    expect(html).toContain('Output-only observation');
    expect(html).toContain('data-status="output_only"');
    expectHonest(html);
  });

  it('renders not-covered copy for discovered agents (observe-only, never shown as covered)', () => {
    const html = renderToStaticMarkup(<CoverageBadge agent={{ attachment_mode: 'discovered', control_mode: 'observe', observation_traces: 'off' }} />);
    expect(html).toContain('0%');
    expect(html).toContain('data-status="not_covered"');
    expectHonest(html);
  });

  it('renders an unknown, non-inflated badge for an unrecognized registry value', () => {
    const html = renderToStaticMarkup(<CoverageBadge agent={{ attachment_mode: 'new_mode', control_mode: 'observe', observation_traces: 'off' }} />);
    expect(html).toContain('—');
    expect(html).not.toMatch(/\d+%/);
    expect(html).toContain('data-status="unknown"');
    expectHonest(html);
  });

  it('renders an honest badge for hosted+observe (unlisted combination) instead of assuming full coverage', () => {
    const html = renderToStaticMarkup(<CoverageBadge agent={{ attachment_mode: 'hosted', control_mode: 'observe', observation_traces: 'required' }} />);
    expect(html).not.toContain('100%');
    expect(html).toContain('data-status="unknown"');
    expectHonest(html);
  });

  it('never renders the forbidden claim-boundary phrases for any defined or unknown registry value', () => {
    for (const attachment_mode of [...ATTACHMENT_MODES, 'unmapped']) {
      for (const control_mode of [...CONTROL_MODES, 'unmapped']) {
        for (const observation_traces of [...OBSERVATION_TRACES, 'unmapped']) {
          const html = renderToStaticMarkup(<CoverageBadge agent={{ attachment_mode, control_mode, observation_traces }} />);
          expectHonest(html);
        }
      }
    }
  });
});
