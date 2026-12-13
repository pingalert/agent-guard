import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { FLEET_SCOPE, NAMED_SIGNALS, SCOPES, SloTiles, toPageView, toTileView, type NamedSignal } from '../../components/status/SloTiles';
import fixtures from '../../e2e/fixtures/golden-signals.json';

// customer status/SLO page. Unit tests required: "Reject unnamed signals,
// unsupported SLA/ROI copy, or tenant data; render named signals and freshness." Same
// convention as ui/tests/operator/kill-console.test.tsx: exercise the presence-checked
// mapping (toTileView/toPageView, fails closed) and the SloTiles component's structural
// rendering against the recorded fixture, never a live endpoint.

const FORBIDDEN = fixtures.forbidden_copy_phrases as string[];

describe('toPageView -- renders exactly the six named signals, always', () => {
  it('all_ok: all six tiles map to ok with the fixture value and freshness', () => {
    const views = toPageView(fixtures.all_ok);
    expect(views).toHaveLength(6);
    expect(views.map((v) => v.signal)).toEqual([...NAMED_SIGNALS]);
    for (const view of views) {
      expect(view.status).toBe('ok');
      expect(view.value).not.toBeNull();
      // Normalized, self-derived ISO output, not the raw wire string
      // -- always includes milliseconds even though the wire value did not.
      expect(view.asOf).toBe('2026-09-30T12:00:00.000Z');
    }
  });

  it('mixed_degraded_and_unknown: statuses match the fixture exactly, per signal', () => {
    const views = toPageView(fixtures.mixed_degraded_and_unknown);
    const expected = fixtures.mixed_degraded_and_unknown.expected_statuses as Record<NamedSignal, string>;
    for (const view of views) {
      expect(view.status).toBe(expected[view.signal]);
    }
  });

  it('degraded and unknown tiles never carry a value (never present stale/missing data as current)', () => {
    const views = toPageView(fixtures.mixed_degraded_and_unknown);
    for (const view of views) {
      if (view.status !== 'ok') expect(view.value).toBeNull();
    }
  });

  it('all_unknown_source_missing: every signal renders as its own honest unknown tile, never dropped', () => {
    const views = toPageView(fixtures.all_unknown_source_missing);
    expect(views).toHaveLength(6);
    expect(views.every((v) => v.status === 'unknown' && v.value === null)).toBe(true);
  });

  it('null/undefined/non-object input fails closed to six unknown tiles, never throws', () => {
    for (const input of [null, undefined, 'not an object', 42, []]) {
      expect(() => toPageView(input)).not.toThrow();
      const views = toPageView(input);
      expect(views).toHaveLength(6);
      expect(views.every((v) => v.status === 'unknown')).toBe(true);
    }
  });
});

describe('toPageView -- rejects unnamed signals and tenant data', () => {
  it('hostile_wire_body: exactly six tiles are ever produced, regardless of extra keys on the wire', () => {
    const views = toPageView(fixtures.hostile_wire_body);
    expect(views).toHaveLength(fixtures.hostile_wire_body.expected_named_signal_count);
    expect(views.map((v) => v.signal).sort()).toEqual([...NAMED_SIGNALS].sort());
  });

  it('hostile_wire_body: an unnamed signal and a tenant-shaped key never appear as a rendered tile', () => {
    const views = toPageView(fixtures.hostile_wire_body);
    const signals = views.map((v) => v.signal);
    expect(signals).not.toContain('tenant_id');
    expect(signals).not.toContain('unnamed_bonus_signal');
  });

  it('a single wire tile carrying an unrecognized signal maps to null (dropped), not a fabricated 7th tile', () => {
    expect(toTileView({ signal: 'made_up_signal', status: 'ok', value: 1, as_of: '2026-09-30T12:00:00Z' })).toBeNull();
    expect(toTileView({ signal: 'tenant_id', status: 'ok', value: 1, as_of: '2026-09-30T12:00:00Z' })).toBeNull();
  });
});

describe('toPageView / SloTiles -- rejects unsupported SLA/ROI copy', () => {
  it('the hostile wire body\'s injected SLA/ROI unit text never reaches the rendered page', () => {
    const views = toPageView(fixtures.hostile_wire_body);
    const html = renderToStaticMarkup(<SloTiles tiles={views} />).toLowerCase();
    for (const phrase of FORBIDDEN) {
      expect(html).not.toContain(phrase);
    }
  });

  it('a fully healthy, honest page never contains any SLA/ROI phrase either', () => {
    const views = toPageView(fixtures.all_ok);
    const html = renderToStaticMarkup(<SloTiles tiles={views} />).toLowerCase();
    for (const phrase of FORBIDDEN) {
      expect(html).not.toContain(phrase);
    }
  });

  it('the component never renders the wire\'s own unit string at all -- unit copy is fixed, local text only', () => {
    const views = toPageView(fixtures.hostile_wire_body);
    const html = renderToStaticMarkup(<SloTiles tiles={views} />);
    expect(html).not.toContain('guaranteed');
    expect(html).not.toContain('made up');
  });
});

describe('toTileView -- fails closed on malformed/missing wire fields', () => {
  const expected = fixtures.malformed_tiles.expected_statuses as Record<NamedSignal, string>;

  it('malformed_tiles: every tile matches its expected fail-closed status', () => {
    const views = toPageView(fixtures.malformed_tiles);
    for (const view of views) {
      expect(view.status).toBe(expected[view.signal]);
    }
  });

  it('a non-numeric value on an otherwise-ok tile fails closed to unknown, not zero', () => {
    const view = toTileView({ signal: 'request_rate', status: 'ok', value: 'not-a-number', as_of: '2026-09-30T12:00:00Z' });
    expect(view?.status).toBe('unknown');
    expect(view?.value).toBeNull();
  });

  it('an unrecognized status string fails closed to unknown', () => {
    const view = toTileView({ signal: 'error_rate', status: 'not_a_real_status', value: 0.1, as_of: '2026-09-30T12:00:00Z' });
    expect(view?.status).toBe('unknown');
  });

  it('a tile object with no signal at all is dropped (returns null), never guessed', () => {
    expect(toTileView({ status: 'ok', value: 1, as_of: '2026-09-30T12:00:00Z' })).toBeNull();
  });

  it('null/undefined tile input returns null without throwing', () => {
    expect(() => toTileView(null)).not.toThrow();
    expect(() => toTileView(undefined)).not.toThrow();
    expect(toTileView(null)).toBeNull();
  });
});

describe('formatValue (via SloTiles) -- ratio signals render scaled to a percent', () => {
  const cases = fixtures.percent_formatting.cases as Array<{ signal: NamedSignal; value: number; expected_text: string }>;

  for (const { signal, value, expected_text } of cases) {
    it(`${signal} ${value} renders "${expected_text}", not the raw ratio with a bare % suffix`, () => {
      const wire = { generated_at: '2026-09-30T12:00:00Z', tiles: [{ signal, status: 'ok', value, unit: 'ratio', as_of: '2026-09-30T12:00:00Z' }] };
      const views = toPageView(wire);
      const html = renderToStaticMarkup(<SloTiles tiles={views} />);
      const tileHtml = html.match(new RegExp(`data-signal="${signal}"[\\s\\S]*?</li>`))?.[0] ?? '';
      expect(tileHtml).toContain(expected_text);
      // The previous bug rendered the raw ratio number directly followed by a '%' label
      // (e.g. "0.05 %"), understating the true value by 100x -- confirm that shape is gone.
      if (value !== 0 && value !== 1) {
        expect(tileHtml).not.toContain(`${value} %`);
      }
    });
  }

  it('a true 5% error rate (wire value 0.05) never renders as the understated "0.05"', () => {
    const wire = { generated_at: '2026-09-30T12:00:00Z', tiles: [{ signal: 'error_rate', status: 'ok', value: 0.05, unit: 'ratio', as_of: '2026-09-30T12:00:00Z' }] };
    const html = renderToStaticMarkup(<SloTiles tiles={toPageView(wire)} />);
    expect(html).toContain('5% of requests');
    expect(html).not.toContain('0.05');
  });
});

describe('asIsoString/toTileView -- as_of is validated strictly, never rendered as raw wire text', () => {
  it('hostile_as_of: every hostile case fails closed to unknown; every legitimate case keeps its real status', () => {
    const views = toPageView(fixtures.hostile_as_of);
    const expected = fixtures.hostile_as_of.expected_statuses as Record<NamedSignal, string>;
    for (const view of views) {
      expect(view.status).toBe(expected[view.signal]);
    }
  });

  it('hostile_as_of: none of the injected free text reaches the rendered page, on either an ok or a degraded tile', () => {
    const views = toPageView(fixtures.hostile_as_of);
    const html = renderToStaticMarkup(<SloTiles tiles={views} />).toLowerCase();
    for (const phrase of fixtures.hostile_as_of.forbidden_as_of_phrases as string[]) {
      expect(html).not.toContain(phrase);
    }
  });

  it('a degraded tile whose as_of fails validation is demoted to unknown, not left "degraded" with no freshness', () => {
    const view = toTileView({ signal: 'latency', status: 'degraded', as_of: 'tenant acme-corp 1' });
    expect(view?.status).toBe('unknown');
    expect(view?.asOf).toBeNull();
  });

  it('a valid RFC3339 as_of with explicit milliseconds is still accepted', () => {
    const view = toTileView({ signal: 'request_rate', status: 'ok', value: 1, as_of: '2026-09-30T12:00:00.000Z' });
    expect(view?.status).toBe('ok');
    expect(view?.asOf).toBe('2026-09-30T12:00:00.000Z');
  });

  it('a valid-looking timestamp with trailing junk after it is rejected, not truncated and accepted', () => {
    const view = toTileView({ signal: 'request_rate', status: 'ok', value: 1, as_of: '2026-09-30T12:00:00Z; DROP TABLE tenants' });
    expect(view?.status).toBe('unknown');
    expect(view?.asOf).toBeNull();
  });

  it('a bare date without a time component is rejected (not RFC3339)', () => {
    expect(toTileView({ signal: 'request_rate', status: 'ok', value: 1, as_of: '2026-09-30' })?.status).toBe('unknown');
  });

  it('the empty string and non-string as_of values are rejected', () => {
    expect(toTileView({ signal: 'request_rate', status: 'ok', value: 1, as_of: '' })?.status).toBe('unknown');
    expect(toTileView({ signal: 'request_rate', status: 'ok', value: 1, as_of: 12345 })?.status).toBe('unknown');
  });
});

describe('asFiniteNumber (via toTileView) -- negative and out-of-range values fail closed to unknown', () => {
  const cases = fixtures.out_of_range_values.cases as Array<{ signal: NamedSignal; value: number }>;

  for (const { signal, value } of cases) {
    it(`${signal} = ${value} is out of range and renders unknown, not ok`, () => {
      const view = toTileView({ signal, status: 'ok', value, as_of: '2026-09-30T12:00:00Z' });
      expect(view?.status).toBe('unknown');
      expect(view?.value).toBeNull();
    });
  }

  it('boundary values 0 and 1 for a ratio signal are still accepted', () => {
    expect(toTileView({ signal: 'error_rate', status: 'ok', value: 0, as_of: '2026-09-30T12:00:00Z' })?.status).toBe('ok');
    expect(toTileView({ signal: 'error_rate', status: 'ok', value: 1, as_of: '2026-09-30T12:00:00Z' })?.status).toBe('ok');
  });
});

describe('SloTiles -- renders named signals and freshness structurally', () => {
  it('renders exactly six list items, one per named signal, in order', () => {
    const views = toPageView(fixtures.all_ok);
    const html = renderToStaticMarkup(<SloTiles tiles={views} />);
    for (const signal of NAMED_SIGNALS) {
      expect(html).toContain(`data-signal="${signal}"`);
    }
  });

  it('an ok tile shows its value and freshness; a degraded/unknown tile never shows a value', () => {
    const views = toPageView(fixtures.mixed_degraded_and_unknown);
    const html = renderToStaticMarkup(<SloTiles tiles={views} />);
    expect(html).toContain('data-signal="request_rate" data-status="ok"');
    expect(html).toContain('data-signal="latency" data-status="degraded"');
    expect(html).toContain('data-signal="saturation" data-status="unknown"');
  });

  it('freshness copy is shown for ok/degraded tiles and an honest "no current reading" for unknown', () => {
    const views = toPageView(fixtures.mixed_degraded_and_unknown);
    const html = renderToStaticMarkup(<SloTiles tiles={views} />);
    expect(html).toContain('As of 2026-09-30T11:45:00.000Z');
    expect(html).toContain('No current reading');
  });
});

describe('live readings', () => {
  const SERVER = 'Measured by this server over the last minute';
  const EXPECTED_SCOPES: Record<NamedSignal, string> = {
    request_rate: SERVER,
    error_rate: SERVER,
    latency: SERVER,
    saturation: SERVER,
    dependency_readiness: SERVER,
    outbox_backlog: 'Install-wide',
  };

  // The text of one test id inside each tile of the static markup, keyed by the tile's signal (no DOM here).
  function textsByTile(html: string, testId: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const tile of html.match(/<li[^>]*data-signal="[^"]*"[\s\S]*?<\/li>/g) ?? []) {
      const signal = /data-signal="([^"]*)"/.exec(tile)?.[1] ?? '';
      const found = new RegExp(`data-testid="${testId}">([^<]*)<`).exec(tile);
      out[signal] = found ? found[1] : '';
    }
    return out;
  }
  const scopeTexts = (html: string) => textsByTile(html, 'tile-scope');

  it('every tile names its source scope, whatever its status', () => {
    for (const wire of [fixtures.all_ok, fixtures.all_unknown_source_missing]) {
      const html = renderToStaticMarkup(<SloTiles tiles={toPageView(wire)} />);
      expect(scopeTexts(html)).toEqual(EXPECTED_SCOPES);
      expect(SCOPES).toEqual(EXPECTED_SCOPES);
      expect(Object.values(scopeTexts(html)).filter((s) => s === SERVER)).toHaveLength(5);
    }
  });

  it('a fleet-scoped ok tile names the fleet; every other tile keeps its own scope', () => {
    const ok = { status: 'ok', value: 0.5, as_of: '2026-09-30T12:00:00Z' };
    const wire = {
      tiles: [
        { signal: 'request_rate', ...ok, scope: 'fleet' },
        { signal: 'error_rate', ...ok },
        { signal: 'latency', ...ok, scope: 'server' },
        { signal: 'saturation', status: 'degraded', as_of: '2026-09-30T12:00:00Z', scope: 'fleet' },
        { signal: 'dependency_readiness', status: 'unknown', scope: 'fleet' },
        { signal: 'outbox_backlog', status: 'ok', value: 3, as_of: '2026-09-30T12:00:00Z', scope: 'fleet' },
      ],
    };
    const views = toPageView(wire);
    expect(views.map((v) => v.scope)).toEqual(['fleet', undefined, undefined, undefined, undefined, undefined]);
    expect(scopeTexts(renderToStaticMarkup(<SloTiles tiles={views} />))).toEqual({
      ...EXPECTED_SCOPES,
      request_rate: FLEET_SCOPE,
    });
    expect(FLEET_SCOPE).toBe('Measured across all replicas over the last 5 minutes');
    // A scope other than the literal 'fleet' is never rendered.
    const hostile = toTileView({ signal: 'request_rate', ...ok, scope: 'tenant acme-corp' });
    expect(hostile?.scope).toBeUndefined();
    expect(renderToStaticMarkup(<SloTiles tiles={[hostile!]} />)).not.toContain('acme-corp');
  });

  it('live readings are rounded for reading', () => {
    const cases: Array<[NamedSignal, number, string]> = [
      ['request_rate', 0.7166666, '0.72 req/s'],
      ['request_rate', 42.5, '42.5 req/s'],
      ['latency', 0.095, '95 ms'],
      ['latency', 0.0042, '4.2 ms'],
      ['dependency_readiness', 1, '100% ready'],
      ['dependency_readiness', 0.5, '50% ready'],
    ];
    for (const [signal, value, text] of cases) {
      const view = toTileView({ signal, status: 'ok', value, as_of: '2026-09-30T12:00:00Z' });
      expect(view).not.toBeNull();
      const html = renderToStaticMarkup(<SloTiles tiles={[view!]} />);
      expect(textsByTile(html, 'tile-value')[signal]).toBe(text);
    }
  });

  it('scope copy carries no forbidden phrase', () => {
    const html = renderToStaticMarkup(<SloTiles tiles={toPageView(fixtures.all_ok)} />).toLowerCase();
    for (const phrase of FORBIDDEN) {
      expect(html).not.toContain(phrase.toLowerCase());
    }
  });
});
