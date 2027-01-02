import { expect, test } from 'vitest';
import { presetWindow, textFilters, utcFromInput, WINDOW_PRESETS, windowOf } from '../../areas/audit/query';

const NOW = new Date('2026-12-31T12:00:00.750Z');
const RULE = { maxDays: 31, defaultHours: 24 };
const q = (query: string) => new URLSearchParams(query);

test('windowOf resolves the last 24 hours once and returns Z instants', () => {
  expect(windowOf(q(''), NOW, RULE)).toEqual({ window: { from: '2026-12-30T12:00:00Z', to: '2026-12-31T12:00:00Z' }, invalid: false });
  expect(windowOf(q('from=&to=&action=x'), NOW, RULE)).toEqual({ window: { from: '2026-12-30T12:00:00Z', to: '2026-12-31T12:00:00Z' }, invalid: false });
  expect(windowOf(q(''), NOW, { maxDays: 92, defaultHours: 720 }).window.from).toBe('2026-12-01T12:00:00Z');
  expect(windowOf(q('from=2026-12-31T10:00:00%2B02:00&to=2026-12-31T09:30:15.900Z'), NOW, RULE))
    .toEqual({ window: { from: '2026-12-31T08:00:00Z', to: '2026-12-31T09:30:15Z' }, invalid: false });
  expect(windowOf(q('from=2026-12-31T08:00&to=2026-12-31T09:30:15'), NOW, RULE))
    .toEqual({ window: { from: '2026-12-31T08:00:00Z', to: '2026-12-31T09:30:15Z' }, invalid: false });
  expect(windowOf(q('from=2026-11-30T00:00:00Z&to=2026-12-31T00:00:00Z'), NOW, RULE).invalid).toBe(false);
});

test('windowOf refuses one end a reversed window and a window wider than maxDays', () => {
  for (const query of ['from=2026-12-31T08:00:00Z', 'to=2026-12-31T08:00:00Z', 'from=2026-12-31T08:00:00Z&to=',
    'from=2026-12-31T09:00:00Z&to=2026-12-31T08:00:00Z', 'from=2026-12-31T08:00:00Z&to=2026-12-31T08:00:00Z',
    'from=2026-11-30T00:00:00Z&to=2026-12-31T00:00:01Z', 'from=yesterday&to=2026-12-31T08:00:00Z',
    'from=2026-12-31&to=2026-12-31T08:00:00Z', 'from=2026-12-31T07:00:00Z&from=2026-12-31T06:00:00Z&to=2026-12-31T08:00:00Z',
    'from=2026-12-31T07:00:00Z&to=2026-12-31T08:00:00Z&to=2026-12-31T09:00:00Z']) {
    const result = windowOf(q(query), NOW, RULE);
    expect(result.invalid, query).toBe(true);
    expect(result.window, query).toEqual({ from: '2026-12-30T12:00:00Z', to: '2026-12-31T12:00:00Z' });
  }
});

test('windowOf refuses a from before notBeforeDays', () => {
  const rule = { maxDays: 30, defaultHours: 24, notBeforeDays: 30 };
  expect(windowOf(q('from=2026-12-01T12:00:00Z&to=2026-12-02T00:00:00Z'), NOW, rule).invalid).toBe(false);
  expect(windowOf(q('from=2026-12-01T11:59:59Z&to=2026-12-02T00:00:00Z'), NOW, rule).invalid).toBe(true);
  expect(windowOf(q('from=2026-12-01T11:59:59Z&to=2026-12-02T00:00:00Z'), NOW, RULE).invalid).toBe(false);
  expect(windowOf(q(''), NOW, rule)).toEqual({ window: { from: '2026-12-30T12:00:00Z', to: '2026-12-31T12:00:00Z' }, invalid: false });
});

test('textFilters refuses a repeated key and a value failing its pattern', () => {
  const spec = { action: /^[a-z][a-z0-9_.:-]{0,127}$/, outcome: /^(allowed|denied)$/ };
  expect(textFilters(q('action=agp.tool.invoke&outcome=&cursor=c'), spec)).toEqual({ filters: { action: 'agp.tool.invoke' }, invalid: false });
  expect(textFilters(q(''), spec)).toEqual({ filters: {}, invalid: false });
  for (const query of ['outcome=allowed&outcome=denied', 'outcome=Allowed', 'action=<script>', 'action=agp&outcome=steered']) {
    expect(textFilters(q(query), spec), query).toEqual({ filters: {}, invalid: true });
  }
});

test('utcFromInput reads the value as UTC', () => {
  expect(utcFromInput('2026-12-31T09:30')).toBe('2026-12-31T09:30:00Z');
  expect(utcFromInput('2026-12-31T09:30:15')).toBe('2026-12-31T09:30:15Z');
  expect(Date.parse(utcFromInput('2026-06-30T23:59') ?? '')).toBe(Date.UTC(2026, 5, 30, 23, 59));
  for (const value of ['', '2026-12-31 09:30', '2026-12-31T09:30Z', '2026-13-01T00:00', '2026-02-30T00:00', '2026-12-31T24:00', '2026-12-31']) {
    expect(utcFromInput(value), value).toBeNull();
  }
});

test('window presets end now and keep their order', () => {
  expect(WINDOW_PRESETS.map(([id]) => id)).toEqual(['1h', '24h', '7d', '30d']);
  expect(WINDOW_PRESETS.map(([, label]) => label)).toEqual(['Last hour', 'Last 24 hours', 'Last 7 days', 'Last 30 days']);
  expect(presetWindow('1h', NOW)).toEqual({ from: '2026-12-31T11:00:00Z', to: '2026-12-31T12:00:00Z' });
  expect(presetWindow('7d', NOW)).toEqual({ from: '2026-12-24T12:00:00Z', to: '2026-12-31T12:00:00Z' });
  expect(presetWindow('90d', NOW).from).toBe('2026-10-02T12:00:00Z');
  for (const id of ['0d', '1w', '', '1000d']) expect(() => presetWindow(id, NOW), id).toThrow(`Unknown window preset: ${id}`);
});

test('windowOf refuses calendar-invalid dates and a window shorter than a second', () => {
  for (const query of ['from=2026-02-30T00:00:00Z&to=2026-03-03T00:00:00Z', 'from=2026-04-31T00:00:00Z&to=2026-05-02T00:00:00Z',
    'from=2026-12-30T24:00:00Z&to=2026-12-31T08:00:00Z', 'from=2026-12-31T08:00:00.100Z&to=2026-12-31T08:00:00.900Z',
    'from=2026-12-31T08:00:00.900%2B00:00&to=2026-12-31T08:00:00.950Z']) {
    const result = windowOf(q(query), NOW, RULE);
    expect(result.invalid, query).toBe(true);
    expect(result.window, query).toEqual({ from: '2026-12-30T12:00:00Z', to: '2026-12-31T12:00:00Z' });
  }
  expect(windowOf(q('from=2028-02-29T00:00:00Z&to=2028-03-01T00:00:00Z'), NOW, RULE).invalid).toBe(false);
  expect(windowOf(q('from=2026-11-30T00:00:00.400Z&to=2026-12-31T00:00:00.900Z'), NOW, RULE))
    .toEqual({ window: { from: '2026-11-30T00:00:00Z', to: '2026-12-31T00:00:00Z' }, invalid: false });
});
