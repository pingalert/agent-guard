import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, expect, it, vi } from 'vitest';
import { Timestamp, relativeTime, utcTitle } from '../../design/components/Timestamp';

afterEach(() => {
  vi.unstubAllEnvs();
});

it('Timestamp shows the exact UTC time on hover', () => {
  // A zone with a half-hour offset, so a title in local time cannot pass for UTC.
  vi.stubEnv('TZ', 'Asia/Kolkata');
  const now = new Date('2026-12-01T10:00:00Z');
  expect(renderToStaticMarkup(<Timestamp value="2026-12-01T09:57:00Z" now={now} />)).toBe(
    '<time class="ag-timestamp" dateTime="2026-12-01T09:57:00.000Z" title="2026-12-01 09:57:00 UTC">3 min ago</time>');
  expect(utcTitle(new Date('2026-12-01T15:27:05+05:30'))).toBe('2026-12-01 09:57:05 UTC');
  const at = (iso: string) => relativeTime(new Date(iso), now);
  expect(at('2026-12-01T09:59:30Z')).toBe('just now');
  expect(at('2026-12-01T10:00:20Z')).toBe('just now');
  expect(at('2026-12-01T09:59:00Z')).toBe('1 min ago');
  expect(at('2026-12-01T09:00:01Z')).toBe('59 min ago');
  expect(at('2026-12-01T09:00:00Z')).toBe('1 h ago');
  expect(at('2026-11-30T10:00:01Z')).toBe('23 h ago');
  expect(at('2026-11-30T10:00:00Z')).toBe('1 d ago');
  expect(at('2026-11-01T10:00:01Z')).toBe('29 d ago');
  expect(at('2026-11-01T10:00:00Z')).toBe('on 2026-11-01');
  expect(at('2026-12-01T10:05:00Z')).toBe('in 5 min');
  expect(renderToStaticMarkup(<Timestamp value="not a time" now={now} />)).toBe('<span class="ag-timestamp">Unknown time</span>');
});
