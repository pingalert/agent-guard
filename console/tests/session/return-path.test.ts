import { readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, expect, test, vi } from 'vitest';
import { goToSignIn, safeReturnPath, signInUrl } from '../../lib/session/return-path';

type ReturnPathCase = { name: string; raw: string; pad?: string; times?: number; safe: boolean };

// The table the control API's SafeReturnPath test reads too: both must accept and refuse the same inputs.
const SHARED_TABLE = path.resolve(__dirname, '../../../internal/shared/identity/testdata/return_paths.json');
const sharedCases = (): ReturnPathCase[] => JSON.parse(readFileSync(SHARED_TABLE, 'utf8')).cases;

afterEach(() => { vi.unstubAllGlobals(); });

test('rejects a path that does not start with a slash', () => {
  for (const raw of ['https://evil.example', 'javascript:alert(1)', '\\\\evil.example', 'evil.example',
    '%2F%2Fevil.example', ' /agents', '', null, undefined]) {
    expect(safeReturnPath(raw)).toBe('/');
  }
});

test('rejects protocol-relative paths', () => {
  for (const raw of ['//evil.example', '/%2F%2Fevil.example', '/%2fevil.example']) {
    const result = safeReturnPath(raw);
    console.log(`${raw} -> ${result}`);
    expect(result).toBe('/');
  }
});

test('rejects backslashes', () => {
  for (const raw of ['/\\evil.example', '/%5Cevil.example', '/a\\b']) expect(safeReturnPath(raw)).toBe('/');
});

test('rejects control characters', () => {
  for (const raw of ['/\t/evil.example', '/\n/evil.example', '/%09/evil.example', '/%0A/evil.example',
    '/a%00b', '/agents\u202e', '/%7F', '/\u200b']) expect(safeReturnPath(raw)).toBe('/');
});

test('rejects double-encoded paths', () => {
  for (const raw of ['/%252F%252Fevil.example', '/%255Cevil.example']) expect(safeReturnPath(raw)).toBe('/');
});

test('returns home for malformed encoding', () => {
  const r = (s: string) => { try { return safeReturnPath(s); } catch { return 'threw'; } };
  for (const x of ['/%E0%A4%A', '/%', '/%ZZ']) expect(r(x)).toBe('/');
});

test('keeps a safe relative path', () => {
  for (const raw of ['/', '/agents?x=1', '/agents?q=a%26b']) expect(safeReturnPath(raw)).toBe(raw);
});

test('signInUrl encodes the safe path', () => {
  expect(signInUrl('/agents?x=1&y=2')).toBe('/auth/login?return=%2Fagents%3Fx%3D1%26y%3D2');
});

test('signInUrl falls back to home for an unsafe path', () => {
  expect(signInUrl('//evil.example')).toBe('/auth/login?return=%2F');
});

test('goToSignIn sends the current path and query as return', () => {
  const assign = vi.fn();
  vi.stubGlobal('window', { location: { pathname: '/agents', search: '?x=1', assign } });
  goToSignIn();
  expect(assign).toHaveBeenCalledWith('/auth/login?return=%2Fagents%3Fx%3D1');
});

test('accepts and refuses exactly the cases of the shared table', () => {
  const cases = sharedCases();
  expect(cases.length).toBeGreaterThan(0);
  for (const c of cases) {
    const input = c.raw + (c.pad ?? '').repeat(c.times ?? 0);
    expect(safeReturnPath(input), c.name).toBe(c.safe ? input : '/');
  }
});

test('rejects a lone surrogate, which Go cannot receive as UTF-8', () => {
  for (const raw of ['/a\ud800', '/\udc00b']) expect(safeReturnPath(raw), raw).toBe('/');
});
