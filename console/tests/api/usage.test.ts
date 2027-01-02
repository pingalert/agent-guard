import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test } from 'vitest';
import { defineCall, edition, registeredCalls } from '../../lib/api/calls';
import usage from '../../lib/api/usage.json';

test('every registered call has an identical usage.json entry and vice versa', () => {
  expect(registeredCalls()).toEqual(usage);
});

test('rejects repeated call ids', () => {
  expect(() => defineCall(edition.spec)).toThrow();
});

test('defineCall is used only in calls.ts', () => {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  function scan(dir: string) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!['node_modules', '.next', 'tests'].includes(entry.name)) scan(path);
      } else if (/\.[cm]?[jt]sx?$/.test(path) && path !== join(root, 'lib/api/calls.ts')) {
        expect(readFileSync(path, 'utf8'), path).not.toMatch(/\bdefineCall\b/);
      }
    }
  }
  scan(root);
});
