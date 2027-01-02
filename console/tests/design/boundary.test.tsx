import { lstatSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { expect, it } from 'vitest';

const ROOT = path.resolve(__dirname, '../..');
const DESIGN = path.join(ROOT, 'design');
const SPECIFIER = /\b(?:import|export)\s[^'"]*?\bfrom\s*['"]([^'"]+)['"]|\bimport\s*['"]([^'"]+)['"]|\bimport\s*\(\s*['"`]([^'"`]+)['"`]\s*\)|\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
const PACKAGES = new Set(['react', 'react-dom']);
const NETWORK = /\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\b|document\.cookie/;

it('design does not import lib/api or areas', () => {
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const file = path.join(dir, name);
      const stat = lstatSync(file);
      if (stat.isDirectory()) walk(file);
      else if (stat.isFile() && /\.(ts|tsx|js|mjs|cjs)$/.test(name)) files.push(file);
    }
  };
  walk(DESIGN);
  const read = files.map(file => path.relative(ROOT, file));
  expect(read).toEqual(expect.arrayContaining([
    'design/index.ts', 'design/status.ts', 'design/theme.ts', 'design/fixtures.ts',
    'design/components/DataTable.tsx', 'design/components/Form.tsx', 'design/components/ErrorState.tsx',
  ]));
  const found: string[] = [];
  for (const file of files) {
    expect(readFileSync(file, 'utf8'), `${path.relative(ROOT, file)} calls the network or reads cookies`).not.toMatch(NETWORK);
    for (const match of readFileSync(file, 'utf8').matchAll(SPECIFIER)) {
      const spec = match[1] ?? match[2] ?? match[3] ?? match[4];
      found.push(spec);
      if (spec.startsWith('.')) {
        const target = path.resolve(path.dirname(file), spec);
        expect(target === DESIGN || target.startsWith(DESIGN + path.sep), `${path.relative(ROOT, file)} imports ${spec}`).toBe(true);
      } else {
        expect(PACKAGES.has(spec), `${path.relative(ROOT, file)} imports ${spec}`).toBe(true);
      }
    }
  }
  expect(found).toEqual(expect.arrayContaining(['react', './icons']));
});
