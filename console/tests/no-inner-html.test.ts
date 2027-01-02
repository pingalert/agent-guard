import { lstatSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

// API strings are rendered as text only. Tests are skipped (this file names the prop), as are installed
// packages and build output.
const ROOT = path.resolve(__dirname, '..');
const SKIPPED = new Set(['node_modules', '.next', 'tests']);

describe('no inner HTML', () => {
  it('no file under console/ except tests contains dangerouslySetInnerHTML', () => {
    const visited: string[] = [];
    const hits: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const file = path.join(dir, name);
        const stat = lstatSync(file);
        if (stat.isDirectory()) {
          if (!SKIPPED.has(name)) walk(file);
        } else if (stat.isFile()) {
          const rel = path.relative(ROOT, file);
          visited.push(rel);
          if (readFileSync(file, 'utf8').includes('dangerouslySetInnerHTML')) hits.push(rel);
        }
      }
    };
    walk(ROOT);
    for (const known of ['app/layout.tsx', 'app/(console)/page.tsx', 'proxy.ts', 'lib/runtime.ts', 'next.config.ts']) {
      expect(visited, `the walk reads ${known}`).toContain(known);
    }
    expect(hits).toEqual([]);
  });
});
