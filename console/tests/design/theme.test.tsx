import { readFileSync } from 'node:fs';
import path from 'node:path';
import { runInNewContext } from 'node:vm';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import RootLayout from '../../app/layout';
import { THEME_STORAGE_KEY, applyTheme, readThemeChoice, saveThemeChoice, themeAttribute } from '../../design/theme';

const ROOT = path.resolve(__dirname, '../..');
const NONCE = 'cGxhY2Vob2xkZXItbm9uYw==';
vi.mock('next/headers', () => ({ headers: async () => new Headers({ 'x-nonce': NONCE }) }));

function storageWith(value: string | null | Error) {
  return {
    getItem: (key: string) => {
      if (value instanceof Error) throw value;
      return key === THEME_STORAGE_KEY ? value : null;
    },
  };
}

function fakeRoot() {
  const attributes = new Map<string, string>([['data-theme', 'stale']]);
  return {
    attributes,
    setAttribute: (name: string, value: string) => { attributes.set(name, value); },
    removeAttribute: (name: string) => { attributes.delete(name); },
  };
}

describe('theme', () => {
  it('the theme script sets data-theme from the stored choice', () => {
    expect(THEME_STORAGE_KEY).toBe('ag-console-theme');
    const script = readFileSync(path.join(ROOT, 'public/theme-init.js'), 'utf8');
    const cases: [string | null | Error, string | null][] = [
      ['light', 'light'], ['dark', 'dark'], ['system', null], [null, null], ['Dark', null], ['<x>', null],
      [new Error('storage is disabled'), null],
    ];
    for (const [stored, expected] of cases) {
      const root = fakeRoot();
      const context = { window: { localStorage: storageWith(stored) }, document: { documentElement: root } };
      runInNewContext(script, context);
      expect(Object.keys(context), 'the script defines no globals').toEqual(['window', 'document']);
      expect(root.attributes.get('data-theme') ?? null, `script, stored ${String(stored)}`).toBe(expected);
      const applied = fakeRoot();
      applyTheme(readThemeChoice(storageWith(stored)), applied);
      expect(applied.attributes.get('data-theme') ?? null, `theme.ts, stored ${String(stored)}`).toBe(expected);
    }
    expect(themeAttribute('system')).toBeNull();
    expect(readThemeChoice(null)).toBe('system');
    const saved = new Map<string, string>();
    saveThemeChoice('dark', { setItem: (key, value) => { saved.set(key, value); } });
    expect([...saved]).toEqual([['ag-console-theme', 'dark']]);
    expect(() => saveThemeChoice('light', { setItem: () => { throw new Error('quota'); } })).not.toThrow();
  });

  it('the root layout imports the design stylesheets and loads the theme script with the nonce', async () => {
    const source = readFileSync(path.join(ROOT, 'app/layout.tsx'), 'utf8');
    expect(source).toContain("import '../design/tokens.css';");
    expect(source).toContain("import '../design/components.css';");
    const html = renderToStaticMarkup(await RootLayout({ children: <main /> }));
    expect(html).toBe(`<html lang="en"><head><script src="/theme-init.js" nonce="${NONCE}"></script></head><body><main></main></body></html>`);
  });
});
