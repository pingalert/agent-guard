import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import RootLayout, { metadata } from '../app/layout';
const Home = () => createElement('main', null, createElement('h1', null, 'Agent Guard console'));
import nextConfig from '../next.config';

vi.mock('next/headers', () => ({ headers: async () => new Headers() }));

describe('console scaffold', () => {
  it('renders the placeholder title', () => {
    expect(renderToStaticMarkup(createElement(Home))).toBe('<main><h1>Agent Guard console</h1></main>');
    expect(metadata.title).toBe('Agent Guard console');
  });

  it('renders the page inside the root layout', async () => {
    const html = renderToStaticMarkup(await RootLayout({ children: createElement(Home) }));
    expect(html).toBe('<html lang="en"><head><script src="/theme-init.js"></script></head><body><main><h1>Agent Guard console</h1></main></body></html>');
  });

  it('builds a standalone server without the powered-by header', () => {
    expect(nextConfig.output).toBe('standalone');
    expect(nextConfig.poweredByHeader).toBe(false);
    expect(nextConfig.agentRules).toBe(false);
  });

  it('turns the image service off', () => {
    expect(nextConfig.images).toEqual({ unoptimized: true });
  });

  // The image service is off; a `next/image` component would need it again.
  it('no source file imports next/image', () => {
    const root = path.resolve(__dirname, '..');
    const imports = /(?:\bfrom|\bimport|\brequire)\s*\(?\s*['"]next\/(?:legacy\/)?image(?:\.js)?['"]/;
    const hits: string[] = [];
    let seen = 0;
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        if (entry.name === 'node_modules' || entry.name === '.next') continue;
        const file = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(file);
        else if (/\.(?:[cm]?[jt]s|[jt]sx)$/.test(entry.name)) {
          seen++;
          if (imports.test(readFileSync(file, 'utf8'))) hits.push(path.relative(root, file));
        }
      }
    };
    walk(root);
    expect(seen).toBeGreaterThan(10);
    expect(hits).toEqual([]);
  });

  it('pins exactly the stack of the demo UI and nothing else', () => {
    const pkg = JSON.parse(readFileSync(path.resolve(__dirname, '../package.json'), 'utf8'));
    expect(Object.keys(pkg).sort()).toEqual([
      'dependencies', 'devDependencies', 'engines', 'name', 'packageManager', 'private', 'scripts', 'version',
    ]);
    expect(pkg.name).toBe('agent-guard-console');
    expect(pkg.version).toBe('0.0.1');
    expect(pkg.private).toBe(true);
    expect(pkg.packageManager).toBe(
      'pnpm@12.29.0+sha512.deae9ae2928a517c74b622f46829a861265c024d8a26f0900d551a894f026951b8c3a8bfa09cccda152d354adae29fdea33667f67ad6b19c079450a5239a2871',
    );
    expect(pkg.engines).toEqual({ node: '24.21.0' });
    expect(pkg.scripts).toEqual({
      dev: 'next dev --hostname 127.0.0.1 --port 3220', build: 'next build', start: 'next start',
    });
    expect(pkg.dependencies).toEqual({ next: '16.5.3', react: '19.3.0', 'react-dom': '19.3.0' });
    expect(pkg.devDependencies).toEqual({
      '@playwright/test': '1.63.0', '@types/node': '24.10.1', '@types/react': '19.2.14', '@types/react-dom': '19.2.3',
      typescript: '7.0.2', vitest: '5.0.5',
    });
    for (const name of ['.npmrc', '.pnpmfile.cjs', 'pnpm-workspace.yaml']) {
      expect(existsSync(path.resolve(__dirname, '..', name)), name).toBe(false);
    }
  });
});
