// the non-live Playwright suite is honest about its environment. The specs run in a browser and
// need a build, so what can be checked without one is checked here: the configs' browser override, the Docker
// precheck, the HITL specs' skip, the retired nav label and the inventory spec's router stub.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { createElement } from 'react';
import { dockerAvailable } from '../e2e/support/docker';
import { renderWithRouter } from '../e2e/support/render';
import { InventoryList } from '../components/agents/InventoryList';
import { toInventoryRow } from '../lib/api/agents';

const e2e = (name: string) => readFileSync(path.join(__dirname, '..', 'e2e', name), 'utf8');
const ENV = 'PLAYWRIGHT_CHROMIUM_EXECUTABLE';

async function launchOptions(config: string, value: string | undefined): Promise<Record<string, unknown>> {
  vi.resetModules();
  if (value === undefined) delete process.env[ENV]; else process.env[ENV] = value;
  const mod = await import(config);
  return (mod.default.projects[0].use.launchOptions ?? {}) as Record<string, unknown>;
}

describe('E2EHealthBrowserOverride', () => {
  afterEach(() => { delete process.env[ENV]; });
  for (const config of ['../playwright.config', '../playwright.live.config']) {
    it(`${config} sets executablePath from ${ENV} only when set`, async () => {
      expect((await launchOptions(config, '/opt/chrome-headless-shell')).executablePath).toBe('/opt/chrome-headless-shell');
      expect('executablePath' in (await launchOptions(config, undefined))).toBe(false);
      expect('executablePath' in (await launchOptions(config, ''))).toBe(false);
    });
  }
  it('the live config keeps its host rule beside the override', async () => {
    const options = await launchOptions('../playwright.live.config', '/opt/chrome-headless-shell');
    expect(options.args).toEqual(['--host-resolver-rules=MAP localhost 127.0.0.1']);
  });
});

describe('E2EHealthDockerPrecheck', () => {
  it('says no when DOCKER_HOST is a dead socket and docker is not on PATH', () => {
    expect(dockerAvailable({ PATH: '/nonexistent-ah0081', DOCKER_HOST: 'unix:///nonexistent-ah0081.sock' })).toBe(false);
  });
});

describe('E2EHealthHitlSkip', () => {
  for (const spec of ['approval-approve.spec.ts', 'approval-inbox.spec.ts', 'approval-review.spec.ts']) {
    it(`${spec} skips with a clear message when Docker is unavailable`, () => {
      const source = e2e(spec);
      expect(source).toMatch(/from '\.\/support\/docker'/);
      const skip = source.match(/test\.skip\(\s*!dockerAvailable\(\),\s*'([^']*)'/);
      expect(skip, 'test.skip(!dockerAvailable(), ...)').not.toBeNull();
      expect(skip![1]).toContain('Docker');
      expect(skip![1]).toContain('testcontainers');
    });
  }
});

describe('E2EHealthPathContract', () => {
  it('no longer expects the retired "Shared fabric" nav label and asserts the current section', () => {
    const source = e2e('path-contract.spec.ts');
    expect(source).not.toContain("'Shared fabric'");
    expect(source).toContain("nav.getByText('Operations', { exact: true })");
  });
});

describe('E2EHealthInventoryRouter', () => {
  it('the inventory spec renders through the router stub', () => {
    expect(e2e('inventory.spec.ts')).toContain('renderWithRouter');
  });
  it('a hosted row renders with its Add a version control under the stub', () => {
    const row = toInventoryRow({ id: '01999999-1111-7000-8000-0000000000a1', name: 'billing-copilot-hosted', origin: 'hosted', attachment_mode: 'sidecar', control_mode: 'enforce', observation_traces: 'required' } as never);
    const html = renderWithRouter(createElement(InventoryList, { rows: [row] }));
    expect(html).toContain('data-action="execute"');
    expect(html).toContain('Add a version');
  });
});
