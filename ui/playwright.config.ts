import { defineConfig } from '@playwright/test';
import path from 'node:path';

// Optional browser override: set PLAYWRIGHT_CHROMIUM_EXECUTABLE to a Chromium headless shell when the one
// Playwright wants is not installed. Unset or empty leaves Playwright's own browser in place.
const executable = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE } : {};

export default defineConfig({
  testDir: './e2e',
  // the live demo journeys run only from playwright.live.config.ts against compose.
  testIgnore: ['**/*.live.spec.ts'],
  retries: 0,
  use: { baseURL: 'http://127.0.0.1:3210', trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { browserName: 'chromium', launchOptions: { ...executable } } }],
  webServer: [
    { command: 'go run ./cmd/control-api', cwd: path.resolve(__dirname, '..'), url: 'http://127.0.0.1:18080/readyz', reuseExistingServer: false, timeout: 120000,
      env: { CONTROL_API_ADDR: '127.0.0.1:18080', CONTROL_API_MODE: 'local', CONTROL_API_MOCK_AUTH: 'enabled' } },
    // journeys run against a production build (what ships, under the strict nonce CSP), not `next dev`.
    // The image runs the standalone server (output: 'standalone', node server.js), so the journeys start that same server
    // after copying the static assets next to it, exactly as ui/Dockerfile does; `next start` is not used.
    // the local preview carries a mock identity (honored only by the local mock-auth control API), so server
    // fetchers and forwarded /v1 calls reach the real chain and a pack that is off answers its 404, as each pack-off journey asserts.
    { command: 'corepack pnpm build && rm -rf .next/standalone/.next/static && cp -R .next/static .next/standalone/.next/static && node .next/standalone/server.js', cwd: __dirname, url: 'http://127.0.0.1:3210/login', reuseExistingServer: false, timeout: 600000,
      env: { HOSTNAME: '127.0.0.1', PORT: '3210', NODE_ENV: 'production', APP_MODE: 'local', APP_MOCK_AUTH: 'enabled', CONTROL_API_URL: 'http://127.0.0.1:18080/api/v1/packs', CONTROL_API_ORIGIN: 'http://127.0.0.1:18080',
        APP_LOCAL_TENANT_ID: '01900000-0000-7000-8000-00000000e2e1', APP_LOCAL_PRINCIPAL_ID: '01900000-0000-7000-8000-00000000e2e2', NEXT_TELEMETRY_DISABLED: '1' } },
  ],
});
