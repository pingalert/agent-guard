import { defineConfig } from '@playwright/test';

// live demo journeys (PLAYWRIGHT_LIVE=1). No webServer: the target is the compose
// stack's session-mode demo UI at http://localhost:3000, which browsers treat as a secure context
//. The default config is separate because its webServer binds 127.0.0.1:18080, which compose
// publishes.
// Optional browser override: set PLAYWRIGHT_CHROMIUM_EXECUTABLE to a Chromium headless shell when the one
// Playwright wants is not installed. Unset or empty leaves Playwright's own browser in place.
const executable = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE } : {};

export default defineConfig({
  testDir: './e2e',
  testMatch: '**/*.live.spec.ts',
  retries: 0,
  workers: 1,
  use: { baseURL: process.env.PLAYWRIGHT_LIVE_URL ?? 'http://localhost:3000', trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { browserName: 'chromium', launchOptions: { ...executable, args: ['--host-resolver-rules=MAP localhost 127.0.0.1'] } } }],
});
