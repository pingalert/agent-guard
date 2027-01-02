import { defineConfig } from '@playwright/test';

// Browser checks of a console server someone already started (the design page screenshots). Nothing here starts a
// server or downloads a browser.
export default defineConfig({
  testDir: 'e2e',
  outputDir: process.env.CONSOLE_E2E_OUTPUT_DIR ?? 'test-results',
  workers: 1,
  reporter: 'line',
  timeout: 60_000,
  use: { baseURL: process.env.CONSOLE_E2E_BASE_URL ?? 'http://127.0.0.1:3220', browserName: 'chromium', headless: true },
});
