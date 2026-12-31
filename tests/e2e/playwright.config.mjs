import { defineConfig } from '@playwright/test';

// Playwright Test configuration for the independent tests/e2e project.
// The actual smoke flow is implemented once in ./lib/smoke.mjs and driven by
// ./e2e.mjs (CLI) and ./specs/smoke.spec.mjs (Playwright Test wrapper).
export default defineConfig({
  testDir: './specs',
  testMatch: '**/*.spec.mjs',
  timeout: 900_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  reporter: [['list']],
  outputDir: '../../.tmp/e2e-playwright-results',
  use: {
    headless: true,
    viewport: { width: 1440, height: 1000 },
    locale: 'zh-CN',
    actionTimeout: 15_000,
    navigationTimeout: 45_000,
    trace: 'off',
    screenshot: 'off',
    video: 'off',
  },
});
