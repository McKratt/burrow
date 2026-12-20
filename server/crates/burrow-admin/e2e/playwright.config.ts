import { defineConfig } from '@playwright/test';

// One worker: the specs share one registry and one admin account and run in order.
export default defineConfig({
  testDir: './tests',
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: 30_000,
  globalTimeout: 10 * 60_000,
  globalSetup: './global-setup.ts',
  reporter: [['list']],
  use: {
    // The admin certificate is signed by the tool's own admin CA, which Chromium does not trust,
    // so the suite ignores certificate errors for the server certificate. The client certificate
    // is sent explicitly through clientCertificates in the fixtures.
    ignoreHTTPSErrors: true,
    viewport: { width: 1280, height: 800 },
  },
});
