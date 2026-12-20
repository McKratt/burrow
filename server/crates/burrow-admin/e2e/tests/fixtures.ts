import { test as base, BrowserContextOptions, expect } from '@playwright/test';

export { expect };

type ClientCertificate = NonNullable<BrowserContextOptions['clientCertificates']>[number];

/**
 * A client certificate for one admin origin. The PEM paths are read from the environment when
 * this runs, not when the module loads: global setup creates the files and sets the variables.
 */
export function certificateFor(origin: string, certEnv: string, keyEnv: string): ClientCertificate {
  return { origin, certPath: process.env[certEnv]!, keyPath: process.env[keyEnv]! };
}

// Each test's browser context presents the client certificate of both admin servers. The
// `request` fixture and `browser.newContext()` do not get these certificates, and none are used.
export const test = base.extend({
  contextOptions: async ({}, use) => {
    await use({
      clientCertificates: [
        certificateFor(new URL(process.env.ADMIN_URL!).origin, 'ADMIN_CLIENT_CERT', 'ADMIN_CLIENT_KEY'),
        certificateFor(new URL(process.env.ADMIN_NOCA_URL!).origin, 'ADMIN_NOCA_CLIENT_CERT', 'ADMIN_NOCA_CLIENT_KEY'),
      ],
    });
  },
});
