import { expect, Page, test } from '@playwright/test';
import { certificateFor } from './fixtures';

// The specs run in order against the main admin server. They never log in with the real password.
test.describe.configure({ mode: 'serial' });

const mainUrl = process.env.ADMIN_URL!;
const mainOrigin = new URL(mainUrl).origin;

/**
 * The server must refuse the connection before any page: `goto` fails, or (when the refusal comes
 * back as a late TLS alert) Playwright's own client-certificate proxy answers with its 503 error
 * page. That page is not from the admin server, and either way no login form appears. The Rust
 * tests (tests/tls.rs) pin the exact TLS behaviour.
 */
async function expectRefused(page: Page, url: string) {
  const response = await page.goto(url).catch(() => null);
  if (response) {
    expect(response.status()).toBe(503);
    expect(await page.content()).toContain('Playwright client-certificate error');
  }
  await expect(page.getByRole('button', { name: 'Log in' })).toHaveCount(0);
}

test('no client certificate: the TLS handshake fails before any page is served', async ({ browser }) => {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  try {
    await expectRefused(await context.newPage(), `${mainUrl}/login`);
  } finally {
    await context.close();
  }
});

test('a certificate from another admin CA is refused', async ({ browser }) => {
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    clientCertificates: [certificateFor(mainOrigin, 'OTHER_CLIENT_CERT', 'OTHER_CLIENT_KEY')],
  });
  try {
    await expectRefused(await context.newPage(), `${mainUrl}/login`);
  } finally {
    await context.close();
  }
});

test('the right certificate with a wrong password is still refused at login', async ({ browser }) => {
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    clientCertificates: [certificateFor(mainOrigin, 'ADMIN_CLIENT_CERT', 'ADMIN_CLIENT_KEY')],
  });
  try {
    const page = await context.newPage();
    await page.goto(`${mainUrl}/login`);
    await page.getByLabel('User name').fill('admin');
    await page.getByLabel('Password', { exact: true }).fill('not the password');
    await page.getByRole('button', { name: 'Log in' }).click();
    await expect(page.getByRole('alert')).toHaveText('Wrong user name or password.');
  } finally {
    await context.close();
  }
});
