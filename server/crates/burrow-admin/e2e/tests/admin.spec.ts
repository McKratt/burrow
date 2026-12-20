import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Page } from '@playwright/test';
import { expect, test } from './fixtures';

// The specs run in order and share one registry and one admin account per server.
test.describe.configure({ mode: 'serial' });

const SCREENSHOTS = process.env.SCREENSHOTS === '1';
const SHOT_DIR = path.resolve(__dirname, '../../../../../docs/img/admin');
const NEW_PASSWORD = 'a long synthetic password';

type Server = { url: string; password: string };
const main: Server = { url: process.env.ADMIN_URL!, password: process.env.ADMIN_PASSWORD! };
const noCa: Server = { url: process.env.ADMIN_NOCA_URL!, password: process.env.ADMIN_NOCA_PASSWORD! };

async function shot(page: Page, name: string) {
  if (!SCREENSHOTS) return;
  fs.mkdirSync(SHOT_DIR, { recursive: true });
  await page.screenshot({ path: path.join(SHOT_DIR, `${name}.png`) });
}

async function logIn(page: Page, server: Server) {
  await page.goto(`${server.url}/login`);
  await page.getByLabel('User name').fill('admin');
  await page.getByLabel('Password', { exact: true }).fill(server.password);
  await page.getByRole('button', { name: 'Log in' }).click();
}

/** Fail the spec when a dialog opens: the pages must never run injected script. */
function noDialogs(page: Page): string[] {
  const dialogs: string[] = [];
  page.on('dialog', async (dialog) => {
    dialogs.push(dialog.message());
    await dialog.dismiss();
  });
  return dialogs;
}

async function addUser(page: Page, name: string) {
  await page.goto(`${main.url}/users`);
  await page.getByLabel('User name').fill(name);
  await page.getByRole('button', { name: 'Add user' }).click();
}

test('an unauthenticated request is sent to the login page', async ({ page }) => {
  await page.goto(`${main.url}/`);
  await expect(page).toHaveURL(`${main.url}/login`);
  await expect(page.getByRole('button', { name: 'Log in' })).toBeVisible();
  await shot(page, '01-login');
});

test('a wrong password is refused with one generic message', async ({ page }) => {
  await page.goto(`${main.url}/login`);
  await page.getByLabel('User name').fill('admin');
  await page.getByLabel('Password', { exact: true }).fill('not the password');
  await page.getByRole('button', { name: 'Log in' }).click();
  await expect(page.getByRole('alert')).toHaveText('Wrong user name or password.');
});

for (const server of [main, noCa]) {
  test(`the first login forces a password change (${server === main ? 'with' : 'without'} CA)`, async ({ page }) => {
    await logIn(page, server);
    await expect(page).toHaveURL(`${server.url}/password`);
    await expect(page.getByText('The initial password must be changed')).toBeVisible();
    // Every other page is closed until the password changes.
    await page.goto(`${server.url}/users`);
    await expect(page).toHaveURL(`${server.url}/password`);
    if (server === main) await shot(page, '02-change-password');

    await page.getByLabel('Current password', { exact: true }).fill(server.password);
    await page.getByLabel('New password (at least 12 characters)', { exact: true }).fill(NEW_PASSWORD);
    await page.getByLabel('Repeat the new password', { exact: true }).fill(NEW_PASSWORD);
    await page.getByRole('button', { name: 'Change password' }).click();
    await expect(page).toHaveURL(`${server.url}/`);
    await expect(page.getByRole('heading', { name: 'Status' })).toBeVisible();
    server.password = NEW_PASSWORD;
  });
}

test('the status page counts users and devices', async ({ page }) => {
  await logIn(page, main);
  await expect(page.getByRole('cell', { name: 'enabled' })).toBeVisible();
  await shot(page, '03-status');
});

test('the admin adds users', async ({ page }) => {
  await logIn(page, main);
  await addUser(page, 'alice');
  await expect(page.getByText('User alice added.')).toBeVisible();
  await addUser(page, 'bob');
  await expect(page.getByText('User bob added.')).toBeVisible();
  await shot(page, '04-users');
});

test('a hostile user name is refused and never runs', async ({ page }) => {
  const dialogs = noDialogs(page);
  await logIn(page, main);
  await addUser(page, '<script>alert(1)</script>');
  // Refused with an escaped message; if it were accepted it would show as text.
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(page.locator('main script')).toHaveCount(0);
  await page.goto(`${main.url}/devices`);
  await page.goto(`${main.url}/users`);
  expect(dialogs).toEqual([]);
});

/** A P-256 key and certificate request; returns the CSR PEM and the fingerprint the device shows. */
function makeRequest(label: string): { csr: string; fingerprint: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'burrow-e2e-device-'));
  try {
    const key = path.join(dir, 'device.key');
    const csrFile = path.join(dir, 'device.csr');
    execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', key]);
    execFileSync('openssl', ['req', '-new', '-key', key, '-subj', `/CN=${label}`, '-out', csrFile]);
    const pub = execFileSync('openssl', ['req', '-in', csrFile, '-pubkey', '-noout']);
    const der = execFileSync('openssl', ['pkey', '-pubin', '-outform', 'DER'], { input: pub });
    const digest = execFileSync('openssl', ['dgst', '-sha256', '-r'], { input: der, encoding: 'utf8' });
    return { csr: fs.readFileSync(csrFile, 'utf8'), fingerprint: digest.split(' ')[0] };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('the admin enrolls a device and downloads its certificate bundle', async ({ page }) => {
  const { csr, fingerprint } = makeRequest('alice-phone');
  await logIn(page, main);
  await page.goto(`${main.url}/enroll`);
  await page.getByLabel('User name').fill('alice');
  await page.getByLabel('Device label').fill('alice-phone');
  await page.getByLabel('Certificate request (PEM)').fill(csr);
  await shot(page, '06-enroll');
  await page.getByRole('button', { name: 'Check the request' }).click();

  await expect(page.getByRole('heading', { name: 'Confirm the device key' })).toBeVisible();
  // The page never shows the fingerprint: the admin reads it on the device.
  await expect(page.getByText(fingerprint)).toHaveCount(0);
  await page.getByLabel('Key fingerprint shown on the device').fill(fingerprint);
  await page.getByLabel('Your password').fill(NEW_PASSWORD);
  await shot(page, '07-enroll-confirm');
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: 'Sign and download' }).click(),
  ]);
  const bundle = fs.readFileSync((await download.path())!, 'utf8');
  expect(bundle.match(/-----BEGIN CERTIFICATE-----/g)).toHaveLength(2);
  expect(bundle).not.toContain('PRIVATE KEY');
});

test('a wrong device fingerprint signs nothing', async ({ page }) => {
  const { csr } = makeRequest('bob-phone');
  await logIn(page, main);
  await page.goto(`${main.url}/enroll`);
  await page.getByLabel('User name').fill('bob');
  await page.getByLabel('Device label').fill('bob-phone');
  await page.getByLabel('Certificate request (PEM)').fill(csr);
  await page.getByRole('button', { name: 'Check the request' }).click();
  await page.getByLabel('Key fingerprint shown on the device').fill('0'.repeat(64));
  await page.getByLabel('Your password').fill(NEW_PASSWORD);
  await page.getByRole('button', { name: 'Sign and download' }).click();
  await expect(page.getByRole('heading', { name: 'Enrollment failed' })).toBeVisible();
});

test('revoking a device asks for the password again', async ({ page }) => {
  await logIn(page, main);
  await page.goto(`${main.url}/devices`);
  const row = page.getByRole('row', { name: /alice-phone/ });
  await expect(row).toContainText('active');
  await shot(page, '05-devices');

  await row.locator('input[name=confirm_password]').fill('not the password');
  await row.getByRole('button', { name: 'Revoke' }).click();
  await expect(page.getByRole('alert')).toHaveText('The password is wrong. Nothing was changed.');
  await expect(page.getByRole('row', { name: /alice-phone/ })).toContainText('active');

  const again = page.getByRole('row', { name: /alice-phone/ });
  await again.locator('input[name=confirm_password]').fill(NEW_PASSWORD);
  await again.getByRole('button', { name: 'Revoke' }).click();
  await expect(page.getByText('Device revoked.')).toBeVisible();
  await expect(page.getByRole('row', { name: /alice-phone/ })).toContainText('revoked');
});

test('disabling a user asks for the password', async ({ page }) => {
  await logIn(page, main);
  await page.goto(`${main.url}/users`);
  const row = page.getByRole('row', { name: /bob/ });
  await row.locator('input[name=confirm_password]').fill(NEW_PASSWORD);
  await row.getByRole('button', { name: 'Disable' }).click();
  await expect(page.getByText('User disabled.')).toBeVisible();
  await expect(page.getByRole('row', { name: /bob/ })).toContainText('disabled');
});

test('the CA page is available when the tool has a CA directory', async ({ page }) => {
  await logIn(page, main);
  await page.goto(`${main.url}/ca`);
  await expect(page.getByText('A CA already exists in the CA directory.')).toBeVisible();
  await shot(page, '08-ca');
});

test('the CA and enrollment pages are disabled without --ca-dir', async ({ page }) => {
  await logIn(page, noCa);
  for (const route of ['/ca', '/enroll']) {
    await page.goto(`${noCa.url}${route}`);
    await expect(page.getByText('The certificate authority is not available.')).toBeVisible();
    await expect(page.locator('form[action^="/ca"], form[action^="/enroll"]')).toHaveCount(0);
  }
  await page.goto(`${noCa.url}/ca`);
  await shot(page, '09-ca-disabled');
});
