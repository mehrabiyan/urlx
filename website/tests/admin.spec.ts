import { test, expect, type Page } from '@playwright/test';
import { MockAPI } from './helpers/mock-api';

const session = { username: 'root', client_ip: '192.0.2.10' };
const account = {
  id: 'acc1',
  name: 'Billing',
  permissions: ['secrets:create', 'links:list', 'links:read'],
  disabled: false,
  max_expiration: 0,
  max_bytes: 0,
  force_one_time: true,
  monthly_quota: 100,
  created_at: 1700000000,
  used_this_month: 7,
  active_tokens: 1,
};
const token = {
  id: 'tok1',
  name: 'Production',
  prefix: 'urlx_AbCd',
  permissions: ['secrets:create'],
  allowed_ips: ['203.0.113.0/24'],
  rate_limit: 60,
  created_at: 1700000000,
  expires_at: 4102444800,
  revoked_at: 0,
  last_used_at: 0,
  last_used_ip: '',
};

const docs = '# urlx API\n\nBase URL: `https://x.test`\n';

// Answers the admin API and returns the write requests it received.
async function mockAdmin(page: Page, signedIn = true) {
  const writes: { path: string; body: unknown }[] = [];
  let active = signedIn;
  await page.route('**/admin/api/**', async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname.replace('/admin/api', '');
    if (request.method() !== 'GET') {
      writes.push({ path, body: request.postDataJSON() });
      if (path === '/login') {
        active = true;
        return route.fulfill({ json: session });
      }
      if (path.endsWith('/tokens') || path.endsWith('/rotate')) {
        return route.fulfill({ status: 201, json: { token: 'urlx_new' } });
      }
      return route.fulfill({ status: 204 });
    }
    if (!active) {
      return route.fulfill({
        status: 401,
        json: { message: 'Sign in required' },
      });
    }
    if (path === '/session') return route.fulfill({ json: session });
    if (path === '/docs') {
      return route.fulfill({
        contentType: 'text/markdown; charset=utf-8',
        body: docs,
      });
    }
    if (path === '/accounts') {
      return route.fulfill({ json: { accounts: [account] } });
    }
    return route.fulfill({ json: { account, tokens: [token], links: [] } });
  });
  return { writes, expire: () => (active = false) };
}

test.beforeEach(async ({ page }) => {
  await new MockAPI(page).mockConfigEndpoint();
});

test('signs in and shows the accounts', async ({ page }) => {
  const { writes } = await mockAdmin(page, false);
  await page.goto('/admin');
  await page.getByLabel('Username').fill('root');
  await page.getByLabel('Password').fill('hunter2');
  await page.getByLabel('Authenticator code').fill('123456');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('link', { name: /Billing/ })).toBeVisible();
  expect(writes[0].body).toEqual({
    username: 'root',
    password: 'hunter2',
    code: '123456',
  });
});

test('creates a token within the account ceiling and shows it once', async ({
  page,
}) => {
  const { writes } = await mockAdmin(page);
  await page.goto('/admin#/accounts/acc1');
  await page.getByRole('button', { name: 'New token' }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByLabel('Create secrets')).toBeChecked();
  await expect(dialog.getByLabel('Revoke own links')).toHaveCount(0);
  await expect(dialog.getByText('192.0.2.10')).toBeVisible();

  await dialog.getByLabel('Token name').fill('CI');
  await dialog.getByRole('button', { name: 'Read-only' }).click();
  await dialog
    .getByLabel('Allowed IP addresses')
    .fill('192.0.2.1\n10.0.0.0/8, ');
  await dialog.getByRole('button', { name: 'Create token' }).click();

  await expect(page.getByTestId('new-token')).toHaveText('urlx_new');
  // Escape must not throw away a token that cannot be shown again.
  await page.keyboard.press('Escape');
  await expect(page.getByTestId('new-token')).toBeVisible();
  await page.getByRole('button', { name: 'I have saved it' }).click();
  await expect(page.getByTestId('new-token')).toHaveCount(0);

  const body = writes[0].body as Record<string, unknown>;
  expect(body).toMatchObject({
    name: 'CI',
    permissions: ['links:list', 'links:read'],
    allowed_ips: ['192.0.2.1', '10.0.0.0/8'],
    rate_limit: 60,
  });
  const days = ((body.expires_at as number) * 1000 - Date.now()) / 86400000;
  expect(days).toBeGreaterThan(89);
  expect(days).toBeLessThan(92);
});

test('editing a token keeps an untouched expiry', async ({ page }) => {
  const { writes } = await mockAdmin(page);
  await page.goto('/admin#/accounts/acc1');
  const card = page.getByRole('article', { name: 'Production' });
  await card.getByRole('button', { name: 'Edit' }).click();
  await page.getByLabel('Requests per minute').fill('10');
  await page.getByRole('button', { name: 'Save changes' }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  expect(writes[0]).toMatchObject({
    path: '/tokens/tok1',
    body: { rate_limit: 10, expires_at: token.expires_at },
  });
});

test('returns to sign-in when the session ends', async ({ page }) => {
  const { expire } = await mockAdmin(page);
  await page.goto('/admin');
  await expect(page.getByRole('link', { name: /Billing/ })).toBeVisible();
  expire();
  await page.getByRole('link', { name: /Billing/ }).click();
  await expect(
    page.getByRole('heading', { name: 'Admin sign in' }),
  ).toBeVisible();
});

test('shows the API docs and copies them as Markdown', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: async (text: string) => {
          document.documentElement.dataset.copied = text;
        },
      },
    });
  });
  await mockAdmin(page);
  await page.goto('/admin');
  await page.getByRole('link', { name: 'API docs' }).click();
  await expect(page.getByRole('heading', { name: 'urlx API' })).toBeVisible();
  await page.getByRole('button', { name: 'Copy for AI' }).click();
  await expect(page.getByRole('button', { name: 'Copied' })).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.dataset.copied),
  ).toBe(docs);
});

test('fits a phone screen', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 700 });
  await mockAdmin(page);
  await page.goto('/admin#/accounts/acc1');
  await expect(page.getByRole('article')).toBeVisible();
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  expect(overflow).toBeLessThanOrEqual(0);
  // The page clips sideways overflow, so check the header's last button itself.
  const settings = await page.locator('header button').last().boundingBox();
  expect(settings!.x + settings!.width).toBeLessThanOrEqual(360);
  const link = await page.getByRole('link', { name: 'API docs' }).boundingBox();
  expect(link!.height).toBeLessThanOrEqual(40);
});
