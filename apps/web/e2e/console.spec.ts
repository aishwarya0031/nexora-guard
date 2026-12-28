import { test, expect } from '@playwright/test';

const TEST_EMAIL = process.env.E2E_USER_EMAIL;
const TEST_PASSWORD = process.env.E2E_USER_PASSWORD;

test.describe('Authenticated console flows', () => {
  test.skip(!TEST_EMAIL || !TEST_PASSWORD, 'Set E2E_USER_EMAIL and E2E_USER_PASSWORD to run live auth e2e.');

  test('signs in via cookie session, opens console pages, verifies audit, logs out', async ({ page }) => {
    await page.goto('/login');
    await page.getByLabel('Work email').fill(TEST_EMAIL!);
    await page.getByLabel('Password').fill(TEST_PASSWORD!);
    await page.getByRole('button', { name: 'Sign in' }).click();

    await expect(page).toHaveURL(/\/app/);
    await expect(page.getByRole('heading', { name: 'Security Overview' })).toBeVisible();

    // Ensure no admin Bearer tokens or CSRF leaks in localStorage
    const localKeys = await page.evaluate(() => Object.keys(window.localStorage));
    expect(localKeys.join(',')).not.toMatch(/token|secret|bearer|api_key/i);

    await page.getByRole('link', { name: 'Approvals' }).click();
    await expect(page.getByRole('heading', { name: 'Approval Inbox' })).toBeVisible();

    await page.getByRole('link', { name: 'Audit & Integrity' }).click();
    await expect(page.getByRole('heading', { name: 'Audit & Integrity' })).toBeVisible();
    await page.getByRole('button', { name: 'Verify chain' }).click();
    await expect(
      page.getByRole('main').getByText(/^(Verified intact|Integrity violation detected)$/)
    ).toBeVisible();

    await page.getByRole('button', { name: 'Sign out' }).click();
    await expect(page).toHaveURL(/\/login/);
  });
});
