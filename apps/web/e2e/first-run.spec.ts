import { test, expect } from '@playwright/test';

const TEST_EMAIL = process.env.E2E_USER_EMAIL;
const TEST_PASSWORD = process.env.E2E_USER_PASSWORD;

test.describe('First-run fixes', () => {
  test('/register renders with valid slug pattern and zero console errors', async ({ page }) => {
    const consoleErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push(msg.text());
      }
    });
    page.on('pageerror', (err) => {
      consoleErrors.push(err.message);
    });

    await page.goto('/register');
    const slugInput = page.locator('#reg-slug');
    await expect(slugInput).toBeVisible();
    await expect(slugInput).toHaveAttribute('pattern', '[a-z0-9][a-z0-9\\-]{0,62}');

    // Verify the HTML5 pattern compiles under UnicodeSets (v flag) without throwing.
    const patternValid = await slugInput.evaluate((el) => {
      const pattern = el.getAttribute('pattern');
      if (!pattern) return false;
      try {
        new RegExp(`^(?:${pattern})$`, 'v');
        return true;
      } catch {
        return false;
      }
    });
    expect(patternValid).toBe(true);
    expect(consoleErrors).toEqual([]);
  });

  test.describe('Onboarding persistent one-time key', () => {
    test.skip(!TEST_EMAIL || !TEST_PASSWORD, 'Set E2E_USER_EMAIL and E2E_USER_PASSWORD to run live auth e2e.');

    test('shows ngk_live_ key on step 2 banner with Copy button and in step-4 curl snippet without leaking to storage/URL', async ({ page }) => {
      await page.goto('/login');
      await page.getByLabel('Work email').fill(TEST_EMAIL!);
      await page.getByLabel('Password').fill(TEST_PASSWORD!);
      await page.getByRole('button', { name: 'Sign in' }).click();
      await expect(page).toHaveURL(/\/app/);

      await page.goto('/app/onboarding');
      const uniqueAgent = `quickstart-e2e-${Date.now().toString(36)}`;
      await page.locator('#onboard-agent-id').fill(uniqueAgent);
      await page.getByRole('button', { name: 'Create agent', exact: true }).click();

      // Wizard advances to step 2 automatically; persistent banner must stay visible.
      await expect(page.getByRole('heading', { name: /Step 2:/ })).toBeVisible();
      const banner = page.getByRole('region', { name: 'One-time agent API key' });
      await expect(banner).toBeVisible();
      await expect(banner.getByRole('button', { name: 'Copy agent token' })).toBeVisible();
      const tokenText = (await banner.locator('code').textContent())?.trim() ?? '';
      expect(tokenText).toMatch(/^ngk_live_/);

      // Must never persist in localStorage or URL.
      const leakedInStorageOrUrl = await page.evaluate((tok) => {
        const lsValues = Object.values(window.localStorage).join('|');
        const ssValues = Object.values(window.sessionStorage).join('|');
        return (
          lsValues.includes(tok) ||
          ssValues.includes(tok) ||
          window.location.href.includes(tok)
        );
      }, tokenText);
      expect(leakedInStorageOrUrl).toBe(false);

      // Advance to step 4 and verify the exact key appears in the curl snippet.
      await page.getByRole('button', { name: 'Skip (use existing)' }).click();
      await page.getByRole('button', { name: 'Skip policy step' }).click();
      await expect(page.getByRole('heading', { name: /Step 4:/ })).toBeVisible();
      await expect(banner).toBeVisible();
      await expect(page.locator('pre').first()).toContainText(tokenText);
    });
  });
});
