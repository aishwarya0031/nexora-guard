import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const VIEWPORTS = [
  { name: 'mobile', width: 390, height: 844 },
  { name: 'tablet', width: 768, height: 1024 },
  { name: 'desktop', width: 1440, height: 900 },
];

const PUBLIC_ROUTES = ['/', '/how-it-works', '/security', '/pricing', '/docs', '/contact'];

test.describe('Marketing pages', () => {
  for (const route of PUBLIC_ROUTES) {
    test(`renders ${route} with zero critical/serious axe violations`, async ({ page }) => {
      await page.goto(route);
      await expect(page.locator('main')).toBeVisible();
      const results = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa'])
        .analyze();
      const severe = results.violations.filter(
        (v) => v.impact === 'critical' || v.impact === 'serious'
      );
      expect(severe, JSON.stringify(severe, null, 2)).toEqual([]);
    });
  }

  for (const vp of VIEWPORTS) {
    test(`no horizontal overflow on / at ${vp.name} (${vp.width}x${vp.height})`, async ({ page }) => {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await page.goto('/');
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth > window.innerWidth + 1
      );
      expect(overflow).toBe(false);
    });
  }

  test('redirects unauthenticated /app visits to /login', async ({ page }) => {
    await page.goto('/app');
    await expect(page).toHaveURL(/\/login/);
  });
});
