import { test, expect } from "@playwright/test";
import { loginTestUser } from "./helpers";

// CI runs the server in dev mode, so every page must warn that anyone who can
// reach it can sign in as any user.
const bannerText =
  "Dev mode is on: anyone who can reach this server can sign in as any user, including admin. Never run dev mode in production.";

test.describe("Dev mode banner", () => {
  test("is visible on the login page", async ({ page }) => {
    await page.goto("/login");
    const banner = page.locator("#dev-mode-banner");
    await expect(banner).toBeVisible();
    await expect(banner).toHaveText(bannerText);
    // The banner sits at the top of the viewport.
    const box = await banner.boundingBox();
    expect(box?.y).toBe(0);
  });

  test("is visible on the dashboard", async ({ page, context }) => {
    await loginTestUser(context, { username: "dev-mode-banner-user" });
    await page.goto("/");
    const banner = page.locator("#dev-mode-banner");
    await expect(banner).toBeVisible();
    await expect(banner).toHaveText(bannerText);
    // The page header stays visible below the banner.
    await expect(page.locator("header h1")).toBeVisible();
    const bannerBox = await banner.boundingBox();
    const headerBox = await page.locator("header").boundingBox();
    expect(headerBox!.y).toBeGreaterThanOrEqual(
      bannerBox!.y + bannerBox!.height
    );
  });
});
