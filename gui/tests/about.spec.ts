import { test, expect } from "@playwright/test";

test("About opens without navigating and loads dependency notices on demand", async ({ page }) => {
  await page.route("**/api/version", (route) => route.fulfill({ json: { igf: "2.0.0", frida: "17.5.0", node: "v26.0.0", platform: "darwin", arch: "arm64" } }));
  let requested = false;
  page.on("request", (request) => { if (request.url().endsWith("/licenses.json")) requested = true; });
  await page.goto("/files");
  await page.getByRole("button", { name: "About Grapefruit", exact: true }).click();
  await expect(page.getByText("Version 2.0.0", { exact: true })).toBeVisible();
  await expect(page.getByText("darwin · arm64", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "GitHub", exact: true })).toHaveAttribute("href", "https://github.com/ChiChou/grapefruit");
  expect(requested).toBe(false);
  await page.getByRole("button", { name: "Open-source licenses", exact: true }).click();
  await expect(page.getByRole("textbox", { name: "Filter licenses" })).toHaveCount(0);
  const list = page.getByLabel("Dependencies", { exact: true });
  await expect(list.getByRole("button").first()).toBeVisible();
  await list.getByRole("button", { name: /^DDC / }).click();
  await expect(page.frameLocator('iframe[title="License documentation"]').getByText(/Permission is hereby granted/)).toBeVisible();
  await expect(page.locator('iframe[title="License documentation"]')).toHaveAttribute("sandbox", "allow-popups allow-popups-to-escape-sandbox");
  expect((await page.getByRole("dialog").boundingBox())!.width).toBeGreaterThan(1000);
  await expect(page).toHaveURL(/\/files$/);
  expect(requested).toBe(true);
});
