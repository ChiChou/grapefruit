import { test, expect } from "@playwright/test";

test("Home exposes findings and runtime tools only after detection", async ({ page }) => {
  await page.goto("/files");
  await page.evaluate(async () => { const { mount } = await import("/tests/fixture.tsx"); mount("home"); });
  await expect(page.getByRole("heading", { name: "test.fixture" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Insights" })).toContainText("File sharing enabled");
  await expect(page.getByRole("button", { name: "Permissions · 1" })).toBeVisible();
  await page.getByText("Background modes · 1", { exact: true }).click();
  await expect(page.getByText("audio", { exact: true })).toBeVisible();
  await page.getByRole("region", { name: "Insights" }).getByRole("button", { name: "Info.plist" }).click();
  await expect(page.locator("output")).toHaveText("infoPlist");
  await expect(page.getByRole("button", { name: "React Native", exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "IL2CPP", exact: true })).toHaveCount(0);
  await expect(page.getByText("Flutter mounted", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Load runtimes" }).click();
  await expect(page.getByRole("button", { name: "React Native", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "IL2CPP", exact: true })).toBeVisible();
  await expect(page.getByText("Flutter mounted", { exact: true })).toBeVisible();
});

test("session chrome keeps only target switching and returns Home in place", async ({ page }) => {
  await page.goto("/files");
  await page.evaluate(async () => { const { mount } = await import("/tests/fixture.tsx"); mount("home"); });
  const banner = page.getByRole("banner");
  await expect(banner.getByRole("button", { name: "Targets", exact: true })).toBeVisible();
  await expect(banner.getByRole("link", { name: "Files", exact: true })).toHaveCount(0);
  await expect(banner.getByRole("link", { name: "Grapefruit", exact: true })).not.toHaveAttribute("target", "_blank");
  await expect(page.getByRole("navigation", { name: "Navigation", exact: true }).getByRole("link", { name: "Files", exact: true })).toBeVisible();
});

test("plist tree preserves empty dictionaries, arrays and nested values", async ({ page }) => {
  await page.goto("/files");
  await page.evaluate(async () => { const { mount } = await import("/tests/fixture.tsx"); mount("plist"); });
  await expect(page.getByRole("treeitem", { name: "UILaunchScreen: {}", exact: true })).toBeVisible();
  await expect(page.getByRole("treeitem", { name: "Empty: []", exact: true })).toBeVisible();
  await page.getByRole("treeitem", { name: "Values: [...3 items]", exact: true }).click();
  await expect(page.getByRole("treeitem", { name: "[1]: false", exact: true })).toBeVisible();
  await page.getByRole("treeitem", { name: "Nested: {...1 items}", exact: true }).click();
  await expect(page.getByRole("treeitem", { name: "options: []", exact: true })).toBeVisible();
  await expect(page.getByRole("tree")).not.toContainText("[object Object]");
});

test("Apps and Processes share a persistent toolbar", async ({ page }) => {
  await page.route("**/api/devices", (route) => route.fulfill({ json: [{ id: "fixture", name: "Test device", type: "usb", removable: false }] }));
  await page.route("**/api/device/fixture/info", (route) => route.fulfill({ json: { name: "Test device", arch: "arm64", os: { name: "iOS", version: "16" } } }));
  await page.route("**/api/device/fixture/apps", (route) => route.fulfill({ json: [] }));
  await page.route("**/api/device/fixture/processes", (route) => route.fulfill({ json: [] }));
  await page.goto("/");
  await expect(page).toHaveURL(/\/list\/fixture\/apps$/);
  await page.getByRole("searchbox", { name: "Search apps..." }).fill("Mail");
  const nav = page.getByRole("navigation", { name: "Device", exact: true });
  const searchBox = await page.getByRole("searchbox").boundingBox();
  const tabBox = await nav.boundingBox();
  expect(Math.abs(tabBox!.y + tabBox!.height / 2 - searchBox!.y - searchBox!.height / 2)).toBeLessThan(2);
  expect(tabBox!.x).toBeGreaterThan(searchBox!.x + searchBox!.width);
  await page.evaluate(() => { (window as any).deviceToolbar = document.querySelector('nav[aria-label="Device"]')!.parentElement; });
  await nav.getByRole("link", { name: "Processes" }).click();
  await expect(page.getByRole("searchbox", { name: "Search processes..." })).toHaveValue("");
  expect(await page.evaluate(() => (window as any).deviceToolbar === document.querySelector('nav[aria-label="Device"]')!.parentElement)).toBe(true);
  await nav.getByRole("link", { name: "Apps" }).click();
  await expect(page.getByRole("searchbox", { name: "Search apps..." })).toHaveValue("Mail");
});
