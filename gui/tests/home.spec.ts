import { test, expect } from "@playwright/test";

test("Home centers its welcome content and remains scrollable on an iPad", async ({ page }, info) => {
  await page.setViewportSize({ width: 2560, height: 1440 });
  await page.goto("/files");
  await page.evaluate(async () => { const { mount } = await import("/tests/fixture.tsx"); mount("home"); });
  const content = page.getByTestId("home-content");
  await expect(page.getByRole("region", { name: "App summary" })).toContainText("Fixture");
  const geometry = await content.evaluate((element) => {
    const box = element.getBoundingClientRect();
    const parent = element.parentElement!.getBoundingClientRect();
    return { x: Math.abs(box.left + box.width / 2 - parent.left - parent.width / 2), y: Math.abs(box.top + box.height / 2 - parent.top - parent.height / 2) };
  });
  expect(geometry.x).toBeLessThan(2); expect(geometry.y).toBeLessThan(2);
  await page.screenshot({ path: info.outputPath("home-desktop.png") });
  await page.setViewportSize({ width: 1024, height: 768 });
  await expect(page.getByRole("heading", { name: "Fixture" })).toBeInViewport();
  expect(await content.evaluate((element) => element.scrollWidth <= element.clientWidth)).toBe(true);
  await page.screenshot({ path: info.outputPath("home-ipad.png") });
});

test("Home trims duplicated navigation and keeps lengthy metadata accessible", async ({ page }) => {
  await page.goto("/files");
  await page.evaluate(async () => { const { mount } = await import("/tests/fixture.tsx"); mount("home"); });
  const home = page.getByTestId("home-content");
  await expect(home.getByRole("heading", { name: "Fixture", exact: true })).toBeVisible();
  await expect(home.getByRole("button", { name: "Memory Scanner", exact: true })).toHaveCount(0);
  await expect(home.getByText("Ready", { exact: true })).toHaveCount(0);
  const languages = home.getByRole("button", { name: "Languages / 41", exact: true });
  await languages.click();
  const popup = page.getByRole("dialog");
  await expect(popup).toContainText("German");
  await expect(popup).toContainText("Development language: en");
  await page.keyboard.press("Escape");
  await expect(languages).toBeFocused();
  for (const width of [2560, 1024]) {
    await page.setViewportSize({ width, height: 900 });
    const paths = home.getByRole("region", { name: "Directories", exact: true });
    const rows = await paths.locator("dd").evaluateAll((nodes) => nodes.map((node) => node.getBoundingClientRect().height));
    expect(Math.max(...rows)).toBeLessThanOrEqual(25);
    const link = paths.getByRole("button", { name: /^\/var\/mobile\/Containers\/Data\/Application\/.*3423$/ });
    await expect(link).toHaveAttribute("title", /06BCEA54-4920-47C6-BBA1-72BDDABF3423$/);
    await link.click();
    await expect(page.locator("output")).toHaveText("files");
  }
});

test("Home exposes findings and runtime tools only after detection", async ({ page }) => {
  await page.goto("/files");
  await page.evaluate(async () => { const { mount } = await import("/tests/fixture.tsx"); mount("home"); });
  await expect(page.getByRole("heading", { name: "Fixture" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Insights" })).toContainText("File sharing enabled");
  await expect(page.getByRole("button", { name: "Permissions / 1" })).toBeVisible();
  await page.getByText("Background modes / 1", { exact: true }).click();
  await expect(page.getByText("audio", { exact: true })).toBeVisible();
  await page.getByRole("region", { name: "Insights" }).getByRole("button", { name: "Info.plist" }).click();
  await expect(page.locator("output")).toHaveText("infoPlist");
  await expect(page.getByRole("button", { name: "React Native Runtime", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "IL2CPP Assemblies", exact: true })).toHaveCount(0);
  await expect(page.getByText("Flutter mounted", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Load runtimes" }).click();
  await expect(page.getByRole("button", { name: "React Native Runtime", exact: true }).first()).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Navigation", exact: true }).getByRole("button", { name: "IL2CPP Assemblies", exact: true })).toBeVisible();
  await expect(page.getByText("Flutter mounted", { exact: true })).toBeVisible();
});

test("session chrome retains both workspaces and keeps session switching in its context bar", async ({ page }) => {
  await page.goto("/files");
  await page.evaluate(async () => { const { mount } = await import("/tests/fixture.tsx"); mount("home"); });
  const banner = page.getByRole("banner");
  await expect(page.getByRole("button", { name: "Switch session", exact: true })).toBeVisible();
  await expect(banner.getByRole("link", { name: "Binaries", exact: true })).toBeVisible();
  await expect(banner.getByRole("link", { name: "Session", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(banner.getByRole("link", { name: "Grapefruit", exact: true })).not.toHaveAttribute("target", "_blank");
  await expect(page.getByRole("navigation", { name: "Navigation", exact: true }).getByRole("button", { name: "Files", exact: true })).toBeVisible();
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

test("Apps and Processes share a persistent toolbar", async ({ page }, info) => {
  await page.route("**/api/devices", (route) => route.fulfill({ json: [{ id: "fixture", name: "Test device", type: "usb", removable: false }] }));
  await page.route("**/api/device/fixture/info", (route) => route.fulfill({ json: { name: "Test device", arch: "arm64", os: { name: "iOS", version: "16" } } }));
  await page.route("**/api/device/fixture/apps", (route) => route.fulfill({ json: [] }));
  let load!: () => void;
  const pending = new Promise<void>((resolve) => { load = resolve; });
  await page.route("**/api/device/fixture/processes", async (route) => { await pending; await route.fulfill({ json: [{ pid: 42, name: "Fixture", user: "mobile", path: "/app/Fixture" }] }); });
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
  const table = page.getByRole("table", { name: "Processes", exact: true });
  await expect(table).toHaveAttribute("aria-busy", "true");
  const headers = await table.locator("th").evaluateAll((cells) => cells.map((cell) => cell.getBoundingClientRect().width));
  await page.screenshot({ path: info.outputPath("processes-loading.png") });
  load();
  await expect(table).toHaveAttribute("aria-busy", "false");
  await expect(table.getByRole("link", { name: "Fixture", exact: true })).toBeVisible();
  expect(await table.locator("th").evaluateAll((cells) => cells.map((cell) => cell.getBoundingClientRect().width))).toEqual(headers);
  expect(await page.evaluate(() => (window as any).deviceToolbar === document.querySelector('nav[aria-label="Device"]')!.parentElement)).toBe(true);
  await nav.getByRole("link", { name: "Apps" }).click();
  await expect(page.getByRole("searchbox", { name: "Search apps..." })).toHaveValue("Mail");
});
