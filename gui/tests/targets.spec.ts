import { test, expect, type Page } from "@playwright/test";

async function mount(page: Page) {
  await page.route("**/api/devices", (route) => route.fulfill({ json: [
    { id: "android", name: "Pixel", type: "usb" },
    { id: "fixture", name: "iPhone", type: "usb" },
  ] }));
  await page.route("**/api/device/*/info", (route) => route.fulfill({ json: { arch: "arm64", os: { name: route.request().url().includes("android") ? "Android" : "iOS" } } }));
  await page.route("**/api/device/fixture/apps", (route) => route.fulfill({ json: [
    { name: "Mail", identifier: "com.apple.mail", pid: 0 },
    { name: "Fixture", identifier: "test.fixture", pid: 42 },
  ] }));
  await page.route("**/api/device/android/apps", (route) => route.fulfill({ json: [{ name: "Camera", identifier: "com.android.camera", pid: 52 }] }));
  await page.route("**/api/device/android/processes", (route) => route.fulfill({ json: [{ name: "System Service", pid: 123, path: "/system/bin/service" }] }));
  await page.route("**/api/device/*/icon/*", (route) => route.fulfill({ status: 404 }));
  await page.goto("/files");
  await page.evaluate(async () => { const { mount } = await import("/tests/fixture.tsx"); mount("home"); });
  await expect(page.getByRole("heading", { name: "Fixture", exact: true })).toBeVisible();
}

test("session identity lives in the top chrome and Session returns to the launcher", async ({ page }) => {
  await mount(page);
  const chrome = page.getByRole("banner");
  await expect(chrome.getByText("test.fixture", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Switch session", exact: true })).toHaveCount(0);
  await expect(chrome.getByRole("link", { name: "Session", exact: true })).toHaveAttribute("href", "/");
});
