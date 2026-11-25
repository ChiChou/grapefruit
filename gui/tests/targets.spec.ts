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
  await expect(page.getByRole("heading", { name: "test.fixture" })).toBeVisible();
}

test("target picker keeps the workspace until selection and supports keyboard switching", async ({ page }) => {
  await mount(page);
  const route = page.getByTestId("fixture-route");
  const original = "/workspace/fruity/fixture/app/test.fixture/general";
  await page.evaluate(() => { (window as any).workspaceHeader = Array.from(document.querySelectorAll("header")).find((header) => header.getBoundingClientRect().height > 0); });
  const trigger = page.getByRole("button", { name: "Targets", exact: true });
  await trigger.click();
  const picker = page.getByRole("dialog", { name: "Targets" });
  await expect(picker.getByRole("combobox", { name: "Device" })).toContainText("iPhone");
  const search = picker.getByRole("searchbox");
  await expect(search).toBeFocused();
  const current = picker.getByRole("link", { name: "Fixture test.fixture Current target", exact: true });
  await expect(current).toHaveAttribute("aria-current", "page");
  await expect(current).toHaveAttribute("href", original);
  await search.fill("unknown");
  await expect(picker.getByRole("status")).toHaveText("No results found");
  await expect(route).toHaveText(original);
  await search.press("Escape");
  await expect(picker).toBeHidden();
  await expect(trigger).toBeFocused();
  await trigger.click();
  await current.click();
  await expect(picker).toBeHidden();
  await expect(route).toHaveText(original);
  await trigger.click();
  await search.fill("com.apple.mail");
  await search.press("ArrowDown");
  await expect(picker.getByRole("link", { name: "Mail com.apple.mail", exact: true })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(picker).toBeHidden();
  await expect(route).toHaveText("/workspace/fruity/fixture/app/com.apple.mail");
  expect(await page.evaluate(() => (window as any).workspaceHeader === Array.from(document.querySelectorAll("header")).find((header) => header.getBoundingClientRect().height > 0))).toBe(true);
});

test("device and process selection use the destination platform and can open separately", async ({ page }) => {
  await mount(page);
  await page.getByRole("button", { name: "Targets", exact: true }).click();
  const picker = page.getByRole("dialog", { name: "Targets" });
  await picker.getByRole("combobox", { name: "Device" }).click();
  await page.getByRole("option", { name: "Pixel", exact: true }).click();
  await expect(picker.getByRole("link", { name: "Camera com.android.camera 52", exact: true })).toHaveAttribute("href", "/workspace/droid/android/app/com.android.camera");
  await picker.getByRole("button", { name: "Processes", exact: true }).click();
  await picker.getByRole("searchbox").fill("123");
  const process = picker.getByRole("link", { name: "System Service /system/bin/service 123", exact: true });
  const destination = "/workspace/droid/android/daemon/123?name=System%20Service";
  await expect(process).toHaveAttribute("href", destination);
  const separate = picker.getByRole("link", { name: "Open in new window · System Service", exact: true });
  await expect(separate).toHaveAttribute("target", "_blank");
  await expect(picker.getByRole("link", { name: "Manage devices" })).toHaveAttribute("target", "_blank");
  await page.context().route(`**${destination}`, (route) => route.fulfill({ contentType: "text/html", body: "<h1>New target</h1>" }));
  const popupPromise = page.waitForEvent("popup");
  await separate.click();
  const popup = await popupPromise;
  await expect(popup).toHaveURL(new RegExp("/workspace/droid/android/daemon/123\\?name=System%20Service$"));
  await expect(page.getByTestId("fixture-route")).toHaveText("/workspace/fruity/fixture/app/test.fixture/general");
  await expect(page.getByRole("heading", { name: "test.fixture" })).toBeVisible();
  await popup.close();
});

test("empty and failed device discovery retain access to device management and retry", async ({ page }) => {
  await mount(page);
  let failed = false;
  await page.route("**/api/devices", (route) => failed ? route.fulfill({ status: 503 }) : route.fulfill({ json: [] }));
  await page.getByRole("button", { name: "Targets", exact: true }).click();
  const picker = page.getByRole("dialog", { name: "Targets" });
  await expect(picker.getByRole("status")).toHaveText("No devices found");
  await expect(picker.getByRole("link", { name: "Manage devices" })).toBeVisible();
  failed = true;
  await picker.getByRole("button", { name: "Reload" }).click();
  await expect(picker.getByRole("alert")).toHaveText("Failed to fetch devices");
  failed = false;
  await picker.getByRole("button", { name: "Reload" }).click();
  await expect(picker.getByRole("status")).toHaveText("No devices found");
});
