import { test, expect } from "@playwright/test";

test("APK selector is a horizontal tab row with keyboard switching", async ({ page }) => {
  await page.goto("/tests/fixtures/apk.html");
  const tabs = page.getByRole("tablist", { name: "APK files" });
  const base = tabs.getByRole("tab", { name: "base.apk", exact: true });
  const split = tabs.getByRole("tab", { name: "split_config.arm64_v8a.apk", exact: true });
  await expect(base).toHaveAttribute("aria-selected", "true");
  expect((await base.boundingBox())!.y).toBe((await split.boundingBox())!.y);
  await expect(tabs.getByRole("button")).toHaveCount(0);
  await base.focus();
  await base.press("ArrowRight");
  await expect(split).toBeFocused();
  await expect(split).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("table")).toContainText("lib");
  await split.press("Home");
  await expect(base).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("table")).toContainText("classes.dex");
});
