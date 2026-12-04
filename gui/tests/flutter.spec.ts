import { test, expect } from "@playwright/test";
import { resolve } from "node:path";

test("Flutter libraries and methods open shared ARM64 code views without radare2", async ({ page }) => {
  const requests: string[] = [];
  page.on("request", (request) => requests.push(request.url()));
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles(resolve(import.meta.dirname, "../../externals/radare/r2flutter/test/bins/android/first/libapp.so"));
  await page.getByRole("button", { name: "Browse types", exact: true }).click();
  await page.getByRole("textbox", { name: "Search...", exact: true }).fill("Object");
  await page.getByRole("button", { name: /^Object(?: dart_core)?$/ }).click();
  await expect(page.getByRole("region", { name: "Object metadata", exact: true })).toContainText("dart_core");
  await page.getByRole("button", { name: "Object.noSuchMethod", exact: true }).click();
  await expect(page.locator('[data-address="0x66768"]')).toContainText("stp");
  await page.getByRole("button", { name: "Open function view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Graph", exact: true }).click();
  await expect(page.getByRole("status", { name: "Graph zoom" })).toBeVisible();
  await page.getByRole("button", { name: "Browse object pool", exact: true }).click();
  await page.getByRole("button", { name: /^pp\+0x10 / }).click();
  await expect(page.getByRole("region", { name: /^pp\+0x10 .* metadata$/ })).toContainText("Pool offset");
  expect(requests.some((url) => url.endsWith("/flutter/flutter.wasm"))).toBe(true);
  expect(requests.some((url) => /radare2|\/r2\/worker|\/api\//.test(url))).toBe(false);
});
