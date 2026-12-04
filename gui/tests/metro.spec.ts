import { test, expect } from "@playwright/test";
import { metro } from "../scripts/fixtures/hermes";

test("Metro modules link dependencies and exported functions to code views", async ({ page }) => {
  const requests: string[] = [];
  page.on("request", (request) => requests.push(request.url()));
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "metro.hbc", mimeType: "application/octet-stream", buffer: Buffer.from(metro()) });
  await page.getByRole("button", { name: "Browse modules", exact: true }).click();
  await page.getByRole("button", { name: "Module 0", exact: true }).click();
  await expect(page.getByRole("region", { name: "Module 0 metadata" })).toContainText("first");
  await page.getByRole("button", { name: "Dependency: Module 1", exact: true }).click();
  await expect(page.getByRole("region", { name: "Module 1 metadata" })).toContainText("second");
  await page.getByRole("button", { name: "Module 0", exact: true }).click();
  await page.getByRole("button", { name: "Export: answer", exact: true }).click();
  await page.getByRole("button", { name: "Open function view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Decompiled", exact: true }).click();
  await expect(page.locator("pre:visible")).toContainText("return 42");
  expect(requests.some((url) => /radare2|\/r2\/worker|\/api\//.test(url))).toBe(false);
});
