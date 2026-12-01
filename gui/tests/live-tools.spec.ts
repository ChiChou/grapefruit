import { test, expect } from "@playwright/test";

for (const platform of ["fruity", "droid"]) test(`${platform} live tools use agent memory and module APIs without radare2`, async ({ page }) => {
  const r2: string[] = [];
  page.on("request", (request) => { if (/radare2\.wasm|\/r2\/worker|\/r2\/client/.test(request.url())) r2.push(request.url()); });
  page.on("websocket", (socket) => socket.on("framesent", ({ payload }) => { if (String(payload).includes("/r2")) r2.push(String(payload)); }));
  const visit = (view: string) => page.goto(`/tests/fixtures/live-tools.html?view=${view}&platform=${platform}`);
  await visit("hex");
  await expect(page.getByRole("textbox", { name: "Memory address", exact: true })).toHaveValue("0xffff000000001000");
  await expect.poll(() => page.evaluate(() => (window as any).calls.filter((c: any) => c.method === "memory.dump").length)).toBe(1);
  await page.getByRole("button", { name: "Seek next module" }).click();
  await expect(page.getByRole("textbox", { name: "Memory address", exact: true })).toHaveValue("0xffff000000003000");
  await expect.poll(() => page.evaluate(() => (window as any).calls.filter((c: any) => c.method === "memory.dump").at(-1)?.args[0])).toBe("0xffff000000003000");
  await visit("binaries");
  await expect(page.getByRole("button", { name: "Dependencies for Fixture" })).toBeVisible();
  await page.getByRole("button", { name: "Dependencies for Fixture" }).click();
  await expect.poll(() => page.evaluate(() => (window as any).calls.some((c: any) => c.method === "symbol.dependencies" && c.args[0] === "/app/Fixture"))).toBe(true);
  await page.getByRole("textbox", { name: "Filter modules" }).fill("Library");
  await expect(page.getByRole("button", { name: "Dependencies for Fixture" })).toHaveCount(0);
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  expect(await page.evaluate(() => (window as any).opened[0].params.modulePath)).toBe("/lib/Library");
  await visit("maps");
  await expect(page.getByRole("button", { name: "Inspect region 0xffff000000001000" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Inspect region 0xffff000000003000" })).toBeVisible();
  await page.getByRole("button", { name: "r-x", exact: true }).click();
  await expect(page.getByRole("button", { name: "Inspect region 0xffff000000003000" })).toHaveCount(0);
  await visit("overview");
  await expect(page.getByRole("region", { name: "Module information" })).toContainText("arm64 · 64-bit · darwin · Mach-O");
  await expect(page.getByRole("region", { name: "Module information" })).toContainText("Image ID: 07070707070707070707070707070707");
  await expect(page.getByRole("region", { name: "Memory sample" })).toContainText(/SHA-256: [a-f0-9]{64}/);
  await expect(page.getByText("exported_function", { exact: true })).toBeVisible();
  await expect(page.getByText("__text", { exact: true })).toBeVisible();
  await page.getByRole("combobox", { name: "Overview module" }).selectOption("/lib/Library");
  await expect(page.getByRole("region", { name: "Module information" })).toContainText("0xffff000000003000");
  expect(r2).toEqual([]);
});

test("overview still shows layout when the memory sample is unreadable, and supports non-ARM targets", async ({ page }) => {
  await page.goto("/tests/fixtures/live-tools.html?view=overview&unreadable=1&arch=x64");
  await expect(page.getByRole("region", { name: "Module information" })).toContainText("x64 · 64-bit");
  await expect(page.getByRole("alert")).toHaveText("Mapping is not readable");
  await expect(page.getByText("__text", { exact: true })).toBeVisible();
});
