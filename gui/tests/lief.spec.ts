import { test, expect } from "@playwright/test";
import { elf, macho, linkedElf, largeElf } from "../scripts/fixtures/native";
import type { Image } from "../src/lib/lief/types";

test("parses mobile executables in a browser WASM worker without a backend", async ({ page }) => {
  const requests: string[] = [];
  page.on("request", (request) => requests.push(request.url()));
  await page.goto("/tests/fixtures/lief.html");
  await page.waitForFunction(() => "inspect" in window);
  const code = new Uint8Array([0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]);
  for (const [format, bytes] of [["ELF", elf(183, code, true)], ["Mach-O", macho(code)]] as const) {
    const result = await page.evaluate((bytes) => (window as unknown as { inspect(bytes: number[]): Promise<Image> }).inspect(bytes), Array.from(new Uint8Array(bytes)));
    expect(result.info.format).toBe(format);
    const section = result.sections.find((s) => s.name === (format === "ELF" ? ".text" : "__text"));
    expect(section?.offset).toBe(0x1000);
    expect(section?.file_size).toBe(8);
    expect(section?.permissions).toBe("r-x");
  }
  expect(requests.some((url) => url.endsWith("/lief/lief.wasm"))).toBe(true);
  expect(requests.some((url) => /\/api\/|radare2|socket\.io/.test(url))).toBe(false);
});

test("native code and data references navigate to instructions and mapped file offsets", async ({ page }) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "links.elf", mimeType: "application/octet-stream", buffer: Buffer.from(linkedElf()) });
  await page.getByRole("button", { name: /0x1000 entry$/ }).click();
  await page.getByRole("button", { name: "0x1008", exact: true }).first().click();
  await expect(page.locator('[data-address="0x1008"]')).toHaveAttribute("data-selected", "true");
  await page.getByRole("button", { name: "0x2000", exact: true }).first().click();
  await expect(page.getByRole("region", { name: "Hex viewer", exact: true })).toBeVisible();
  await expect(page.getByLabel(/^Hex byte 0*1800: 63$/)).toBeVisible();
});

test("native linear view pages through executable sections with bounded rendered rows", async ({ page }) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "large.elf", mimeType: "application/octet-stream", buffer: Buffer.from(largeElf()) });
  const linear = page.getByRole("region", { name: "Linear disassembly", exact: true });
  await expect(linear.locator('[data-address="0x1000"]')).toBeVisible();
  await linear.hover();
  await page.mouse.wheel(0, 22 * 1010);
  await expect.poll(async () => linear.locator('[data-address="0x2000"]').count()).toBe(1);
  await expect.poll(async () => linear.locator('[data-address]').count()).toBeLessThan(100);
  await page.mouse.wheel(0, 22 * 32);
  await expect.poll(async () => Number(await linear.locator('[data-address]').first().getAttribute("data-address"))).toBeGreaterThan(0x1f00);
  await expect(page.getByRole("slider", { name: "Segment minimap" })).toBeVisible();
});

test("opens ARM64 native files with LIEF metadata and Rust code views", async ({ page }) => {
  const requests: string[] = [];
  page.on("request", (request) => requests.push(request.url()));
  await page.goto("/files");
  const code = new Uint8Array([0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]);
  await page.locator('input[type="file"]').setInputFiles({ name: "return42.elf", mimeType: "application/octet-stream", buffer: Buffer.from(elf(183, code, true)) });
  await expect(page).toHaveURL(/\/files\/.+/);
  await expect(page.getByLabel("Cross references", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: /0x1000 entry$/ }).click();
  await expect(page.getByRole("region", { name: "Linear disassembly", exact: true })).toContainText("ret");
  await page.locator('[data-address="0x1004"] button').first().click();
  await page.keyboard.press("Space");
  await expect(page.locator("svg").filter({ hasText: "mov" }).first()).toBeVisible();
  await page.keyboard.press("Space");
  await expect(page.getByRole("region", { name: "Linear disassembly", exact: true })).toBeVisible();
  await expect(page.locator('[data-address="0x1004"]')).toHaveAttribute("data-selected", "true");
  await page.keyboard.press("d");
  await expect(page.locator("pre:visible")).toContainText(/return (42|0x2a);/);
  await page.keyboard.press("Space");
  await page.getByRole("button", { name: "Open function view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Decompiled", exact: true }).click();
  await expect(page.locator("pre:visible")).toContainText(/return (42|0x2a);/);
  await page.getByRole("button", { name: "Open function view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Graph", exact: true }).click();
  await expect(page.locator("svg").filter({ hasText: "ret" }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Browse segments", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Browse relocations", exact: true })).toHaveCount(0);
  expect(requests.some((url) => /radare2|\/r2\/worker/.test(url))).toBe(false);
});

test("load commands expose decoded fields in the sidebar without opening tabs", async ({ page }) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "commands.macho", mimeType: "application/octet-stream", buffer: Buffer.from(macho(Uint8Array.of(0xc0, 3, 0x5f, 0xd6))) });
  const rail = page.getByRole("navigation", { name: "Analysis sidebar" });
  await rail.getByRole("button", { name: "Browse load commands", exact: true }).click();
  for (const name of ["Sections", "Strings", "Imports", "Exports", "Findings"]) await expect(rail.getByRole("button", { name, exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Load commands", exact: true })).toHaveCount(0);
  const tree = page.getByRole("tree", { name: "Load commands", exact: true });
  await tree.getByRole("treeitem", { name: "1. SEGMENT_64", exact: true }).click();
  await expect(tree).toContainText("__TEXT");
  await expect(tree).toContainText("virtual_address");
  await tree.getByRole("treeitem", { name: "sections 1", exact: true }).click();
  await tree.getByRole("treeitem", { name: "0: __text", exact: true }).click();
  await expect(tree).toContainText("0x2000");
  await expect(tree).toContainText("alignment");
  await tree.getByRole("treeitem", { name: "2. MAIN", exact: true }).click();
  await expect(tree).toContainText("entrypoint");
  await expect(tree).toContainText("0x1000");
  await expect(page.locator(".dv-tab")).toHaveCount(2);
  await rail.getByRole("button", { name: "Browse load commands", exact: true }).click();
  await expect(tree).toHaveCount(0);
});
