import { test, expect } from "@playwright/test";
import { linkedElf } from "../scripts/fixtures/native";

test("indexes references in the background, reuses the cache and invalidates changed bytes", async ({ page }) => {
  await page.goto("/tests/fixtures/lief.html");
  await page.waitForFunction(() => "inspect" in window);
  const result = await page.evaluate(async (bytes) => {
    const inspect = (window as unknown as { inspect(data: number[]): Promise<unknown> }).inspect;
    const image = await inspect(bytes);
    const scan = (bytes: number[]) => new Promise<{ cached: boolean; result: ArrayBuffer }>((resolve, reject) => {
      const worker = new Worker("/src/lib/disasm/index.worker.ts", { type: "module" });
      worker.onmessage = ({ data }) => { if (data.result || data.error) { worker.terminate(); if (data.error) reject(new Error(data.error)); else resolve(data); } };
      worker.onerror = (error) => { worker.terminate(); reject(new Error(error.message)); };
      worker.postMessage({ data: new Uint8Array(bytes).buffer, image });
    });
    const first = await scan(bytes);
    const second = await scan(bytes);
    bytes[0x1000] ^= 0x20;
    const third = await scan(bytes);
    return { flags: [first.cached, second.cached, third.cached], size: first.result.byteLength, count: new DataView(first.result).getUint32(4, true) };
  }, Array.from(new Uint8Array(linkedElf())));
  expect(result.flags).toEqual([false, true, false]);
  expect(result.count).toBeGreaterThan(0);
  expect(result.size).toBe(8 + result.count * 20);
});

test("pins lazy code and hex views, synchronizes addresses and jumps from memory map", async ({ page }) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "links.elf", mimeType: "application/octet-stream", buffer: Buffer.from(linkedElf()) });
  const linear = page.getByRole("region", { name: "Linear disassembly", exact: true });
  await expect(linear).toContainText("ret");
  await expect(page.getByRole("region", { name: "Hex viewer", exact: true })).toHaveCount(0);
  await linear.locator('[data-address="0x1008"] button').first().click();
  const refs = page.getByLabel("Cross references", { exact: true });
  await expect(refs).toContainText("jump · 0x1004");
  await page.getByRole("tab", { name: "Hex", exact: true }).click();
  await expect(page.getByLabel(/^Hex byte 0*1008:/)).toBeVisible();
  await page.getByLabel(/^Hex byte 0*1004:/).click();
  await page.getByRole("tab", { name: "Disassembly", exact: true }).click();
  await expect(linear.locator('[data-address="0x1004"]')).toHaveAttribute("data-selected", "true");
  await page.getByRole("button", { name: "Memory map", exact: true }).click();
  await page.getByRole("table", { name: "Sections", exact: true }).getByRole("button", { name: ".data", exact: true }).click();
  await expect(page.getByRole("tab", { name: "Hex", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByLabel(/^Hex byte 0*1800: 63$/)).toBeVisible();
  await expect(refs).toContainText("data · 0x1000");
  await expect(page.locator(".dv-tab")).toHaveCount(2);
});
