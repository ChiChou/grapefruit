import { test, expect } from "@playwright/test";
import { macho, elf } from "../scripts/fixtures/native";
import { deflateRawSync } from "node:zlib";

function zip(entries: [string, ArrayBuffer][]) {
  const local: Buffer[] = [], central: Buffer[] = [];
  let offset = 0;
  for (const [path, data] of entries) {
    const name = Buffer.from(path), bytes = Buffer.from(data), compressed = deflateRawSync(bytes);
    let crc = 0xffffffff;
    for (const byte of bytes) { crc ^= byte; for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0); }
    crc = (crc ^ 0xffffffff) >>> 0;
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50); header.writeUInt16LE(20, 4); header.writeUInt16LE(8, 8);
    header.writeUInt32LE(crc, 14); header.writeUInt32LE(compressed.length, 18); header.writeUInt32LE(bytes.length, 22); header.writeUInt16LE(name.length, 26);
    local.push(header, name, compressed);
    const dir = Buffer.alloc(46);
    dir.writeUInt32LE(0x02014b50); dir.writeUInt16LE(20, 4); dir.writeUInt16LE(20, 6); dir.writeUInt16LE(8, 10);
    dir.writeUInt32LE(crc, 16); dir.writeUInt32LE(compressed.length, 20); dir.writeUInt32LE(bytes.length, 24); dir.writeUInt16LE(name.length, 28); dir.writeUInt32LE(offset, 42);
    central.push(dir, name); offset += header.length + name.length + compressed.length;
  }
  const directory = Buffer.concat(central), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10); end.writeUInt32LE(directory.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, directory, end]);
}

for (const extension of ["ipa", "apk"]) test(`${extension} checksec scans extensionless Mach-O, checks ELF, and isolates malformed binaries`, async ({ page }, info) => {
  const code = Uint8Array.of(0xc0, 0x03, 0x5f, 0xd6);
  const data = zip([["Payload/App.app/App", macho(code)], ["lib/arm64/libnative.so", elf(183, code, true)], ["bad", Uint8Array.of(0xcf, 0xfa, 0xed, 0xfe).buffer], ["readme.txt", new TextEncoder().encode("hello").buffer]]);
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: `scan.${extension}`, mimeType: "application/zip", buffer: data });
  await page.getByRole("button", { name: "Checksec", exact: true }).click();
  await expect(page.getByRole("status")).toContainText("2 reports · 1 errors");
  await expect(page.getByRole("button", { name: "Scan archive", exact: true })).toHaveCount(0);
  const table = page.getByRole("table", { name: "Archive security results" });
  await expect(table.getByRole("row")).toHaveCount(4);
  await expect(table).toContainText("libnative.so");
  await expect(table).toContainText("RELRO");
  await expect(table.getByRole("alert")).toBeVisible();
  await table.getByRole("button", { name: /libnative.so.*RELRO/ }).click();
  await expect(page.getByRole("region", { name: "Check evidence" })).toContainText("Full RELRO requires");
  await page.getByRole("button", { name: "Close evidence" }).click();
  await page.getByRole("textbox", { name: "Filter binaries" }).fill("libnative");
  await expect(table.getByRole("row")).toHaveCount(2);
  await page.getByRole("textbox", { name: "Filter binaries" }).fill("");
  await table.evaluate((element) => { element.parentElement!.scrollLeft = 0; });
  await page.screenshot({ path: info.outputPath("archive-checksec.png") });
});

test("LIEF checksec reads GNU properties and every Mach-O slice", async ({ page }) => {
  await page.goto("/tests/fixtures/lief.html");
  await page.waitForFunction(() => "checksec" in window);
  const code = Uint8Array.of(0xc0, 3, 0x5f, 0xd6);
  const bytes = elf(183, code, true), view = new DataView(bytes);
  view.setUint16(56, 2, true);
  view.setUint32(120, 4, true);
  view.setBigUint64(128, 0x300n, true);
  view.setBigUint64(136, 0x300n, true);
  view.setBigUint64(152, 32n, true);
  view.setBigUint64(160, 32n, true);
  view.setBigUint64(168, 8n, true);
  view.setUint32(0x300, 4, true); view.setUint32(0x304, 16, true); view.setUint32(0x308, 5, true);
  view.setUint32(0x30c, 0x00554e47, true);
  view.setUint32(0x310, 0xc0000000, true); view.setUint32(0x314, 4, true); view.setUint32(0x318, 3, true);
  const run = (data: ArrayBuffer) => page.evaluate((bytes) => (window as unknown as { checksec(bytes: number[]): Promise<import("../src/lib/checksec/types").Report> }).checksec(bytes), Array.from(new Uint8Array(data)));
  const report = await run(bytes);
  expect(report.slices[0].checks.find((c) => c.id === "bti")?.detected).toBe(true);
  expect(report.slices[0].checks.find((c) => c.id === "pac")?.detected).toBe(true);
  const thin = macho(code), fat = new Uint8Array(0x4000 + thin.byteLength), fv = new DataView(fat.buffer);
  fv.setUint32(0, 0xcafebabe); fv.setUint32(4, 2);
  for (const [i, offset] of [0x1000, 0x4000].entries()) {
    const at = 8 + i * 20;
    fv.setUint32(at, 0x100000c); fv.setUint32(at + 4, i === 0 ? 2 : 0); fv.setUint32(at + 8, offset); fv.setUint32(at + 12, thin.byteLength); fv.setUint32(at + 16, 12);
    fat.set(new Uint8Array(thin), offset);
    fv.setUint32(offset + 8, i === 0 ? 2 : 0, true);
  }
  expect((await run(fat.buffer)).slices).toHaveLength(2);
});

test("single-file checksec opens directly into an automatic report", async ({ page }, info) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({
    name: "check.elf", mimeType: "application/octet-stream",
    buffer: Buffer.from(elf(183, Uint8Array.of(0xc0, 3, 0x5f, 0xd6), true)),
  });
  await page.getByRole("button", { name: "Checksec", exact: true }).click();
  await expect(page.getByText("RELRO", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: /Scan binary|Scan again/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^check.elf/ })).toHaveCount(0);
  await expect(page.getByText(/LIEF metadata and symbol checks/)).toHaveCount(0);
  const report = page.getByRole("region", { name: /security report/ });
  await report.getByRole("button", { name: "Expand all", exact: true }).click();
  await expect(report.locator("details:not([open])")).toHaveCount(0);
  await report.getByRole("button", { name: "Collapse all", exact: true }).click();
  await expect(report.locator("details[open]")).toHaveCount(0);
  await report.getByText("RELRO", { exact: true }).click();
  await expect(report.locator("details[open]")).toContainText("Full RELRO requires");
  const filters = page.getByRole("group", { name: "Filter checks" });
  await filters.getByRole("button", { name: /^Unknown/ }).click();
  await expect(report.getByText("RELRO", { exact: true })).toHaveCount(0);
  await filters.getByRole("button", { name: /^All/ }).click();
  await page.screenshot({ path: info.outputPath("checksec-dark.png") });
  await page.evaluate(() => { document.documentElement.classList.remove("dark"); document.documentElement.classList.add("light"); });
  await page.setViewportSize({ width: 900, height: 800 });
  await expect(report.getByText("RELRO", { exact: true })).toBeVisible();
  await page.screenshot({ path: info.outputPath("checksec-light.png") });
  await page.getByRole("tab", { name: "Disassembly", exact: true }).click();
  await page.getByRole("tab", { name: /Checksec/ }).click();
  await expect(page.getByText("RELRO", { exact: true })).toBeVisible();
});
