import { test, expect } from "@playwright/test";
import { linkedElf, symbolElf } from "../scripts/fixtures/native";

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
  await linear.locator('[data-address="0x1008"]').click({ position: { x: 500, y: 11 } });
  const refs = page.getByLabel("Cross references", { exact: true });
  await expect(refs).toContainText("jump · 0x1004");
  await expect(linear.locator('[data-address="0x1008"]')).toHaveAttribute("data-selected", "true");
  await linear.press("ArrowUp");
  await expect(linear.locator('[data-address="0x1004"]')).toHaveAttribute("data-selected", "true");
  await linear.press("ArrowDown");
  await expect(refs).toContainText("jump · 0x1004");
  await page.getByRole("tab", { name: "Hex", exact: true }).click();
  await expect(page.getByLabel(/^Hex byte 0*1008:/)).toBeVisible();
  await page.getByLabel(/^Hex byte 0*1004:/).click();
  await page.getByRole("tab", { name: "Disassembly", exact: true }).click();
  await expect(linear.locator('[data-address="0x1004"]')).toHaveAttribute("data-selected", "true");
  await page.getByRole("toolbar", { name: "Navigation category" }).getByRole("button", { name: "Memory map", exact: true }).click();
  await page.getByRole("table", { name: "Sections", exact: true }).getByRole("row").filter({ has: page.getByRole("button", { name: ".data", exact: true }) }).getByRole("cell").nth(1).click();
  await expect(page.getByRole("tab", { name: "Hex", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByLabel(/^Hex byte 0*1800: 63$/)).toBeVisible();
  await expect(refs).toContainText("data · 0x1000");
  await expect(page.locator(".dv-tab")).toHaveCount(2);
});

test("links segment membership, section xrefs and the strings table", async ({ page }) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "strings.elf", mimeType: "application/octet-stream", buffer: Buffer.from(linkedElf()) });
  await expect(page.getByRole("region", { name: "Linear disassembly", exact: true })).toContainText("ret");
  await page.getByRole("toolbar", { name: "Navigation category" }).getByRole("button", { name: "Memory map", exact: true }).click();
  await page.getByRole("table", { name: "Segments", exact: true }).locator("tbody tr").first().getByRole("cell").nth(2).click();
  await expect(page.getByRole("table", { name: "Sections", exact: true }).locator('tr[data-related="true"]')).toContainText([".text"]);
  await page.getByRole("table", { name: "Sections", exact: true }).getByRole("row").filter({ has: page.getByRole("button", { name: ".data", exact: true }) }).getByRole("cell").nth(1).click();
  const refs = page.getByLabel("Cross references", { exact: true });
  await expect(refs).toContainText(".data");
  await expect(refs).toContainText("data · 0x1000");
  await page.getByRole("button", { name: "Strings", exact: true }).click();
  const table = page.getByRole("table", { name: "Strings", exact: true });
  await page.getByRole("textbox", { name: "Search strings" }).fill("context");
  await expect(table).toContainText("context");
  await table.getByRole("row").filter({ hasText: "context" }).click();
  await expect(refs).toContainText("data · 0x1000");
  await table.getByRole("row").filter({ hasText: "context" }).dblclick();
  await expect(page.getByRole("tab", { name: "Hex", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByLabel(/^Hex byte 0*1800: 63$/)).toBeVisible();
});

test("restores sidebar selection, sizes and split document layout", async ({ page }) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "layout.elf", mimeType: "application/octet-stream", buffer: Buffer.from(linkedElf()) });
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  await page.getByRole("toolbar", { name: "Navigation category" }).getByRole("button", { name: "Memory map", exact: true }).click();
  const handle = page.locator('[data-slot="resizable-handle"][aria-orientation="vertical"]').first();
  const box = (await handle.boundingBox())!;
  await page.mouse.move(box.x, box.y + box.height / 2);
  await page.mouse.down();
  await page.mouse.move(box.x + 65, box.y + box.height / 2, { steps: 10 });
  await page.mouse.up();
  const before = (await page.getByRole("region", { name: "Memory map", exact: true }).boundingBox())!.width;
  const panel = page.getByRole("tabpanel", { name: "Disassembly", exact: true });
  const bounds = (await panel.boundingBox())!;
  const tab = (await page.getByRole("tab", { name: "Hex", exact: true }).boundingBox())!;
  await page.mouse.move(tab.x + tab.width / 2, tab.y + tab.height / 2);
  await page.mouse.down();
  await page.mouse.move(bounds.x + bounds.width - 15, bounds.y + bounds.height / 2, { steps: 20 });
  await page.mouse.up();
  await expect(page.locator(".dv-groupview")).toHaveCount(2);
  await page.reload();
  await expect(page.getByRole("toolbar", { name: "Navigation category" }).getByRole("button", { name: "Memory map", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator(".dv-groupview")).toHaveCount(2);
  await expect.poll(async () => Math.abs((await page.getByRole("region", { name: "Memory map", exact: true }).boundingBox())!.width - before)).toBeLessThan(3);
  await expect(page.getByRole("region", { name: "Hex viewer", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Linear disassembly", exact: true })).toBeVisible();
});


test("symbols navigate without switching the left panel and imports remain inactive", async ({ page }) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "symbols.elf", mimeType: "application/octet-stream", buffer: Buffer.from(symbolElf()) });
  const symbols = page.getByRole("toolbar", { name: "Navigation category" });
  await symbols.getByRole("button", { name: "Symbols", exact: true }).click();
  await page.getByRole("button", { name: "0x1008 code_target", exact: true }).click();
  await expect(page.locator('[data-address="0x1008"]')).toHaveAttribute("data-selected", "true");
  await expect(symbols.getByRole("button", { name: "Symbols", exact: true })).toHaveAttribute("aria-pressed", "true");
  await page.getByRole("button", { name: /data_target$/ }).click();
  await expect(page.getByRole("tab", { name: "Hex", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(symbols.getByRole("button", { name: "Symbols", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("button", { name: /imported$/ })).toHaveCount(0);
  await page.locator("#binary-history").getByRole("button", { name: "Back", exact: true }).click();
  await expect(symbols.getByRole("button", { name: "Symbols", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toHaveAttribute("aria-selected", "true");
});


test("renames from the function header and toggles opcode bytes directly", async ({ page }) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "rename.elf", mimeType: "application/octet-stream", buffer: Buffer.from(symbolElf()) });
  const linear = page.getByRole("region", { name: "Linear disassembly", exact: true });
  const header = linear.locator('[data-function-start]').first();
  const location = await header.getAttribute("data-function-start");
  await header.getByRole("button", { name: /^Rename function / }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText(location!);
  await dialog.getByRole("textbox").fill("renamed_entry");
  await dialog.getByRole("button", { name: "Rename", exact: true }).click();
  await expect(linear.getByLabel("Function renamed_entry", { exact: true })).toBeVisible();
  const bytes = page.getByRole("button", { name: "Opcode bytes", exact: true });
  await expect(bytes).toHaveAttribute("aria-pressed", "true");
  await bytes.click();
  await expect(bytes).toHaveAttribute("aria-pressed", "false");
  await expect(page.getByRole("button", { name: "Document actions", exact: true })).toHaveCount(0);
});


test("semicolon edits and persists the selected instruction comment", async ({ page }) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "comments.elf", mimeType: "application/octet-stream", buffer: Buffer.from(linkedElf()) });
  const linear = page.getByRole("region", { name: "Linear disassembly", exact: true });
  await linear.getByRole("button", { name: "Select instruction 0x1004", exact: true }).click();
  await linear.press(";");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("0x1004");
  await dialog.getByRole("textbox", { name: "Comment", exact: true }).fill("custom branch note");
  await dialog.getByRole("textbox").press("Enter");
  await expect(linear.locator('[data-address="0x1004"]')).toContainText("; custom branch note");
  await page.reload();
  await expect(linear.locator('[data-address="0x1004"]')).toContainText("; custom branch note");
  await linear.getByRole("button", { name: "Select instruction 0x1004", exact: true }).click();
  await linear.press(";");
  await expect(dialog.getByRole("textbox")).toHaveValue("custom branch note");
  await dialog.getByRole("textbox").fill("");
  await dialog.getByRole("textbox").press("Enter");
  await expect(linear.locator('[data-address="0x1004"]')).not.toContainText("custom branch note");
  await expect(linear).toBeFocused();
});

test("unsupported metadata and reference addresses do not break native analysis", async ({ page }) => {
  await page.goto("/tests/fixtures/lief.html");
  const result = await page.evaluate(async (bytes) => {
    const { inspect } = await import("/src/lib/lief/client.ts");
    const { open } = await import("/src/lib/analysis/native.ts");
    const data = new Uint8Array(bytes).buffer;
    const signal = new AbortController().signal;
    const image = await inspect(data, signal);
    const invalid = { name: "sentinel", address: "0xffffffffffffffff" };
    image.functions.unshift(invalid);
    image.symbols.push(invalid);
    image.imports.push(invalid);
    image.relocations.push(invalid);
    image.sections.unshift({ name: "invalid", address: invalid.address, size: 4, offset: 0, file_size: 4, permissions: "x" });
    image.info.entry = invalid.address;
    const analysis = await open({ id: "range-test", name: "range.elf", data, kind: "native", addedAt: 0, saved: false, source: { type: "local" } }, signal, {}, image);
    try {
      const target = analysis.lists.functions![0];
      const text = await analysis.disassemble(target, {});
      return { names: analysis.lists.functions!.map((fn) => fn.name), sentinel: analysis.lists.symbols!.find((s) => s.name === "sentinel"), unresolved: analysis.linear!.symbol(invalid.address), text };
    } finally { analysis.dispose?.(); }
  }, Array.from(new Uint8Array(symbolElf())));
  expect(result.names).toContain("code_target");
  expect(result.names).not.toContain("sentinel");
  expect(result.sentinel?.address).toBeUndefined();
  expect(result.sentinel?.detail).toContain("0xffffffffffffffff");
  expect(result.unresolved).toBeUndefined();
  expect(result.text).toContain("ret");
});
