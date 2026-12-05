import { test, expect, type Page } from "@playwright/test";
import { fileURLToPath } from "node:url";
import { elf } from "../scripts/fixtures/native";

const binary = Buffer.from(elf(183, Uint8Array.of(0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6), true));

async function openView(page: Page, name: "Disassembly" | "Decompiled" | "Graph") {
  if (name === "Disassembly") await page.getByRole("button", { name: "Linear view", exact: true }).click();
  else await page.getByRole("button", { name: name === "Decompiled" ? "Open decompiler view" : "Open graph view", exact: true }).click();
}

async function more(page: Page) {
  await page.getByRole("button", { name: "More analysis actions", exact: true }).click();
}

async function catalog(page: Page, name: "Types" | "References" | "Components") {
  await page.getByRole("button", { name: `Browse ${name.toLowerCase()}`, exact: true }).click();
}

test.beforeEach(async ({ context }) => {
  await context.route("**/radare2.wasm", (route) => route.fulfill({ contentType: "application/wasm", path: fileURLToPath(new URL("../../radare2.wasm", import.meta.url)) }));
});

test("keeps the application frame mounted across target selection and file analysis", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(() => { (window as any).originalFrame = document.querySelector("header"); });
  await page.getByRole("link", { name: "Binaries", exact: true }).click();
  await page.locator('input[type="file"]').setInputFiles({ name: "return42.elf", mimeType: "application/octet-stream", buffer: binary });
  await expect(page).toHaveURL(/\/files\/.+/);
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  expect(await page.evaluate(() => (window as any).originalFrame === document.querySelector("header"))).toBe(true);
  await page.getByRole("button", { name: /0x.* entry$/ }).click();
  await expect(page.getByRole("region", { name: "Linear disassembly", exact: true })).toContainText("ret");
  await expect(page.getByRole("region", { name: "Linear disassembly", exact: true })).not.toContainText("\u001b");
  await openView(page, "Decompiled");
  await expect(page.locator("pre:visible")).toContainText(/return (42|0x2a);/);
  await expect(page.locator("pre[data-language=c] .hljs-keyword")).toContainText(["return"]);
  await openView(page, "Graph");
  await expect(page.locator("svg").filter({ hasText: "ret" }).first()).toBeVisible();
  await openView(page, "Decompiled");
  await more(page);
  await page.getByRole("menuitem", { name: "Add Bookmark" }).click();
  await more(page);
  await expect(page.getByRole("menuitem", { name: "Remove Bookmark" })).toBeVisible();
  await page.keyboard.press("Escape");
  const url = page.url();
  await page.reload();
  await more(page);
  await expect(page.getByRole("menuitem", { name: "Remove Bookmark" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.locator("pre:visible")).toContainText(/return (42|0x2a);/);
  const second = await page.context().newPage();
  await second.goto(url);
  await more(second);
  await expect(second.getByRole("menuitem", { name: "Remove Bookmark" })).toBeVisible();
  await second.getByRole("menuitem", { name: "Remove Bookmark" }).click();
  await more(page);
  await expect(page.getByRole("menuitem", { name: "Add Bookmark" })).toBeVisible();
  await page.keyboard.press("Escape");
  await second.close();
  await page.getByRole("tab", { name: "Hex", exact: true }).click();
  await expect(page.getByRole("region", { name: "Hex viewer", exact: true })).toBeVisible();
});

test("opens DEX in the same workspace and decompiles the selected method", async ({ page }) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles("scripts/fixtures/hello.dex");
  await expect(page).toHaveURL(/\/files\/.+/);
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  await page.keyboard.press("g");
  await page.getByRole("textbox", { name: "Go to symbol / address" }).fill("0x22c");
  await page.getByRole("textbox", { name: "Go to symbol / address" }).press("Enter");
  await openView(page, "Decompiled");
  await expect(page.locator("pre[data-language=java]")).toContainText("class Greeter");
  await expect(page.locator("pre .hljs-string").first()).toBeVisible();
  await expect(page.locator("pre:visible")).toContainText('return "hi " + this.name;');
});

test("shows a usable error without losing navigation for malformed files", async ({ page }) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "broken.hbc", mimeType: "application/octet-stream", buffer: Buffer.from([1, 2, 3]) });
  await expect(page.getByRole("alert")).toContainText(/parse error: file too small/i);
  await page.getByRole("button", { name: "Open Hex", exact: true }).click();
  await expect(page.getByRole("gridcell", { name: "Hex byte 00000002: 03", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Binaries", exact: true })).toBeVisible();
});

test("opens Hermes through the same code and references operations", async ({ page }) => {
  const { hermes } = await import("../scripts/fixtures/hermes");
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "return42.hbc", mimeType: "application/octet-stream", buffer: Buffer.from(hermes()) });
  await page.getByRole("button", { name: /0x.* main$/ }).click();
  await expect(page.getByLabel("Hermes disassembly")).toContainText("ret");
  await expect(page.getByRole("button", { name: "Instruction addresses", exact: true })).toBeVisible();
  await expect(page.getByLabel("Hermes disassembly")).not.toContainText("\u001b");
  await openView(page, "Decompiled");
  await expect(page.locator("pre[data-language=javascript]")).toContainText("42");
  await expect(page.getByLabel("Cross references").getByText("Xrefs", { exact: true })).toBeVisible();
});

test("fetches into the session, opens a saved copy separately, and refetches a new snapshot", async ({ page, context }) => {
  await context.route("**/api/download/fixture/42?*", (route) => route.fulfill({ contentType: "application/octet-stream", body: binary }));
  await page.goto("/files");
  await page.evaluate(async () => { const { mount } = await import("/tests/fixture.tsx"); mount("source"); });
  await page.getByRole("button", { name: "Open target file" }).click();
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  await more(page);
  const popupPromise = page.waitForEvent("popup");
  await page.getByRole("menuitem", { name: "Open in new window", exact: true }).click();
  const popup = await popupPromise;
  await expect(popup).toHaveURL(/\/files\/.+/);
  const original = popup.url();
  await context.unroute("**/api/download/fixture/42?*");
  await context.route("**/api/download/fixture/42?*", (route) => route.fulfill({ status: 410 }));
  await popup.reload();
  await expect(popup.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  await more(popup);
  await popup.getByRole("menuitem", { name: "Fetch again" }).click();
  await expect(popup.getByText("Could not fetch return42.elf (410)")).toBeVisible();
  await expect(popup).toHaveURL(original);
  await context.unroute("**/api/download/fixture/42?*");
  await context.route("**/api/download/fixture/42?*", (route) => route.fulfill({ contentType: "application/octet-stream", body: binary }));
  await more(popup);
  await popup.getByRole("menuitem", { name: "Fetch again" }).click();
  await expect(popup).not.toHaveURL(original);
  await expect(popup.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  await popup.close();
});

test("opens a Flutter snapshot with the shared functions, types, strings and bytes views", async ({ page }) => {
  test.skip(!process.env.FLUTTER_FIXTURE, "Set FLUTTER_FIXTURE to a Dart AOT sample");
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles(process.env.FLUTTER_FIXTURE!);
  await expect(page.getByRole("button", { name: "Browse functions", exact: true })).toBeVisible();
  await page.locator("button[data-nav-index]").first().click();
  await expect(page.getByRole("region", { name: "Linear disassembly", exact: true })).toContainText(/0x[\da-f]+/);
  await catalog(page, "Types");
  await page.getByRole("button", { name: "Open Hex", exact: true }).click();
  await expect(page.getByRole("region", { name: "Hex viewer", exact: true })).toBeVisible();
});

test("floating actions open independent tabs that can be split side by side", async ({ page }) => {
  const { hermes } = await import("../scripts/fixtures/hermes");
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "compare.hbc", mimeType: "application/octet-stream", buffer: Buffer.from(hermes()) });
  const controls = page.getByRole("group", { name: "Code view", exact: true });
  await page.mouse.move(0, 0);
  await expect(controls).toHaveCSS("opacity", "1");
  await controls.getByRole("button", { name: "Linear view", exact: true }).focus();
  await expect(controls).toHaveCSS("opacity", "1");
  await openView(page, "Graph");
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  await openView(page, "Decompiled");
  await expect(page.getByRole("tab", { name: "main · Graph", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "main · Decompiled", exact: true })).toBeVisible();
  const split = async (name: string) => {
    const area = (await page.getByRole("tabpanel", { name: "Disassembly", exact: true }).boundingBox())!;
    const tab = (await page.getByRole("tab", { name, exact: true }).boundingBox())!;
    await page.mouse.move(tab.x + tab.width / 2, tab.y + tab.height / 2);
    await page.mouse.down();
    await page.mouse.move(area.x + area.width - 10, area.y + area.height / 2, { steps: 20 });
    await page.mouse.up();
  };
  await page.getByRole("tab", { name: "Disassembly", exact: true }).click();
  await split("main · Graph");
  await expect(page.locator(".dv-groupview")).toHaveCount(2);
  await split("main · Decompiled");
  await expect(page.locator(".dv-groupview")).toHaveCount(3);
  for (const name of ["Disassembly", "main · Graph", "main · Decompiled"]) await expect(page.getByRole("tabpanel", { name, exact: true })).toBeVisible();
  await page.reload();
  await expect(page.locator(".dv-groupview")).toHaveCount(3);
});

test("restoring Hermes documents only analyzes the active function", async ({ page }) => {
  await page.addInitScript(() => {
    const original = Worker.prototype.postMessage;
    (window as any).analysisRequests = [];
    Worker.prototype.postMessage = function (message: any, ...args: any[]) {
      if (["instructions", "decompile"].includes(message.operation)) {
        this.addEventListener("message", (event) => {
          if (!event.data.error) (window as any).analysisRequests.push({ operation: message.operation, id: message.id });
        }, { once: true });
      }
      return original.call(this, message, ...args as [Transferable[]]);
    };
  });
  const { hermes } = await import("../scripts/fixtures/hermes");
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "lazy.hbc", mimeType: "application/octet-stream", buffer: Buffer.from(hermes(["main", "second"], [[110, 0, 1, 92, 0], [110, 0, 42, 92, 0]])) });
  await page.getByRole("button", { name: /0x.* main$/ }).click();
  await openView(page, "Decompiled");
  await expect(page.locator("pre[data-language=javascript]:visible")).toContainText("1");
  await page.getByRole("button", { name: /0x.* second$/ }).click();
  await expect(page.locator("pre[data-language=javascript]:visible")).toContainText("42");
  await page.reload();
  await expect(page.locator("pre[data-language=javascript]:visible")).toContainText("42");
  const requests = await page.evaluate(() => (window as any).analysisRequests as { operation: string; id: number }[]);
  expect([...new Set(requests.map((request) => request.id))]).toEqual([1]);
  expect(requests.filter((request) => request.operation === "decompile")).toHaveLength(1);
  await page.getByRole("tab", { name: "Disassembly", exact: true }).click();
  await expect(page.getByLabel("Hermes disassembly")).toContainText("r0, 1");
  await expect.poll(async () => page.evaluate(() => (window as any).analysisRequests.filter((request: { operation: string; id: number }) => request.operation === "instructions" && request.id === 0).length)).toBe(1);
});

test("Hermes resolves operands, draws branches and opens closure targets without losing context", async ({ page }) => {
  const { hermes } = await import("../scripts/fixtures/hermes");
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "operands.hbc", mimeType: "application/octet-stream", buffer: Buffer.from(hermes(["main", "child", "endpoint"], [[115, 0, 2, 0, 100, 1, 0, 1, 0, 142, 2, 92, 0], [110, 0, 42, 92, 0]])) });
  await page.getByRole("button", { name: /0x.* main$/ }).click();
  const code = page.getByLabel("Hermes disassembly");
  await expect(code).toContainText('"endpoint"');
  await expect(code.locator("svg polygon").first()).toBeVisible();
  await page.getByRole("button", { name: "Instruction addresses", exact: true }).click();
  await expect(page.getByRole("button", { name: "Instruction addresses", exact: true })).toHaveAttribute("aria-pressed", "false");
  await code.getByRole("button", { name: "Open child()", exact: true }).click();
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toHaveAttribute("aria-selected", "true");
});

test("downloads the original Hermes bundle without changing its bytes", async ({ page }) => {
  const { hermes } = await import("../scripts/fixtures/hermes");
  const { readFile } = await import("node:fs/promises");
  const bytes = Buffer.from(hermes());
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "bundle.hbc", mimeType: "application/octet-stream", buffer: bytes });
  await expect(page.getByRole("button", { name: /0x.* main$/ })).toBeVisible();
  await more(page);
  const downloaded = page.waitForEvent("download");
  await page.getByRole("menuitem", { name: "Download", exact: true }).click();
  const file = await downloaded;
  expect(file.suggestedFilename()).toBe("bundle.hbc");
  expect(await readFile((await file.path())!)).toEqual(bytes);
});

test("native files retain renaming, opcode bytes, minimap rail and floating graph controls", async ({ page }, info) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "native.elf", mimeType: "application/octet-stream", buffer: binary });
  await page.getByRole("button", { name: /0x.* entry$/ }).click();
  await expect(page.getByRole("textbox", { name: "Go to symbol / address" })).toHaveCount(0);
  await page.keyboard.press("g");
  await expect(page.getByRole("textbox", { name: "Go to symbol / address" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("textbox", { name: "Go to symbol / address" })).toHaveCount(0);
  await page.getByRole("button", { name: "Document actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Rename function", exact: true }).click();
  await page.getByRole("dialog").getByRole("textbox").fill("answer");
  await page.getByRole("dialog").getByRole("button", { name: "Rename", exact: true }).click();
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Document actions", exact: true }).click();
  await expect(page.getByRole("menuitemcheckbox", { name: "Opcode bytes", exact: true })).toHaveAttribute("aria-checked", "true");
  await page.keyboard.press("Escape");
  await expect(page.locator("[data-instruction-bytes]").first()).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("region", { name: "Linear disassembly", exact: true })).toContainText("40058052");
  const minimap = page.getByRole("slider", { name: "Segment minimap" });
  await expect(minimap).toBeVisible();
  const rail = await minimap.boundingBox();
  expect(rail).not.toBeNull();
  expect(rail!.height).toBeGreaterThan(rail!.width * 5);
  await page.getByRole("button", { name: /0x.* answer$/ }).click();
  await page.getByRole("button", { name: "Open graph view", exact: true }).click();
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "answer · Graph", exact: true })).toBeVisible();
  await expect(page.getByRole("status", { name: "Graph zoom" })).toBeVisible();
  await page.screenshot({ path: info.outputPath("native-dock.png") });
  await page.reload();
  await expect(page.getByRole("tab", { name: "answer · Graph", exact: true })).toBeVisible();
  await openView(page, "Disassembly");
  await expect(page.getByRole("button", { name: /0x.* answer$/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Linear disassembly", exact: true })).toContainText("40058052");
  await openView(page, "Graph");
  await expect(page.getByRole("status", { name: "Graph zoom" })).toBeVisible();
});


test("raw files open in Hex and parser failures can switch to Hex persistently", async ({ page }) => {
  await page.goto("/files");
  await expect(page.getByRole("button", { name: /Hex viewer/ })).toBeVisible();
  await page.locator('input[type="file"]').setInputFiles({ name: "data.bin", mimeType: "application/octet-stream", buffer: Buffer.from([1, 2, 3]) });
  await expect(page.getByRole("tab", { name: "Hex", exact: true })).toBeVisible();
  await expect(page.getByRole("gridcell", { name: "Hex byte 00000002: 03", exact: true })).toBeVisible();
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "broken.elf", mimeType: "application/octet-stream", buffer: Buffer.from([4, 5, 6]) });
  await expect(page.getByRole("alert")).toContainText("Unable to parse executable");
  await page.getByRole("button", { name: "Open in Hex", exact: true }).click();
  await expect(page.getByRole("tab", { name: "Hex", exact: true })).toBeVisible();
  await expect(page.getByRole("gridcell", { name: "Hex byte 00000002: 06", exact: true })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("tab", { name: "Hex", exact: true })).toBeVisible();
  await expect(page.getByRole("gridcell", { name: "Hex byte 00000002: 06", exact: true })).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
});
