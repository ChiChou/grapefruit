import { test, expect, type Page } from "@playwright/test";
import { fileURLToPath } from "node:url";
import { elf } from "../scripts/fixtures/native";

const binary = Buffer.from(elf(62, Uint8Array.of(0xb8, 42, 0, 0, 0, 0xc3), true));

async function openView(page: Page, name: "Disassembly" | "Decompiled" | "Graph") {
  await page.getByRole("button", { name: "Open function view", exact: true }).click();
  await page.getByRole("menuitem", { name, exact: true }).click();
}

async function more(page: Page) {
  await page.getByRole("button", { name: "More analysis actions", exact: true }).click();
}

async function catalog(page: Page, name: "Types" | "References" | "Components") {
  await page.getByRole("button", { name: /^(Functions|Types|References|Components)$/ }).click();
  await page.getByRole("menuitem", { name: new RegExp(`^${name}\\b`) }).click();
}

test.beforeEach(async ({ context }) => {
  await context.route("**/radare2.wasm", (route) => route.fulfill({ contentType: "application/wasm", path: fileURLToPath(new URL("../../radare2.wasm", import.meta.url)) }));
});

test("keeps the application frame mounted across target selection and file analysis", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(() => { (window as any).originalFrame = document.querySelector("header"); });
  await page.getByRole("link", { name: "Files", exact: true }).click();
  await page.locator('input[type="file"]').setInputFiles({ name: "return42.elf", mimeType: "application/octet-stream", buffer: binary });
  await expect(page).toHaveURL(/\/files\/.+/);
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  expect(await page.evaluate(() => (window as any).originalFrame === document.querySelector("header"))).toBe(true);
  await page.getByRole("button", { name: /0x.* entry0$/ }).click();
  await expect(page.locator("pre:visible")).toContainText("ret");
  await expect(page.locator("pre .hljs-keyword").first()).toBeVisible();
  await expect(page.locator("pre:visible")).not.toContainText("\u001b");
  await openView(page, "Decompiled");
  await expect(page.locator("pre:visible")).toContainText(/return (42|0x2a);/);
  await expect(page.locator("pre[data-language=c] .hljs-keyword")).toContainText(["return"]);
  await openView(page, "Graph");
  await expect(page.locator('svg tspan[fill="var(--r2-c35)"]').first()).toBeVisible();
  await openView(page, "Decompiled");
  await page.getByRole("button", { name: "Toggle bookmark" }).click();
  await expect(page.getByRole("button", { name: "Toggle bookmark" })).toHaveAttribute("aria-pressed", "true");
  const url = page.url();
  await page.reload();
  await expect(page.getByRole("button", { name: "Toggle bookmark" })).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator("pre:visible")).toContainText(/return (42|0x2a);/);
  const second = await page.context().newPage();
  await second.goto(url);
  await expect(second.getByRole("button", { name: "Toggle bookmark" })).toHaveAttribute("aria-pressed", "true");
  await second.getByRole("button", { name: "Toggle bookmark" }).click();
  await expect(page.getByRole("button", { name: "Toggle bookmark" })).toHaveAttribute("aria-pressed", "false");
  await second.close();
  await page.getByRole("button", { name: "Open Hex", exact: true }).click();
  await expect(page.getByRole("rowheader", { name: "00000000", exact: true })).toBeVisible();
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
  await expect(page.getByRole("alert")).toContainText("Failed to parse");
  await page.getByRole("button", { name: "Open Hex", exact: true }).click();
  await expect(page.getByRole("gridcell", { name: "Hex byte 00000002: 03", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Files", exact: true })).toBeVisible();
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
  await expect(page.getByRole("button", { name: /^Functions/ })).toBeVisible();
  await page.locator("button[data-nav-index]").first().click();
  await expect(page.locator("pre:visible")).toContainText(/0x[\da-f]+/);
  await catalog(page, "Types");
  await page.getByRole("button", { name: /^Strings/ }).click();
  await page.getByRole("button", { name: "Open Hex", exact: true }).click();
  await expect(page.getByRole("rowheader", { name: "00000000", exact: true })).toBeVisible();
});

test("Hermes inner tabs retain xref context, graph scale and code mode across navigation", async ({ page }, info) => {
  const { hermes } = await import("../scripts/fixtures/hermes");
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "navigation.hbc", mimeType: "application/octet-stream", buffer: Buffer.from(hermes(["main", "second", "endpoint"], [[115, 0, 2, 0, 92, 0], [110, 0, 42, 92, 0]])) });
  await page.getByRole("button", { name: /^Strings/ }).click();
  const dock = page.locator(".dockview-theme-app").last();
  const endpoint = page.getByRole("row").filter({ hasText: "endpoint" });
  await endpoint.click();
  await page.getByRole("button", { name: "Xrefs", exact: true }).click();
  await page.getByRole("button", { name: /main/ }).last().click();
  await expect(dock.getByRole("tab", { name: "Disassembly", exact: true })).toHaveAttribute("aria-selected", "true");
  await openView(page, "Graph");
  await expect(page.getByRole("status", { name: "Graph zoom" })).toHaveText("100%");
  await page.getByRole("button", { name: "Zoom in", exact: true }).click();
  await expect(page.getByRole("status", { name: "Graph zoom" })).toHaveText("120%");
  await dock.getByRole("tab", { name: "Strings", exact: true }).click();
  await endpoint.click();
  await page.getByRole("button", { name: "Xrefs", exact: true }).click();
  await page.getByRole("button", { name: /main/ }).last().click();
  await expect(dock.getByRole("tab", { name: "main · Graph", exact: true })).toHaveCount(1);
  await expect(page.getByRole("status", { name: "Graph zoom" })).toHaveText("120%");
  await page.getByRole("button", { name: "Actual size (100%)", exact: true }).click();
  await expect(page.getByRole("status", { name: "Graph zoom" })).toHaveText("100%");
  await openView(page, "Decompiled");
  await page.getByRole("button", { name: /0x.* second$/ }).click();
  await expect(dock.getByRole("tab", { name: "second · Decompiled", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(page.locator("pre[data-language=javascript]:visible")).toContainText("42");
  await page.reload();
  await expect(dock.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  await expect(dock.getByRole("tab", { name: "second · Decompiled", exact: true })).toHaveAttribute("aria-selected", "true");
  await dock.getByRole("tab", { name: "second · Decompiled", exact: true }).focus();
  await page.keyboard.press("Alt+KeyW");
  await expect(dock.getByRole("tab", { name: "second · Decompiled", exact: true })).toHaveCount(0);
  await expect(dock.getByRole("tab", { name: "main · Graph", exact: true })).toHaveAttribute("aria-selected", "true");
  await page.getByRole("button", { name: "Open Hex", exact: true }).click();
  await expect(page.getByRole("navigation", { name: "File navigation" }).getByRole("button", { name: "Overview", exact: true })).toHaveCount(0);
  await expect(page.getByRole("navigation", { name: "File navigation" }).getByRole("button", { name: "Bytes", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /0x.* second$/ })).toBeVisible();
  await dock.getByRole("tab", { name: "main · Graph", exact: true }).click();
  await page.setViewportSize({ width: 1024, height: 768 });
  await expect(dock).toBeInViewport();
  await page.screenshot({ path: info.outputPath("hermes-tabs-ipad.png") });
  await page.setViewportSize({ width: 2560, height: 1440 });
  await page.screenshot({ path: info.outputPath("hermes-tabs-desktop.png") });
});

test("restoring Hermes documents only analyzes the active function", async ({ page }) => {
  await page.addInitScript(() => {
    const original = Worker.prototype.postMessage;
    (window as any).analysisRequests = [];
    Worker.prototype.postMessage = function (message: any, ...args: any[]) {
      if (["disassemble", "decompile"].includes(message.type)) (window as any).analysisRequests.push(message);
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
  const requests = await page.evaluate(() => (window as any).analysisRequests as { type: string; funcId: number }[]);
  expect([...new Set(requests.map((request) => request.funcId))]).toEqual([1]);
  expect(requests.filter((request) => request.type === "decompile")).toHaveLength(1);
  await page.getByRole("tab", { name: "Disassembly", exact: true }).click();
  await expect(page.getByLabel("Hermes disassembly")).toContainText("r0, 1");
  await expect.poll(async () => page.evaluate(() => (window as any).analysisRequests.filter((request: { type: string; funcId: number }) => request.type === "disassemble" && request.funcId === 0).length)).toBe(1);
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

test("exports the entire Hermes bundle as assembly and JavaScript", async ({ page }) => {
  const { hermes } = await import("../scripts/fixtures/hermes");
  const { readFile } = await import("node:fs/promises");
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "bundle.hbc", mimeType: "application/octet-stream", buffer: Buffer.from(hermes(["main", "child"], [[110, 0, 42, 92, 0], [110, 0, 7, 92, 0]])) });
  await expect(page.getByRole("button", { name: /0x.* main$/ })).toBeVisible();
  for (const [label, extension] of [["Disassembly (.asm)", "asm"], ["JavaScript (.js)", "js"]]) {
    await more(page);
    await page.getByRole("menuitem", { name: "Download", exact: true }).hover();
    const downloaded = page.waitForEvent("download");
    await page.getByRole("menuitem", { name: label, exact: true }).click();
    const file = await downloaded;
    expect(file.suggestedFilename()).toBe(`bundle.${extension}`);
    const text = await readFile((await file.path())!, "utf8");
    expect(text).toContain("42");
    expect(text).toContain("7");
  }
});

test("native files retain renaming, pinned xrefs, minimap rail and dockable graph controls", async ({ page }, info) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "native.elf", mimeType: "application/octet-stream", buffer: binary });
  await page.getByRole("button", { name: /0x.* entry0$/ }).click();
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
  await page.getByRole("button", { name: "Disassembly options", exact: true }).click();
  await page.getByRole("menuitemcheckbox", { name: "Opcode bytes", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page.locator("pre:visible")).toContainText("b82a000000");
  const minimap = page.getByLabel("Binary minimap");
  await expect(minimap.locator("canvas")).toBeVisible();
  const rail = await minimap.boundingBox();
  expect(rail).not.toBeNull();
  expect(rail!.height).toBeGreaterThan(rail!.width * 5);
  const cursor = await minimap.getAttribute("aria-valuenow");
  await page.getByRole("button", { name: "Pin xrefs", exact: true }).click();
  await expect(page.getByRole("button", { name: "Unpin xrefs", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByLabel("Cross references")).toContainText("answer");
  await page.mouse.move(rail!.x + rail!.width / 2, rail!.y + 8);
  await page.mouse.down();
  await page.mouse.move(rail!.x + rail!.width / 2, rail!.y + rail!.height * 0.8);
  await page.mouse.up();
  await expect.poll(() => minimap.getAttribute("aria-valuenow")).not.toBe(cursor);
  await expect(page.getByLabel("Binary minimap").locator("canvas")).toBeVisible();
  await expect(page.getByLabel("Cross references")).toContainText("answer");
  await page.getByRole("button", { name: /0x.* answer$/ }).click();
  await expect(minimap).toHaveAttribute("aria-valuenow", cursor!);
  await page.getByRole("button", { name: "Open function view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Graph", exact: true }).click();
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "answer · Graph", exact: true })).toBeVisible();
  await expect(page.getByRole("status", { name: "Graph zoom" })).toBeVisible();
  await expect(minimap).toBeVisible();
  await page.screenshot({ path: info.outputPath("native-dock.png") });
  await page.reload();
  await expect(page.getByRole("tab", { name: "answer · Graph", exact: true })).toBeVisible();
  await page.getByRole("tab", { name: "Disassembly", exact: true }).click();
  await expect(page.locator("pre:visible")).toContainText("answer");
  await expect(page.locator("pre:visible")).toContainText("b82a000000");
  await page.getByRole("tab", { name: "answer · Graph", exact: true }).click();
  await expect(page.getByRole("status", { name: "Graph zoom" })).toBeVisible();
});

test("Flutter metadata exposes fields, methods, complete reference inventory and component evidence", async ({ page }, info) => {
  const values = {
    H: { dart_version: "3.4", hash: "fixture" },
    f: [{ addr: 4096, name: "run", signature: "void run()" }],
    c: [{ ref: 16, name: "Example", library: { name: "package:example/main.dart" }, super: { ref: 24, name: "Base" }, fields: [{ name: "token", type: "String", offset: 8 }], methods: [{ name: "run", signature: "void run()", kind: "regular", entry: 4096 }] }, { ref: 24, name: "Base", fields: [], methods: [] }],
    z: [{ ref: 32, value: "https://example.test", category: "url" }],
    x: [{ kind: "field", origin: "object-pool", src: { type: "function", name: "run", addr: 4096 }, dst: { type: "string", ref: 32, name: "https://example.test" } }],
    S: { complete: false, note: "Fixture inventory is partial", components: [{ name: "example", version: "1.2", type: "package", confidence: 0.9, occurrences: 3, evidence: "package:example/main.dart", source: "string-pool" }] },
  };
  await page.route("**/src/lib/r2/worker.ts*", (route) => route.fulfill({ contentType: "application/javascript", body: `const values = ${JSON.stringify(values)}; self.onmessage = ({data}) => { const action = data.command?.match(/-j([A-Za-z]+)/)?.[1]; self.postMessage({id:data.id,ok:true,result:data.type === 'cmd' ? action ? JSON.stringify(values[action] ?? []) : data.command.startsWith('pd ') ? '0x1000: ret' : '' : undefined}); };` }));
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "libapp.so", mimeType: "application/octet-stream", buffer: binary });
  await catalog(page, "Types");
  await page.getByRole("button", { name: /0x10 Example$/ }).click();
  await expect(page.getByRole("cell", { name: "token", exact: true })).toBeVisible();
  await expect(page.getByRole("cell", { name: "String", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "void run()", exact: true }).click();
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  await catalog(page, "References");
  await page.getByRole("button", { name: /run references https:\/\/example.test/ }).click();
  await expect(page.getByText("object-pool", { exact: true }).first()).toBeVisible();
  await page.getByRole("button", { name: "https://example.test", exact: true }).click();
  await expect(page.getByRole("tab", { name: "https://example.test", exact: true })).toHaveAttribute("aria-selected", "true");
  await catalog(page, "Components");
  await expect(page.getByRole("table", { name: "Components", exact: true }).getByRole("cell", { name: "0.9", exact: true })).toBeVisible();
  await page.getByRole("textbox", { name: "Search...", exact: true }).fill("string-pool");
  await page.getByRole("button", { name: /^example package/ }).click();
  await expect(page.getByRole("tabpanel", { name: "example", exact: true }).getByText("Fixture inventory is partial", { exact: true })).toBeVisible();
  await expect(page.getByRole("tabpanel", { name: "example", exact: true }).getByText("0.9", { exact: true })).toBeVisible();
  await expect(page.getByRole("tabpanel", { name: "example", exact: true }).getByText("string-pool", { exact: true })).toBeVisible();
  await page.setViewportSize({ width: 1024, height: 768 });
  await page.screenshot({ path: info.outputPath("flutter-components-ipad.png") });
  await page.getByRole("tab", { name: "Example", exact: true }).click();
  await page.screenshot({ path: info.outputPath("flutter-class-ipad.png") });
});
