import { test, expect } from "@playwright/test";
import { fileURLToPath } from "node:url";
import { elf } from "../scripts/fixtures/native";

const binary = Buffer.from(elf(62, Uint8Array.of(0xb8, 42, 0, 0, 0, 0xc3), true));

test.beforeEach(async ({ context }) => {
  await context.route("**/radare2.wasm", (route) => route.fulfill({ contentType: "application/wasm", path: fileURLToPath(new URL("../../radare2.wasm", import.meta.url)) }));
});

test("keeps the application frame mounted across target selection and file analysis", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(() => { (window as any).originalFrame = document.querySelector("header"); });
  await page.getByRole("link", { name: "Files", exact: true }).click();
  await page.locator('input[type="file"]').setInputFiles({ name: "return42.elf", mimeType: "application/octet-stream", buffer: binary });
  await expect(page).toHaveURL(/\/files\/.+/);
  await expect(page.getByText("x86", { exact: true })).toBeVisible();
  expect(await page.evaluate(() => (window as any).originalFrame === document.querySelector("header"))).toBe(true);
  await page.getByRole("button", { name: /^Functions/ }).click();
  await page.getByRole("button", { name: /entry0/ }).click();
  await expect(page.locator("pre")).toContainText("ret");
  await expect(page.locator("pre .hljs-keyword").first()).toBeVisible();
  await expect(page.locator("pre")).not.toContainText("\u001b");
  await page.getByRole("button", { name: "Code view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Decompiled", exact: true }).click();
  await expect(page.locator("pre")).toContainText(/return (42|0x2a);/);
  await expect(page.locator("pre[data-language=c] .hljs-keyword")).toContainText(["return"]);
  await page.getByRole("button", { name: "Code view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Graph", exact: true }).click();
  await expect(page.locator('svg tspan[fill="var(--r2-c35)"]').first()).toBeVisible();
  await page.getByRole("button", { name: "Code view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Decompiled", exact: true }).click();
  await page.getByRole("button", { name: "Toggle bookmark" }).click();
  await expect(page.getByRole("button", { name: "Toggle bookmark" })).toHaveAttribute("aria-pressed", "true");
  const url = page.url();
  await page.reload();
  await expect(page.getByRole("button", { name: "Toggle bookmark" })).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator("pre")).toContainText(/return (42|0x2a);/);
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
  await expect(page.getByText("dalvik", { exact: true }).first()).toBeVisible();
  await page.getByRole("textbox", { name: "Go to symbol / address" }).fill("0x22c");
  await page.getByRole("textbox", { name: "Go to symbol / address" }).press("Enter");
  await page.getByRole("button", { name: "Code view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Decompiled", exact: true }).click();
  await expect(page.locator("pre[data-language=java]")).toContainText("class Greeter");
  await expect(page.locator("pre .hljs-string").first()).toBeVisible();
  await expect(page.locator("pre")).toContainText('return "hi " + this.name;');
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
  await page.getByRole("button", { name: /^Functions/ }).click();
  await page.getByRole("button", { name: /main/ }).click();
  await expect(page.getByLabel("Hermes disassembly")).toContainText("ret");
  await expect(page.getByRole("button", { name: "Instruction addresses", exact: true })).toBeVisible();
  await expect(page.getByLabel("Hermes disassembly")).not.toContainText("\u001b");
  await page.getByRole("button", { name: "Code view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Decompiled", exact: true }).click();
  await expect(page.locator("pre[data-language=javascript]")).toContainText("42");
  await expect(page.getByText("References / 0", { exact: true })).toBeVisible();
});

test("fetches into the session, opens a saved copy separately, and refetches a new snapshot", async ({ page, context }) => {
  await context.route("**/api/download/fixture/42?*", (route) => route.fulfill({ contentType: "application/octet-stream", body: binary }));
  await page.goto("/files");
  await page.evaluate(async () => { const { mount } = await import("/tests/fixture.tsx"); mount("source"); });
  await page.getByRole("button", { name: "Open target file" }).click();
  await expect(page.getByText("x86", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "File info", exact: true }).click();
  await expect(page.getByText("/app/return42.elf", { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  const popupPromise = page.waitForEvent("popup");
  await page.getByRole("button", { name: "Open in new window", exact: true }).click();
  const popup = await popupPromise;
  await expect(popup).toHaveURL(/\/files\/.+/);
  const original = popup.url();
  await context.unroute("**/api/download/fixture/42?*");
  await context.route("**/api/download/fixture/42?*", (route) => route.fulfill({ status: 410 }));
  await popup.reload();
  await expect(popup.getByText("x86", { exact: true })).toBeVisible();
  await popup.getByRole("button", { name: "Fetch again" }).click();
  await expect(popup.getByText("Could not fetch return42.elf (410)")).toBeVisible();
  await expect(popup).toHaveURL(original);
  await context.unroute("**/api/download/fixture/42?*");
  await context.route("**/api/download/fixture/42?*", (route) => route.fulfill({ contentType: "application/octet-stream", body: binary }));
  await popup.getByRole("button", { name: "Fetch again" }).click();
  await expect(popup).not.toHaveURL(original);
  await expect(popup.getByText("x86", { exact: true })).toBeVisible();
  await expect(page.getByText("x86", { exact: true })).toBeVisible();
  await popup.close();
});

test("opens a Flutter snapshot with the shared functions, types, strings and bytes views", async ({ page }) => {
  test.skip(!process.env.FLUTTER_FIXTURE, "Set FLUTTER_FIXTURE to a Dart AOT sample");
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles(process.env.FLUTTER_FIXTURE!);
  await expect(page.getByRole("button", { name: /^Functions/ })).toBeVisible();
  await page.getByRole("button", { name: /^Functions/ }).click();
  await page.locator("button[data-nav-index]").first().click();
  await expect(page.locator("pre")).toContainText(/0x[\da-f]+/);
  await expect(page.getByRole("button", { name: "Decompiled", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: /^Types/ }).click();
  await page.getByRole("button", { name: /^Strings/ }).click();
  await page.getByRole("button", { name: "Open Hex", exact: true }).click();
  await expect(page.getByRole("rowheader", { name: "00000000", exact: true })).toBeVisible();
});

test("Hermes inner tabs retain xref context, graph scale and code mode across navigation", async ({ page }, info) => {
  const { hermes } = await import("../scripts/fixtures/hermes");
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "navigation.hbc", mimeType: "application/octet-stream", buffer: Buffer.from(hermes(["main", "second", "endpoint"], [[115, 0, 2, 0, 92, 0], [110, 0, 42, 92, 0]])) });
  await page.getByRole("button", { name: /^Strings/ }).click();
  await page.getByRole("button", { name: /0x.* endpoint$/ }).click();
  const strip = page.getByRole("tablist", { name: "Analysis documents" });
  await expect(strip.getByRole("tab", { name: "endpoint", exact: true })).toBeVisible();
  await expect(page.getByText("References / 1", { exact: true })).toBeVisible();
  await page.getByRole("tabpanel", { name: "endpoint", exact: true }).getByRole("button", { name: /0x.* main$/ }).click();
  await expect(strip.getByRole("tab", { name: "endpoint", exact: true })).toBeVisible();
  await expect(strip.getByRole("tab", { name: "main", exact: true })).toHaveAttribute("aria-selected", "true");
  await page.getByRole("button", { name: "Code view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Graph", exact: true }).click();
  await expect(page.getByRole("status", { name: "Graph zoom" })).toHaveText("100%");
  await page.getByRole("button", { name: "Zoom in", exact: true }).click();
  await expect(page.getByRole("status", { name: "Graph zoom" })).toHaveText("120%");
  await strip.getByRole("tab", { name: "endpoint", exact: true }).click();
  await page.getByRole("tabpanel", { name: "endpoint", exact: true }).getByRole("button", { name: /0x.* main$/ }).click();
  await expect(strip.getByRole("tab", { name: "main", exact: true })).toHaveCount(1);
  await expect(page.getByRole("status", { name: "Graph zoom" })).toHaveText("120%");
  await page.getByRole("button", { name: "Actual size (100%)", exact: true }).click();
  await expect(page.getByRole("status", { name: "Graph zoom" })).toHaveText("100%");
  await page.getByRole("button", { name: "Code view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Decompiled", exact: true }).click();
  await page.getByRole("button", { name: /0x.* second$/ }).click();
  await expect(page.getByRole("button", { name: "Code view", exact: true })).toHaveText("Decompiled");
  await expect(page.locator("pre[data-language=javascript]:visible")).toContainText("42");
  await page.reload();
  await expect(strip.getByRole("tab")).toHaveCount(3);
  await expect(strip.getByRole("tab", { name: "Overview", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Code view", exact: true })).toHaveText("Decompiled");
  await strip.getByRole("tab", { name: "second", exact: true }).focus();
  await page.keyboard.press("Alt+KeyW");
  await expect(strip.getByRole("tab", { name: "second", exact: true })).toHaveCount(0);
  await expect(strip.getByRole("tab", { name: "main", exact: true })).toHaveAttribute("aria-selected", "true");
  await page.getByRole("button", { name: "Open Hex", exact: true }).click();
  await expect(page.getByRole("navigation", { name: "File navigation" }).getByRole("button", { name: "Overview", exact: true })).toHaveCount(0);
  await expect(page.getByRole("navigation", { name: "File navigation" }).getByRole("button", { name: "Bytes", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /0x.* second$/ })).toBeVisible();
  await strip.getByRole("tab", { name: "main", exact: true }).click();
  await page.setViewportSize({ width: 1024, height: 768 });
  await expect(strip).toBeInViewport();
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
  await page.getByRole("button", { name: /^Functions/ }).click();
  await page.getByRole("button", { name: /0x.* main$/ }).click();
  await page.getByRole("button", { name: "Code view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Decompiled", exact: true }).click();
  await expect(page.locator("pre[data-language=javascript]:visible")).toContainText("1");
  await page.getByRole("button", { name: /0x.* second$/ }).click();
  await expect(page.locator("pre[data-language=javascript]:visible")).toContainText("42");
  await page.reload();
  await expect(page.locator("pre[data-language=javascript]:visible")).toContainText("42");
  expect(await page.evaluate(() => (window as any).analysisRequests)).toEqual([{ type: "decompile", funcId: 1, id: 2 }]);
  await page.getByRole("tab", { name: "main", exact: true }).click();
  await expect(page.locator("pre[data-language=javascript]:visible")).toContainText("1");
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
  await expect(page.getByRole("tab", { name: "main", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "child", exact: true })).toHaveAttribute("aria-selected", "true");
});

test("exports the entire Hermes bundle as assembly and JavaScript", async ({ page }) => {
  const { hermes } = await import("../scripts/fixtures/hermes");
  const { readFile } = await import("node:fs/promises");
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "bundle.hbc", mimeType: "application/octet-stream", buffer: Buffer.from(hermes(["main", "child"], [[110, 0, 42, 92, 0], [110, 0, 7, 92, 0]])) });
  await expect(page.getByRole("button", { name: /^Functions/ })).toBeVisible();
  for (const [label, extension] of [["Disassembly (.asm)", "asm"], ["JavaScript (.js)", "js"]]) {
    await page.getByRole("button", { name: "Download", exact: true }).click();
    const downloaded = page.waitForEvent("download");
    await page.getByRole("menuitem", { name: label, exact: true }).click();
    const file = await downloaded;
    expect(file.suggestedFilename()).toBe(`bundle.${extension}`);
    const text = await readFile((await file.path())!, "utf8");
    expect(text).toContain("42");
    expect(text).toContain("7");
  }
});

test("native files retain renaming, opcode bytes, minimap and split graph controls", async ({ page }, info) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "native.elf", mimeType: "application/octet-stream", buffer: binary });
  await page.getByRole("button", { name: /0x.* entry0$/ }).click();
  await page.getByRole("button", { name: "Rename function", exact: true }).click();
  await page.getByRole("dialog").getByRole("textbox").fill("answer");
  await page.getByRole("dialog").getByRole("button", { name: "Rename", exact: true }).click();
  await expect(page.getByRole("tab", { name: "answer", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Disassembly options", exact: true }).click();
  await page.getByRole("menuitemcheckbox", { name: "Opcode bytes", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page.locator("pre:visible")).toContainText("b82a000000");
  await page.getByRole("button", { name: "Disassembly options", exact: true }).click();
  await page.getByRole("menuitemcheckbox", { name: "Minimap", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByLabel("Function minimap").locator("canvas")).toBeVisible();
  await page.getByRole("button", { name: "Code view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Split", exact: true }).click();
  await expect(page.locator("pre:visible")).toContainText("answer");
  await expect(page.getByRole("status", { name: "Graph zoom" })).toBeVisible();
  await page.screenshot({ path: info.outputPath("native-split.png") });
  await page.reload();
  await expect(page.getByRole("tab", { name: "answer", exact: true })).toBeVisible();
  await expect(page.locator("pre:visible")).toContainText("answer");
  await expect(page.locator("pre:visible")).toContainText("b82a000000");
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
  await page.getByRole("button", { name: /^Types/ }).click();
  await page.getByRole("button", { name: /0x10 Example$/ }).click();
  await expect(page.getByRole("cell", { name: "token", exact: true })).toBeVisible();
  await expect(page.getByRole("cell", { name: "String", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "void run()", exact: true }).click();
  await expect(page.getByRole("tab", { name: "run", exact: true })).toBeVisible();
  await page.getByRole("button", { name: /^References 1$/ }).click();
  await page.getByRole("button", { name: /run references https:\/\/example.test/ }).click();
  await expect(page.getByText("object-pool", { exact: true }).first()).toBeVisible();
  await page.getByRole("button", { name: "https://example.test", exact: true }).click();
  await expect(page.getByRole("tab", { name: "https://example.test", exact: true })).toHaveAttribute("aria-selected", "true");
  await page.getByRole("button", { name: /^Components 1$/ }).click();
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
