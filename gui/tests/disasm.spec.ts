import { test, expect } from "@playwright/test";

test("Rust WASM decodes ARM64 in a browser worker and persists its analysis", async ({ page }) => {
  await page.goto("/");
  const result = await page.evaluate(async () => {
    const { run } = await import("/src/lib/disasm/client.ts");
    const store = await import("/src/lib/disasm/store.ts");
    const words = [0x90000000, 0x91008000, 0xd63f0000, 0xd65f03c0];
    const data = new ArrayBuffer(words.length * 4);
    words.forEach((word, i) => new DataView(data).setUint32(i * 4, word, true));
    const analysis = await run({ mode: "analyze", data, address: "0x1000" }, new AbortController().signal);
    await store.write("analysis", "browser-fixture", analysis);
    await store.write("annotations", "browser-fixture:0", { name: "dispatch", comment: "Resolved indirect call" });
    return analysis;
  });
  expect(result.ops.map((op: { text: string }) => op.text)).toEqual(["adrp\tx0, 0x1000", "add\tx0, x0, #0x20", "blr\tx0", "ret"]);
  expect(result.xrefs).toContainEqual({ from: "0x1008", to: "0x1020", kind: "call" });
  await page.reload();
  const restored = await page.evaluate(async () => {
    const store = await import("/src/lib/disasm/store.ts");
    return { analysis: await store.read("analysis", "browser-fixture"), note: await store.read("annotations", "browser-fixture:0") };
  });
  expect(restored.analysis).toEqual(result);
  expect(restored.note).toEqual({ name: "dispatch", comment: "Resolved indirect call" });
});

test("live views restore stored names after ASLR without an annotation form or xref tab", async ({ page }) => {
  const r2: string[] = [];
  page.on("request", (request) => { if (request.url().includes("socket.io") || request.url().includes("radare")) r2.push(request.url()); });
  await page.goto("/tests/fixtures/disasm.html");
  await expect(page.locator('[data-address="0x100000400"]')).toBeVisible();
  await expect(page.getByRole("textbox", { name: "Symbol name" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "xrefs", exact: true })).toHaveCount(0);
  await page.evaluate(async () => {
    const store = await import("/src/lib/disasm/store.ts");
    const identity = JSON.stringify(["fixture", "fixture", "/app/Fixture", "00000000000000000000000000000000"]);
    await store.write("annotations", JSON.stringify([identity, "400"]), { name: "custom_dispatch", comment: "calls handler" });
  });
  await page.goto("/tests/fixtures/disasm.html?base=0x200000000");
  await expect(page.locator('[data-address="0x200000400"]')).toContainText("custom_dispatch");
  await expect(page.locator('[data-address="0x200000400"]')).toContainText("calls handler");
  await page.locator('[data-address="0x200000400"]').click({ button: "right" });
  await page.getByRole("menuitem", { name: "Open Sections" }).click();
  await expect(page.getByRole("tab", { name: "Fixture: Sections" })).toBeVisible();
  await expect(page.getByText(/Mach-O · ARM64/)).toBeVisible();
  expect(r2).toEqual([]);
});

test("live views reject Intel targets explicitly", async ({ page }) => {
  await page.goto("/tests/fixtures/disasm.html?arch=x64");
  await expect(page.getByRole("alert")).toContainText("Live disassembly supports ARM64 only");
});


test("linear disassembly scrolls by instruction, loads both ways, highlights and seeks with a minimap", async ({ page }) => {
  await page.goto("/tests/fixtures/disasm.html?offset=0x4000");
  const scroll = page.getByRole("region", { name: "Linear disassembly" });
  await expect(page.locator('[data-address="0x100004000"]')).toBeVisible();
  await expect(page.locator('[data-address="0x100004000"] .hljs-keyword')).toContainText("nop");
  await expect(page.getByLabel("Current location")).toHaveText("0x100004000");
  await scroll.hover();
  const before = await scroll.evaluate((el) => el.scrollTop);
  await page.mouse.wheel(0, 55);
  await expect.poll(() => scroll.evaluate((el) => el.scrollTop)).toBe(before + 44);
  await expect(page.getByLabel("Current location")).toHaveText("0x100004008");
  await scroll.evaluate((el) => { el.scrollTop = el.scrollHeight - el.clientHeight; });
  await expect.poll(() => page.evaluate(() => (window as any).memoryReads.some((r: {address: string}) => BigInt(r.address) === 0x100003f80n))).toBe(true);
  await scroll.evaluate((el) => { el.scrollTop = 0; });
  await expect.poll(() => page.evaluate(() => (window as any).memoryReads.some((r: {address: string}) => BigInt(r.address) === 0x100001f80n))).toBe(true);
  const minimap = page.getByRole("slider", { name: "Segment minimap" });
  await minimap.focus(); await minimap.press("End");
  await expect(page.locator('[data-address="0x10001fffc"]')).toBeVisible();
  await minimap.press("Home");
  await expect(page.locator('[data-address="0x100000000"]')).toBeVisible();
  expect(await page.locator("[data-address]").count()).toBeLessThan(150);
  expect(await page.evaluate(() => (window as any).memoryReads.every((r: { address: string; size: number }) => BigInt(r.address) >= 0x100000000n && BigInt(r.address) < 0x100020000n))).toBe(true);
});

test("resolved references, nearby connectors and function actions navigate code and data", async ({ page }, info) => {
  await page.goto("/tests/fixtures/disasm.html");
  const load = page.locator('[data-address="0x100000414"]');
  await expect(load).toContainText("0x100001120");
  await expect(load).toContainText("message");
  await expect(load).toContainText("hello from memory");
  await expect(page.locator('[data-branch-target="0x100000428"]')).toBeVisible();
  await expect(page.locator('[data-address="0x100000418"]')).toContainText("handler");
  await load.getByRole("button", { name: /0x100001120/ }).click();
  await expect(page.getByRole("textbox", { name: "Memory address" })).toHaveValue("0x100001120");
  await page.getByRole("tab", { name: "Fixture: Disassembly" }).click();
  await page.locator('[data-address="0x100000428"]').getByRole("button").first().click();
  await page.getByRole("region", { name: "Linear disassembly" }).press("Space");
  await expect(page.getByRole("tab", { name: "dispatch: Graph" })).toBeVisible();
  const graph = page.getByRole("tabpanel", { name: "dispatch: Graph" });
  await expect(graph.getByText("dispatch", { exact: true }).first()).toBeVisible();
  await graph.getByRole("link", { name: /handler/ }).click();
  await expect(page.getByRole("tab", { name: "handler: Graph" })).toBeVisible();
  await page.getByRole("tabpanel", { name: "handler: Graph" }).getByRole("button", { name: "Back", exact: true }).click();
  await expect(page.getByRole("tab", { name: "dispatch: Graph" })).toBeVisible();
  await expect(graph.getByRole("alert")).toHaveCount(0);
  await page.getByRole("tab", { name: "Fixture: Disassembly" }).click();
  await page.locator('[data-address="0x100000418"]').getByRole("button", { name: /^0x100000500/ }).click();
  await expect(page.locator('[data-address="0x100000500"]')).toBeVisible();
  await page.getByRole("tabpanel", { name: "Fixture: Disassembly" }).getByRole("button", { name: "Back", exact: true }).click();
  await expect(page.locator('[data-address="0x100000400"]')).toBeVisible();
  await page.evaluate(() => document.documentElement.classList.add("dark"));
  await page.screenshot({ path: info.outputPath("linear-dark.png") });
});


test("decompiler opens a function tab and substitutes indexed callee names", async ({ page }) => {
  await page.goto("/tests/fixtures/disasm.html");
  await expect(page.locator('[data-address="0x100000414"]')).toBeVisible();
  await page.locator('[data-address="0x100000414"]').getByRole("button").first().click();
  await page.getByRole("region", { name: "Linear disassembly" }).press("d");
  await expect(page.getByRole("tab", { name: "dispatch: Decompiler" })).toBeVisible();
  const tab = page.getByRole("tabpanel", { name: "dispatch: Decompiler" });
  await expect(tab.locator(".view-lines").first()).toContainText("handler", { timeout: 60000 });
  await expect(tab.locator(".view-lines").first()).not.toContainText("sub_100000500");
  await expect(tab.getByRole("alert")).toHaveCount(0);
});


test("toolbar follows scrolling and opens the visible function with discoverable buttons", async ({ page }) => {
  await page.goto("/tests/fixtures/disasm.html");
  const scroll = page.getByRole("region", { name: "Linear disassembly" });
  await expect(page.getByLabel("Current location")).toContainText("0x100000400 · dispatch");
  await scroll.hover();
  await page.mouse.wheel(0, 66 * 22);
  await expect(page.getByLabel("Current location")).toHaveText("0x100000500 · handler");
  await page.getByRole("button", { name: "Graph Space", exact: true }).click();
  await expect(page.getByRole("tab", { name: "handler: Graph" })).toBeVisible();
  await page.getByRole("tab", { name: "Fixture: Disassembly" }).click();
  await page.getByRole("button", { name: "Decompile D", exact: true }).click();
  await expect(page.getByRole("tab", { name: "handler: Decompiler" })).toBeVisible();
});


test("Space returns to the selected instruction and the graph covers the known function boundary", async ({ page }) => {
  await page.goto("/tests/fixtures/disasm.html?indirect=1");
  await expect(page.locator('[data-address="0x100000428"]')).toBeVisible();
  await page.locator('[data-address="0x100000428"]').getByRole("button").first().click();
  await page.getByRole("region", { name: "Linear disassembly" }).press("Space");
  const graph = page.getByRole("tabpanel", { name: "dispatch: Graph" });
  await expect(graph.locator("[data-block]")).toHaveCount(5);
  await expect(graph.locator('[data-instruction="0x100000400"]')).toBeVisible();
  await expect(graph.locator('[data-instruction="0x100000430"]')).toBeVisible();
  await expect(graph.locator('[data-instruction="0x100000500"]')).toHaveCount(0);
  await page.keyboard.press("Space");
  const linear = page.getByRole("tabpanel", { name: "Fixture: Disassembly" });
  await expect(linear).toBeVisible();
  await expect(linear.getByLabel("Current location")).toContainText("0x100000428");
  await page.keyboard.press("Space");
  await expect(graph).toBeVisible();
  await graph.locator('[data-instruction="0x100000430"]').click();
  await expect(graph.locator('[data-instruction="0x100000430"]')).toHaveAttribute("font-weight", "700");
  await page.keyboard.press("Space");
  await expect(linear.getByLabel("Current location")).toContainText("0x100000430");
  await page.keyboard.press("Space");
  await expect(graph).toBeVisible();
  await page.keyboard.press("Space");
  await expect(linear).toBeVisible();
  await expect(linear.getByLabel("Current location")).toContainText("0x100000430");
});


test("location dropdown and G validate module-scoped absolute and relative hex jumps", async ({ page }) => {
  await page.goto("/tests/fixtures/disasm.html");
  const location = page.getByLabel("Current location");
  await expect(location).toContainText("0x100000400");
  await location.click();
  const input = page.getByRole("textbox", { name: "Address or hex offset" });
  await expect(input).toBeFocused();
  await expect(input).toHaveValue("0x100000400");
  await expect.poll(() => input.evaluate((el: HTMLInputElement) => [el.selectionStart, el.selectionEnd])).toEqual([0, 11]);
  for (const [value, error] of [["oops", "hex address"], ["0x100020000", "within this module"], ["-404", "within this module"], ["+1", "aligned"]]) {
    await input.fill(value); await input.press("Enter");
    await expect(page.getByRole("alert")).toContainText(error);
    await expect(location).toContainText("0x100000400");
  }
  await input.fill("100000500"); await page.getByRole("button", { name: "Go", exact: true }).click();
  await expect(location).toContainText("0x100000500");
  await page.getByRole("region", { name: "Linear disassembly" }).press("g");
  await expect(input).toBeFocused();
  await input.fill("-100"); await input.press("Enter");
  await expect(location).toContainText("0x100000400");
  await page.getByRole("region", { name: "Linear disassembly" }).press("g");
  await input.fill("+0x20"); await input.press("Enter");
  await expect(location).toContainText("0x100000420");
  await page.getByRole("region", { name: "Linear disassembly" }).press("g");
  await input.press("g");
  await expect(input).toHaveValue("g");
  await input.press("Escape");
  await expect(input).not.toBeVisible();
  await expect(location).toContainText("0x100000420");
});


test("repeated graph round trips preserve the cursor after scrolling and loading context", async ({ page }) => {
  await page.goto("/tests/fixtures/disasm.html");
  const linear = page.getByRole("tabpanel", { name: "Fixture: Disassembly" });
  const scroll = linear.getByRole("region", { name: "Linear disassembly" });
  await expect(linear.getByLabel("Current location")).toContainText("0x100000400");
  await scroll.hover(); await page.mouse.wheel(0, 6 * 22);
  await expect(linear.getByLabel("Current location")).toContainText("0x100000414");
  await linear.locator('[data-address="0x100000428"]').getByRole("button").first().click();
  for (let i = 0; i < 4; i++) {
    await page.keyboard.press("Space");
    const graph = page.getByRole("tabpanel", { name: "dispatch: Graph" });
    await expect(graph.locator('[data-instruction="0x100000428"]')).toHaveAttribute("font-weight", "700");
    await page.keyboard.press("Space");
    await expect(linear.getByLabel("Current location")).toContainText("0x100000428");
    await expect(linear.locator('[data-selected="true"]')).toHaveAttribute("data-address", "0x100000428");
  }
});


test("slash adds, persists, edits and removes decompiler line comments", async ({ page }) => {
  await page.goto("/tests/fixtures/disasm.html");
  const open = async () => {
    await expect(page.locator('[data-address="0x100000400"]')).toBeVisible();
    await page.getByRole("region", { name: "Linear disassembly" }).press("d");
    const tab = page.getByRole("tabpanel", { name: "dispatch: Decompiler" });
    await expect(tab.locator(".view-lines").first()).toContainText("handler");
    return tab;
  };
  let tab = await open();
  await tab.locator(".view-line").first().click({ position: { x: 1, y: 5 } });
  await page.keyboard.press("/");
  let comment = page.getByRole("textbox", { name: "Line comment", exact: true });
  await expect(comment).toBeFocused();
  await comment.fill("Dispatch entry");
  await comment.press("Enter");
  await comment.press("End");
  await page.keyboard.type("Second line");
  await expect(comment).toHaveValue("Dispatch entry\nSecond line");
  const dialog = page.getByRole("dialog", { name: "Line comment" });
  const box = await dialog.boundingBox();
  expect(Math.abs(box!.x + box!.width / 2 - 720)).toBeLessThan(3);
  expect(Math.abs(box!.y + box!.height / 2 - 450)).toBeLessThan(3);
  await comment.press("Control+Enter");
  await expect(tab.locator(".view-lines").first()).toContainText("// Dispatch entry");
  await expect(tab.locator(".view-lines").first()).toContainText("// Second line");
  await expect(tab.getByText("Cannot edit in read-only editor")).not.toBeVisible();
  await page.reload();
  tab = await open();
  await expect(tab.locator(".view-lines").first()).toContainText("// Dispatch entry");
  await expect(tab.locator(".view-lines").first()).toContainText("// Second line");
  await tab.locator(".view-line").first().click({ position: { x: 1, y: 5 } }); await page.keyboard.press("/");
  comment = page.getByRole("textbox", { name: "Line comment", exact: true });
  await expect(comment).toHaveValue("Dispatch entry\nSecond line");
  await comment.fill("Updated entry"); await comment.press("Control+Enter");
  await expect(tab.locator(".view-lines").first()).toContainText("// Updated entry");
  await expect(dialog).not.toBeVisible();
  await page.keyboard.press("/");
  await comment.fill(""); await comment.press("Control+Enter");
  await expect(tab.locator(".view-lines").first()).not.toContainText("Updated entry");
});

test("function starts are marked without changing instruction spacing in either theme", async ({ page }, info) => {
  await page.goto("/tests/fixtures/disasm.html");
  const start = page.locator('[data-address="0x100000400"]');
  const next = page.locator('[data-address="0x100000404"]');
  await expect(start).toHaveAttribute("data-function-start", "0x100000400");
  await expect(next).not.toHaveAttribute("data-function-start");
  const colors: string[] = [];
  for (const theme of ["light", "dark"]) {
    await page.evaluate((theme) => { document.documentElement.classList.remove("light", "dark"); document.documentElement.classList.add(theme); }, theme);
    expect((await next.boundingBox())!.y - (await start.boundingBox())!.y).toBe(44);
    await expect(start.getByLabel("Function dispatch", { exact: true })).toBeVisible();
    const link = page.locator(".disasm-reference").first();
    await expect(link).toBeVisible();
    colors.push(await link.evaluate((element) => getComputedStyle(element).color));
    expect(await start.evaluate((element) => getComputedStyle(element, "::before").borderTopWidth)).toBe("1px");
    const band = await start.evaluate((element) => { const style = getComputedStyle(element, "::before"); return { left: style.left, height: style.height, background: style.backgroundColor }; });
    expect(band.left).toBe("0px");
    expect(band.height).toBe("22px");
    expect(band.background).not.toBe("rgba(0, 0, 0, 0)");
    await page.screenshot({ path: info.outputPath(`disassembly-${theme}.png`) });
  }
  expect(colors[0]).not.toBe(colors[1]);
});

test("semicolon saves live instruction comments across reloads", async ({ page }) => {
  await page.goto("/tests/fixtures/disasm.html");
  const linear = page.getByRole("region", { name: "Linear disassembly" });
  await expect(linear.locator('[data-address="0x100000400"]')).toBeVisible();
  await linear.press(";");
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: "Comment", exact: true }).fill("live instruction note");
  await dialog.getByRole("textbox").press("Enter");
  await expect(linear.locator('[data-address="0x100000400"]')).toContainText("live instruction note");
  await page.reload();
  await expect(linear.locator('[data-address="0x100000400"]')).toContainText("live instruction note");
});


test("live disassembly explains slow initial and instruction loading", async ({ page }) => {
  await page.goto("/tests/fixtures/disasm.html?slow");
  await expect(page.getByRole("status")).toContainText("Loading live disassembly");
  await expect(page.getByRole("status")).toContainText("Reading and decoding instructions");
  await expect(page.getByRole("region", { name: "Linear disassembly", exact: true })).toContainText("ret");
  await expect(page.getByRole("status").filter({ hasText: "Reading and decoding" })).toHaveCount(0);
});
