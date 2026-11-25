import { test, expect } from "@playwright/test";
import { createServer } from "node:http";
import { Server, type Socket } from "socket.io";

let io: Server;
let sessions: Socket[];
let calls: string[];
const base = "/workspace/fruity/fixture/app/test.fixture";

test.beforeEach(async ({ page }) => {
  sessions = []; calls = [];
  const active = new Set<string>();
  let trace: Record<string, unknown> | null = null;
  const http = createServer();
  io = new Server(http, { transports: ["polling"], pingInterval: 5000 });
  io.of("/session").on("connection", (socket) => {
    sessions.push(socket);
    socket.on("rpc", (ns, method, args, ack) => {
      const key = `${ns}.${method}`; calls.push(key);
      const result = key === "info.basics" ? { label: "Fixture", semVer: "1.0", version: "1" } :
        key === "info.processInfo" ? { platform: "darwin", arch: "arm64", pointerSize: 8 } :
        key === "info.plist" ? { xml: "<plist><dict><key>UILaunchScreen</key><dict/></dict></plist>", value: { UILaunchScreen: {}, UIFileSharingEnabled: true } } :
        key === "symbol.modules" ? [{ name: "Fixture", path: "/app/Fixture", base: "0x1000", size: 4096 }] :
        key === "classdump.list" ? Array.from({ length: 2000 }, (_, i) => `FixtureClass${String(i).padStart(4, "0")}`) :
        key === "symbol.exports" ? [{ name: "entry", address: "0x1000", type: "function" }] :
        key === "pins.list" ? ["nsurl", "flutter"].map((id) => ({ id, active: active.has(id), available: true })) :
        key === "pins.available" ? true :
        key === "pins.active" ? active.has(args[0]) :
        key === "pins.start" ? active.add(args[0]) && true :
        key === "pins.stop" ? active.delete(args[0]) :
        key === "threads.list" ? [{ id: 7, name: "worker", state: "running", pc: "0x1000", symbol: "worker_loop", moduleName: "Fixture" }] :
        key === "threads.stack" ? [{ address: "0x1000", name: "worker_loop", module: "Fixture" }] :
        key === "threads.start" ? (trace = { id: 1, threadId: 7, active: true, startedAt: Date.now(), stoppedAt: null, duration: args[1], reason: "running", total: 3, truncated: false, calls: [{ address: "0x1000", name: "worker_loop", module: "Fixture", count: 3 }] }) :
        key === "threads.stop" ? (trace = { ...trace, active: false, reason: "stopped", stoppedAt: Date.now() }) :
        key === "threads.trace" ? trace :
        key === "rn.arch" ? { legacy: false, bridgeless: true } :
        key === "rn.list" ? [{ handle: "0x1234", arch: "bridgeless", className: "RCTInstance" }] :
        key === "rn.inspect" ? { bundle: "file:///app/main.jsbundle", engine: "hermes", issues: [], modules: [{ name: "FixtureStorage", className: "FixtureStorage", initialized: true }, { name: "Networking", className: "RCTNetworking", initialized: false }] } :
        key === "rn.methods" ? [{ name: "- read:resolve:reject:", signature: "v40@0:8@16@?24@?32" }] :
        key === "flutter.inspect" ? { engines: [{ id: "0x4567", className: "FlutterEngine", isolate: "isolates/42", running: true, view: "FlutterViewController", plugins: [{ name: "FixturePlugin", className: "FixturePlugin" }] }], channels: [{ id: "0x5678", name: "fixture/storage", type: "method", codec: "FlutterStandardMethodCodec", messenger: "0x4567" }], libraries: [{ name: "Flutter", path: "/app/Flutter", base: "0x1000", size: 4096 }], issues: [] } :
        key === "il2cpp.available" ? true :
        key === "il2cpp.classDetail" ? { info: { fullName: "Fixture.GameState", assemblyName: "Assembly-CSharp", instanceSize: 24 }, parent: "System.Object", interfaces: [], nestedClasses: [], fields: [], methods: [{ name: "Update", returnType: "System.Void", parameters: [], rva: "0x00001000", address: "0x1234000" }] } :
        key === "il2cpp.statics" ? [{ name: "Score", type: "System.Int64", value: "9223372036854775807" }] :
        key === "il2cpp.instances" ? { total: 3, objects: [{ address: "0x4321", className: "Fixture.GameState" }], truncated: true, capturedAt: Date.now() } :
        key === "fs.ls" ? { cwd: args[0] === "!" ? "/app" : args[0] === "~" ? "/home" : args[0], writable: true, list: [{ name: "Documents", dir: true, size: 0, mtime: Date.now() }, { name: "Music.plist", dir: false, size: 64, mtime: Date.now() }] } :
        key === "fs.size" ? 2 ** 31 + 3 :
        key === "fs.plist" ? { xml: "<plist><dict/></plist>", value: {} } : [];
      ack(null, result);
    });
    socket.emit("ready", 42);
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${(http.address() as { port: number }).port}`;
  await page.route("**/socket.io/**", async (route) => {
    const url = new URL(route.request().url());
    try { await route.fulfill({ response: await route.fetch({ url: `${origin}${url.pathname}${url.search}` }) }); }
    catch { await route.abort(); }
  });
  await page.route("**/api/version", (route) => route.fulfill({ json: { frida: "17.0" } }));
  await page.route("**/api/logs/**", (route) => route.fulfill({ body: "" }));
  await page.route("**/api/history/**", (route) => route.fulfill({ json: { requests: [], events: [], messages: [], logs: [] } }));
  await page.route("**/api/hermes/**", (route) => route.fulfill({ json: { logs: [], total: 0 } }));
  await page.route("**/api/devices", (route) => route.fulfill({ json: [] }));
  await page.goto(`${base}/home`);
  await expect(page.getByRole("heading", { name: "test.fixture" })).toBeVisible();
  await expect(page.getByText("darwin · arm64 · 64-bit")).toBeVisible();
});

test.afterEach(async () => { await new Promise<void>((resolve) => io.close(() => resolve())); });

test("routes inspect live data with history and reserve document tabs for Files", async ({ page }) => {
  const nav = page.getByRole("navigation", { name: "Navigation", exact: true });
  await nav.getByRole("link", { name: "Modules", exact: true }).click();
  await page.getByRole("button", { name: "Fixture", exact: true }).click();
  await expect(page).toHaveURL(/\/modules\/exports\?path=%2Fapp%2FFixture$/);
  await expect(page.getByText("entry", { exact: true })).toBeVisible();
  await expect(page.locator(".dv-tabs-and-actions-container")).toHaveCount(0);
  await nav.getByRole("link", { name: "Home", exact: true }).click();
  await page.goBack();
  await expect(page.getByText("entry", { exact: true })).toBeVisible();
  expect(sessions).toHaveLength(1);
  await nav.getByRole("link", { name: "Files", exact: true }).click();
  await page.getByRole("button", { name: "Music.plist", exact: true }).click();
  await expect(page.locator(".dv-default-tab-content").getByText("Music.plist", { exact: true })).toBeVisible();
  await nav.getByRole("link", { name: "Home", exact: true }).click();
  await expect(page.getByRole("heading", { name: "test.fixture" })).toBeVisible();
  await nav.getByRole("link", { name: "Files", exact: true }).click();
  await expect(page.locator(".dv-default-tab-content").getByText("Music.plist", { exact: true })).toBeVisible();
  expect(sessions).toHaveLength(1);
});

test("capture events continue away from their route and global controls stay accessible", async ({ page }) => {
  const nav = page.getByRole("navigation", { name: "Navigation", exact: true });
  await nav.getByRole("link", { name: "NSURL", exact: true }).click();
  await expect.poll(() => calls.includes("pins.active")).toBe(true);
  await nav.getByRole("link", { name: "Home", exact: true }).click();
  sessions[0].emit("nsurl", { event: "requestWillBeSent", requestId: "background", timestamp: 1, request: { method: "GET", url: "https://example.test/background", headers: {} } });
  await nav.getByRole("link", { name: "NSURL", exact: true }).click();
  await expect(page.getByText("https://example.test/background", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Hooks · 0", exact: true }).click();
  const hooks = page.getByRole("dialog", { name: "Hooks", exact: true });
  await expect(hooks.getByRole("switch", { name: "nsurl", exact: true })).toBeVisible({ timeout: 5000 });
  await hooks.getByRole("switch", { name: "nsurl", exact: true }).click();
  await expect(page.getByRole("button", { name: "Hooks · 1", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await nav.getByRole("link", { name: "Home", exact: true }).click();
  await page.getByRole("button", { name: "Simulated Location", exact: true }).click();
  const location = page.getByRole("dialog", { name: "Simulated Location", exact: true });
  await location.getByRole("textbox").fill("48.8584, 2.2945");
  await location.getByRole("button", { name: "Search...", exact: true }).click();
  await expect(location.getByText("48.858400, 2.294500", { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await nav.getByRole("link", { name: "Modules", exact: true }).click();
  await page.getByRole("button", { name: "Simulated Location", exact: true }).click();
  await expect(location.getByText("48.858400, 2.294500", { exact: true })).toBeVisible();
  await location.getByRole("button", { name: "Stop", exact: true }).click();
  await expect.poll(() => calls.includes("geolocation.dismiss")).toBe(true);
  expect(sessions).toHaveLength(1);
});


test("keyboard navigation reaches virtual rows, trees, file actions and workspace controls", async ({ page }) => {
  const nav = page.getByRole("navigation", { name: "Navigation", exact: true });
  await nav.getByRole("link", { name: "Classes", exact: true }).click();
  const first = page.getByRole("button", { name: "FixtureClass0000", exact: true });
  await first.focus();
  await first.press("End");
  await expect(page.getByRole("button", { name: "FixtureClass1999", exact: true })).toBeFocused();
  await page.keyboard.press("Home");
  await expect(first).toBeFocused();
  await page.keyboard.press("ControlOrMeta+f");
  await expect(page.locator("input[data-search]").filter({ visible: true })).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(first).toBeFocused();
  await nav.getByRole("link", { name: "Files", exact: true }).click();
  const tree = page.getByRole("tree", { name: "~", exact: true });
  const root = tree.getByRole("treeitem", { name: "~", exact: true });
  await root.focus();
  await root.press("ArrowDown");
  await expect(tree.getByRole("treeitem", { name: "Documents", exact: true })).toBeFocused();
  await page.keyboard.press("ArrowRight");
  await expect(tree.getByRole("treeitem", { name: "Documents", exact: true }).first()).toHaveAttribute("aria-expanded", "true");
  await page.keyboard.press("ArrowLeft");
  await expect(tree.getByRole("treeitem", { name: "Documents", exact: true })).toHaveAttribute("aria-expanded", "false");
  const file = page.getByRole("row").filter({ has: page.getByRole("button", { name: "Music.plist", exact: true }) });
  await file.focus();
  await file.press("Space");
  await expect(file.getByRole("checkbox")).toBeChecked();
  await file.press("Enter");
  await expect(page.locator(".dv-default-tab-content").getByText("Music.plist", { exact: true })).toBeVisible();
  await page.keyboard.press("ControlOrMeta+Alt+KeyW");
  await expect(page.locator(".dv-default-tab-content").getByText("Music.plist", { exact: true })).toHaveCount(0);
  await page.keyboard.press("ControlOrMeta+Alt+KeyH");
  await expect(page.getByRole("dialog", { name: "Hooks", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Keyboard shortcuts", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Keyboard shortcuts", exact: true })).toBeVisible();
  expect(sessions).toHaveLength(1);
});


test("switching tools retains filters, inspected item and loaded data", async ({ page }) => {
  const nav = page.getByRole("navigation", { name: "Navigation", exact: true });
  await nav.getByRole("link", { name: "Modules", exact: true }).click();
  await page.getByRole("button", { name: "Fixture", exact: true }).click();
  await expect(page.getByText("entry", { exact: true })).toBeVisible();
  const search = page.locator("aside input[data-search]").filter({ visible: true });
  await search.fill("Fixture");
  const loads = calls.filter((key) => key === "symbol.modules" || key === "symbol.exports").length;
  await nav.getByRole("link", { name: "Home", exact: true }).click();
  await nav.getByRole("link", { name: "Modules", exact: true }).click();
  await expect(page).toHaveURL(/modules\/exports/);
  await expect(search).toHaveValue("Fixture");
  await expect(page.getByText("entry", { exact: true })).toBeVisible();
  expect(calls.filter((key) => key === "symbol.modules" || key === "symbol.exports").length).toBe(loads);
  await nav.getByRole("link", { name: "Files", exact: true }).click();
  const browser = page.locator(".dv-tab").filter({ hasText: "Browser" });
  await expect(browser.locator(".dv-default-tab-action")).toHaveCount(0);
  await browser.click({ button: "middle" });
  await expect(browser).toBeVisible();
  await page.keyboard.press("ControlOrMeta+Alt+KeyW");
  await expect(browser).toBeVisible();
});


test("Threads popover inspects stacks and manages a trace across route changes", async ({ page }) => {
  const nav = page.getByRole("navigation", { name: "Navigation", exact: true });
  await expect(nav.getByRole("link", { name: "Threads", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Threads", exact: true }).click();
  const threads = page.getByRole("dialog", { name: "Threads", exact: true });
  await threads.getByRole("button", { name: /7 worker.*worker_loop/ }).click();
  await threads.getByRole("button", { name: "Stack", exact: true }).click();
  await expect(threads.getByText("0 · worker_loop", { exact: true })).toBeVisible();
  await threads.getByRole("button", { name: "Stalker", exact: true }).click();
  await expect(threads.getByRole("button", { name: "Stop", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await nav.getByRole("link", { name: "Modules", exact: true }).click();
  await page.getByRole("button", { name: "Threads", exact: true }).click();
  await expect(threads.getByRole("tab", { name: "Calls", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(threads.getByText("TID 7 · 3 Calls · Tracing", { exact: true })).toBeVisible();
  await threads.getByRole("button", { name: "Stop", exact: true }).click();
  await expect(threads.getByText("TID 7 · 3 Calls · Stopped", { exact: true })).toBeVisible();
  const download = page.waitForEvent("download");
  await threads.getByRole("button", { name: "Export", exact: true }).click();
  expect((await download).suggestedFilename()).toBe("thread-7-trace.json");
  expect(sessions).toHaveLength(1);
});

test("React Native inspects native modules, exports a snapshot and retains selection", async ({ page }, info) => {
  const nav = page.getByRole("navigation", { name: "Navigation", exact: true });
  await nav.getByRole("link", { name: "React Native", exact: true }).click();
  await page.getByRole("button", { name: /bridgeless RCTInstance 0x1234/ }).click();
  await expect(page.getByText("file:///app/main.jsbundle", { exact: true })).toBeVisible();
  const search = page.getByRole("textbox", { name: "Search native modules", exact: true });
  await search.fill("Storage");
  await page.getByRole("button", { name: "FixtureStorage", exact: true }).click();
  await expect(page.getByText("- read:resolve:reject:", { exact: true })).toBeVisible();
  await expect(page.getByText("v40@0:8@16@?24@?32", { exact: true })).toBeVisible();
  const downloads = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export", exact: true }).click();
  expect((await downloads).suggestedFilename()).toBe("react-native.json");
  await page.screenshot({ path: info.outputPath("react-native.png") });
  const reads = calls.filter((key) => key === "rn.inspect").length;
  await nav.getByRole("link", { name: "Home", exact: true }).click();
  await nav.getByRole("link", { name: "React Native", exact: true }).click();
  await expect(search).toHaveValue("Storage");
  await expect(page.getByText("- read:resolve:reject:", { exact: true })).toBeVisible();
  expect(calls.filter((key) => key === "rn.inspect").length).toBe(reads);
  expect(calls).not.toContain("rn.inject");
});

test("Flutter inspects engines, links channels to traffic and shares hook controls", async ({ page }, info) => {
  const nav = page.getByRole("navigation", { name: "Navigation", exact: true });
  await nav.getByRole("link", { name: "Flutter", exact: true }).click();
  await expect(page.getByText("isolates/42", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "FixturePlugin", exact: true })).toBeVisible();
  await page.screenshot({ path: info.outputPath("flutter-engines.png") });
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export", exact: true }).click();
  expect((await download).suggestedFilename()).toBe("flutter.json");
  await page.getByRole("tab", { name: "Channels", exact: true }).click();
  await expect(page.getByText("FlutterStandardMethodCodec", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "fixture/storage", exact: true }).click();
  await expect(page.getByRole("tab", { name: "Traffic", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("textbox", { name: "Search channel traffic", exact: true })).toHaveValue("fixture/storage");
  await page.getByRole("button", { name: "Start", exact: true }).click();
  await expect(page.getByRole("button", { name: "Hooks · 1", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Hooks · 1", exact: true }).click();
  await page.getByRole("dialog", { name: "Hooks", exact: true }).getByRole("switch", { name: "flutter", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("button", { name: "Start", exact: true })).toBeVisible();
  expect(sessions).toHaveLength(1);
});

test("session hex reads bounded HTTP ranges at large offsets", async ({ page }) => {
  const size = 2 ** 31 + 3;
  const requests: string[] = [];
  await page.route("**/api/download/**", async (route) => {
    const value = route.request().headers().range;
    requests.push(value);
    const [, first, last] = /^bytes=(\d+)-(\d+)$/.exec(value)!;
    const start = Number(first), end = Number(last);
    expect(end - start + 1).toBeLessThanOrEqual(65536);
    await route.fulfill({ status: 206, headers: { "Content-Range": `bytes ${start}-${end}/${size}` }, body: Buffer.from(Array.from({ length: end - start + 1 }, (_, i) => (start + i) % 256)) });
  });
  await page.getByRole("navigation", { name: "Navigation", exact: true }).getByRole("link", { name: "Files", exact: true }).click();
  const file = page.getByRole("row").filter({ has: page.getByRole("button", { name: "Music.plist", exact: true }) });
  await file.getByRole("button", { name: "Open with", exact: true }).click();
  await page.getByRole("menuitem", { name: "Hex View", exact: true }).click();
  await expect(page.getByRole("gridcell", { name: "Hex byte 00000000: 00", exact: true })).toBeVisible();
  await page.getByRole("textbox", { name: "Offset", exact: true }).fill("0x80000000");
  await page.getByRole("button", { name: "Go", exact: true }).click();
  await expect(page.getByRole("gridcell", { name: "Hex byte 80000000: 00", exact: true })).toBeVisible();
  expect(requests).toContain("bytes=2147483648-2147483650");
  expect(calls).not.toContain("fs.read");
});

test("IL2CPP reads static values, explicitly captures instances and opens native methods", async ({ page }) => {
  await page.goto(`${base}/il2cpp/class?assemblyName=Assembly-CSharp&fullName=Fixture.GameState`);
  await page.getByRole("tab", { name: "Static values", exact: true }).click();
  await expect(page.getByText("9223372036854775807", { exact: true })).toBeVisible();
  await page.getByRole("tab", { name: "Instances", exact: true }).click();
  expect(calls).not.toContain("il2cpp.instances");
  await page.getByRole("button", { name: "Capture heap", exact: true }).click();
  await expect(page.getByText("0x4321", { exact: true })).toBeVisible();
  const file = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export", exact: true }).click();
  expect((await file).suggestedFilename()).toBe("Fixture.GameState-instances.json");
  await page.getByRole("tab", { name: "Methods (1)", exact: true }).click();
  await page.getByRole("button", { name: "0x00001000", exact: true }).click();
  await expect(page).toHaveURL(/modules\/disassembly\?address=0x1234000$/);
});
