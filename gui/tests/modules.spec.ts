import { evaluate } from "../../agent/src/common/checksec/index.ts";
import { expect } from "@playwright/test";
import { test, base, tool, moduleAction, tab } from "./fixtures/workspace.ts";

test.setTimeout(45_000);

test(
  "one document stage retains module results, memory, disassembly and file state",
  async ({ page, backend }, info) => {
    await tool(page, "Loaded Modules");
    const search = page.getByRole("textbox", {
      name: "Search modules or paths",
      exact: true,
    });
    await search.fill("Fixture");
    await moduleAction(page, "Exports");
    const controls = page.getByRole("group", { name: "Module information", exact: true });
    const selector = await controls.getByRole("button", { name: "Exports", exact: true }).boundingBox();
    const filter = controls.getByRole("textbox", { name: "Search...", exact: true });
    await expect(filter).toBeVisible();
    const field = await filter.boundingBox();
    expect(Math.abs(selector!.y + selector!.height / 2 - field!.y - field!.height / 2)).toBeLessThan(3);
    await expect(page.getByRole("toolbar", { name: "Module actions", exact: true }).getByRole("button", { name: "Disassembly", exact: true })).toHaveCount(0);
    await expect(tab(page, "Fixture")).toBeVisible();
    await expect(page).toHaveURL(base);
    await page.getByRole("button", { name: "0x1000", exact: true }).click();
    await expect(page.getByRole("region", { name: "Linear disassembly", exact: true }))
      .toBeVisible();
    await expect(tab(page, "Fixture")).toBeVisible();
    await page.getByRole("button", { name: "Split right", exact: true })
      .click();
    await expect(page.locator(".dv-tabs-and-actions-container")).toHaveCount(2);
    await expect(page.getByText("entry", { exact: true }).first())
      .toBeVisible();
    await page.getByRole("complementary", { name: "Loaded Modules" }).getByRole("button", { name: "Fixture", exact: true }).click();
    await page.getByRole("region", { name: "Module Fixture", exact: true }).getByRole("button", { name: "0x1000–0x2000", exact: true }).click();
    await expect(
      page.getByRole("gridcell", {
        name: "Hex byte 00001000: 41",
        exact: true,
      }),
    ).toBeVisible();
    const loads =
      backend.calls.filter((key) =>
        key === "symbol.modules" || key === "symbol.exports" ||
        key === "memory.dump"
      ).length;
    await tool(page, "Home");
    await tool(page, "Loaded Modules");
    await expect(search).toHaveValue("Fixture");
    await tab(page, "Fixture: 0x1000").click();
    await expect(
      page.getByRole("gridcell", {
        name: "Hex byte 00001000: 41",
        exact: true,
      }),
    ).toBeVisible();
    expect(
      backend.calls.filter((key) =>
        key === "symbol.modules" || key === "symbol.exports" ||
        key === "memory.dump"
      ).length,
    ).toBe(loads);
    await page.setViewportSize({ width: 2560, height: 1440 });
    await page.screenshot({ path: info.outputPath("workbench-desktop.png") });
    await page.setViewportSize({ width: 1024, height: 768 });
    await expect(page.getByRole("complementary", { name: "Loaded Modules" }))
      .toBeInViewport();
    await expect(tab(page, "Fixture: 0x1000")).toBeInViewport();
    await page.locator(".dv-tabs-and-actions-container").filter({
      has: tab(page, "Fixture: 0x1000"),
    }).getByRole("button", { name: "Maximize group", exact: true }).click();
    await expect(
      page.getByRole("button", { name: "Restore groups", exact: true }),
    ).toBeVisible();
    await page.screenshot({ path: info.outputPath("workbench-tablet.png") });
    await page.setViewportSize({ width: 768, height: 1024 });
    await expect(
      page.getByRole("navigation", { name: "Navigation", exact: true })
        .getByRole("button", { name: "Loaded Modules", exact: true }),
    ).toBeInViewport();
    const stage = await page.getByRole("region", {
      name: "Documents",
      exact: true,
    }).boundingBox();
    expect(stage!.width).toBeGreaterThanOrEqual(300);
    expect(stage!.x + stage!.width).toBeLessThanOrEqual(768);
    await page.screenshot({
      path: info.outputPath("workbench-tablet-portrait.png"),
    });
    await page.setViewportSize({ width: 1024, height: 768 });
    await page.getByRole("button", { name: "Restore groups", exact: true })
      .click();
    await page.keyboard.press("ControlOrMeta+Alt+KeyW");
    await expect(tab(page, "Fixture: 0x1000")).toHaveCount(0);
    await expect(tab(page, "Fixture")).toBeVisible();
    expect(backend.sessions).toHaveLength(1);
  },
);

test("module details expose analysis and download actions without a menu", async ({ page }) => {
  await tool(page, "Loaded Modules");
  const panel = page.getByRole("complementary", {
    name: "Loaded Modules",
    exact: true,
  });
  await expect(panel.getByText("/app/Fixture", { exact: true }))
    .toBeVisible();
  await panel.getByRole("button", { name: "Fixture", exact: true }).click();
  for (
    const name of [
      "Imports",
      "Exports",
      "Symbols",
      "Sections",
      "Runtime types",
      "Open for analysis",
      "Open in new window",
      "Dump Decrypted",
    ]
  ) {
    await expect(page.getByRole("region", { name: "Module Fixture", exact: true }).getByRole("button", { name, exact: true }))
      .toBeVisible();
  }
});

test(
  "module details keep compact navigation and virtualize a UIKitCore-sized class catalog",
  async ({ page, backend }, info) => {
    backend.modules = [{
      name: "UIKitCore",
      path: "/System/Library/PrivateFrameworks/UIKitCore.framework/UIKitCore",
      base: "0x1000",
      size: 80000000,
    }];
    await page.setViewportSize({ width: 2560, height: 1440 });
    await tool(page, "Loaded Modules");
    await expect(page.locator('[data-testid="module-header"]:visible'))
      .toHaveCount(0);
    await moduleAction(page, "Runtime types", "UIKitCore");
    const search = page.getByRole("textbox", {
      name: "Filter runtime types",
      exact: true,
    });
    await expect(page.getByText("12,000 of 12,000 runtime types", { exact: true }))
      .toBeVisible();
    const list = page.locator("#results");
    expect(await list.locator("[data-nav-index]").count()).toBeLessThan(250);
    await list.locator("[data-nav-index]").first().focus();
    await page.keyboard.press("End");
    await expect(list.locator("[data-nav-index='11999']")).toBeFocused();
    await search.fill("Class00042");
    await expect(
      page.getByRole("button", { name: "UIFixtureClass00042", exact: true }),
    ).toBeVisible();
    await page.screenshot({
      path: info.outputPath("module-classes-desktop.png"),
    });
    await page.getByRole("button", { name: "UIFixtureClass00042", exact: true })
      .click();
    await expect(page.locator("#reflection")).toContainText("UIFixtureClass00042");
    await expect(tab(page, "UIFixtureClass00042")).toHaveCount(0);
    await page.getByRole("button", { name: "Open reflection in tab", exact: true }).click();
    await expect(tab(page, "UIFixtureClass00042")).toBeVisible();
    await tab(page, "UIKitCore").click();
    await expect(search).toHaveValue("Class00042");
    await page.setViewportSize({ width: 1024, height: 768 });
    await search.fill("");
    expect(await list.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
      true,
    );
    await page.screenshot({ path: info.outputPath("module-classes-ipad.png") });
  },
);

test.describe("bundle evidence", () => {
  const endpoint = "https://api.fixture.test/v1";

  test.beforeEach(async ({ page }) => {
    const { hermes } = await import("../scripts/fixtures/hermes");
    await page.route("**/api/download/**", (route) => route.fulfill({
      body: Buffer.from(hermes(
        ["main", endpoint, "FixtureStorage", "fixture/storage"],
        [[115, 0, 1, 0, 115, 0, 2, 0, 115, 0, 3, 0, 92, 0]],
      )),
    }));
    await tool(page, "React Native Runtime");
    await page.getByRole("tab", { name: "Bundles / 0", exact: true }).click();
    await page.getByRole("button", { name: "Analyze current bundle", exact: true }).click();
    await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  });

  test.afterEach(async ({ backend }) => {
    expect(backend.calls).not.toContain("rn.inject");
    expect(backend.calls).not.toContain("pins.start");
  });

  test("bundle navigator lives in the rail, preserves views on reload and returns to runtime tools", async ({ page }, info) => {
    const rail = page.getByRole("navigation", { name: "Navigation", exact: true });
    const bundle = rail.getByRole("button", { name: "Analyze main.jsbundle", exact: true });
    await expect(bundle).toHaveAttribute("aria-pressed", "true");
    await expect(rail.getByRole("separator", { name: "Analysis workspaces" })).toBeVisible();
    await expect(tab(page, "main.jsbundle")).not.toBeVisible();
    await expect(page.getByRole("button", { name: /^0x.* main$/ })).toBeVisible();
    await page.getByRole("button", { name: "Open decompiler view", exact: true }).click();
    await expect(page.getByRole("tab", { name: /main · Decompiled/ })).toBeVisible();
    await page.reload();
    await expect(bundle).toHaveAttribute("aria-pressed", "true");
    await expect(page.getByRole("tab", { name: /main · Decompiled/ })).toBeVisible();
    await rail.getByRole("button", { name: "React Native Runtime", exact: true }).click();
    await expect(page.getByRole("tab", { name: "Bundles / 0", exact: true })).toBeVisible();
    await bundle.click();
    await expect(page.getByRole("tab", { name: /main · Decompiled/ })).toBeVisible();
    await page.screenshot({ path: info.outputPath("react-native-analysis.png") });
    await page.getByRole("button", { name: "Close main.jsbundle analysis", exact: true }).click();
    await expect(bundle).toHaveCount(0);
    await expect(rail.getByRole("button", { name: "React Native Runtime", exact: true })).toBeVisible();
  });

  test("findings link to exact endpoint traffic", async ({ page }, info) => {
    const navigation = page.getByRole("toolbar", { name: "Analysis history" });
    await expect(navigation.getByRole("button", { name: "Back", exact: true })).toBeVisible();
    await expect(page.getByRole("toolbar", { name: "Analysis navigation" })).toHaveCount(0);
    await page.screenshot({ path: info.outputPath("analysis-toolbar.png") });
    await page.route("**/api/history/nsurl/**", (route) => route.fulfill({ json: {
      total: 2,
      requests: ["?id=2", "0"].map((suffix, index) => ({
        id: String(index), method: "GET", url: endpoint + suffix,
        statusCode: 200, size: "12", startTime: 1000 + index, requestHeaders: {},
      })),
    } }));
    await page.getByRole("button", { name: "Open view", exact: true }).click();
    await page.getByRole("menuitem", { name: "Findings", exact: true }).click();
    await expect(page.getByRole("row").filter({ hasText: endpoint })).toContainText("endpoint");
    await page.getByRole("tab", { name: "Disassembly", exact: true }).click();
    await page.getByLabel("References panel").getByRole("button", { name: "References", exact: true }).click();
    await page.getByLabel("References panel").getByRole("button").filter({ hasText: endpoint }).click();
    await page.getByRole("button", { name: "Find matches", exact: true }).click();
    await expect(page.getByText("1 endpoint matches", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Open traffic", exact: true }).click();
    await expect(page.getByRole("textbox", { name: "Filter requests" })).toBeVisible();
    await expect(page.getByRole("cell", { name: `${endpoint}?id=2`, exact: true })).toBeVisible();
    await expect(page.getByRole("cell", { name: `${endpoint}0`, exact: true })).toHaveCount(0);
    await page.getByRole("navigation", { name: "Navigation", exact: true }).getByRole("button", { name: "Analyze main.jsbundle", exact: true }).click();
    await expect(page.getByRole("button", { name: "Hide matches", exact: true })).toBeVisible();
  });

  for (const value of ["FixtureStorage", "fixture/storage"]) {
    test(`strings link to registered runtime ${value}`, async ({ page }) => {
      await page.getByLabel("References panel").getByRole("button", { name: "References", exact: true }).click();
      await page.getByLabel("References panel").getByRole("button").filter({ hasText: value }).click();
      await page.getByRole("button", { name: "Find matches", exact: true }).click();
      await page.getByRole("region", { name: "Runtime evidence" })
        .getByRole("button", { name: value, exact: true }).click();
      if (value === "FixtureStorage") {
        await expect(page.getByText("- read:resolve:reject:", { exact: true })).toBeVisible();
      } else {
        await expect(tab(page, "Traffic / fixture/storage")).toBeVisible();
        await expect(page.getByRole("button", { name: "All channels", exact: true })).toBeVisible();
      }
      await page.getByRole("navigation", { name: "Navigation", exact: true }).getByRole("button", { name: "Analyze main.jsbundle", exact: true }).click();
      await expect(page.getByRole("button", { name: "Hide matches", exact: true })).toBeVisible();
    });
  }
});

test(
  "Mitigations compares module rows and separates app and process scopes",
  async ({ page, backend }, info) => {
    backend.modules.push({
      name: "Library",
      path: "/app/Library.dylib",
      base: "0x2000",
      size: 4096,
    });
    const response = Promise.withResolvers<void>();
    backend.waits["checksec.all"] = response.promise;
    await tool(page, "Mitigations");
    const details = page.getByRole("region", {
      name: "Mitigation details",
      exact: true,
    });
    await expect(details.getByRole("status").first()).toBeVisible();
    response.resolve();
    await expect(details.getByRole("rowheader", { name: /Fixture/ }))
      .toBeVisible();
    await expect(details.getByRole("rowheader", { name: /Library/ }))
      .toBeVisible();
    await expect(page.getByRole("region", { name: "Process mitigations" }))
      .toBeVisible();
    await expect(page.getByRole("region", { name: "App mitigations" }))
      .toBeVisible();
    for (
      const name of [
        "PIE",
        "NX stack",
        "Canary",
        "ARC",
        "Code signature",
        "Encryption declaration",
        "Stripped",
        "Fortify",
        "PAC",
        "Typed allocation",
      ]
    ) await expect(details.getByText(name, { exact: true })).toBeVisible();
    for (
      const [name, width, height] of [["desktop", 2560, 1440], [
        "ipad",
        1024,
        768,
      ]] as const
    ) {
      await page.setViewportSize({ width, height });
      expect(await details.evaluate((el) => el.scrollWidth <= el.clientWidth))
        .toBe(true);
      await page.screenshot({
        path: info.outputPath(`mitigations-${name}.png`),
      });
    }
    await expect(page.getByRole("textbox", {
      name: "Search mitigations",
      exact: true,
    })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Reload", exact: true }))
      .toHaveCount(0);
    await expect(page.getByRole("button", { name: "Export", exact: true }))
      .toHaveCount(0);
  },
);

test(
  "binary layout separates file and memory extents and reads only on explicit action",
  async ({ page, backend }, info) => {
    await page.goto(
      `${base}/modules/layout?path=${encodeURIComponent("/app/Fixture")}`,
    );
    await expect(
      page.getByRole("button", { name: "Range .symtab", exact: true }),
    ).toHaveCount(0);
    const range = page.getByRole("button", {
      name: /^__text 0x1000 to/,
    });
    await range.click();
    await expect(
      page.getByRole("complementary", { name: "Binary range properties" }),
    ).toBeVisible();
    const initialHeight = (await range.boundingBox())!.height;
    await page.getByRole("button", {
      name: "Zoom address stack in",
      exact: true,
    }).click();
    await expect.poll(async () => (await range.boundingBox())!.height)
      .toBeGreaterThan(initialHeight);
    await page.getByRole("button", {
      name: "Reset address zoom to 100%",
      exact: true,
    }).click();
    await expect(
      page.getByLabel("Address gap 0x2000 to 0x3000", { exact: true }),
    ).toBeVisible();
    expect(backend.calls).not.toContain("symbol.points");
    expect(backend.calls).not.toContain("memory.dump");
    await page.getByLabel("Address coordinates").selectOption("file");
    await expect(page.getByRole("button", { name: /^__bss 0x3000 to/ }))
      .toHaveCount(0);
    await page.getByLabel("Address coordinates").selectOption("runtime");
    await expect(page.getByRole("button", { name: /^__bss 0x3000 to/ }))
      .toBeVisible();
    await page.getByRole("button", { name: "Load symbols", exact: true })
      .click();
    await expect(page.getByRole("button", { name: /entry.*0x1100/ }))
      .toBeVisible();
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.waitForTimeout(300);
      await page.screenshot({
        path: info.outputPath(`binary-layout-${width}.png`),
      });
    }
    await page.getByRole("button", { name: "Read bytes", exact: true }).click();
    await expect(
      page.getByRole("toolbar", { name: "Hex viewer controls", exact: true }),
    ).toBeVisible();
    await expect(page.getByText(/^Rows /)).toHaveCount(0);
    await tab(page, "Fixture: Binary layout").click();
    await page.getByRole("button", { name: /entry.*0x1100/ }).click();
    await expect(tab(page, "entry")).toBeVisible();
  },
);

test(
  "module dependencies load branches lazily and preserve cycles, retries and context",
  async ({ page, backend }, info) => {
    await page.goto(
      `${base}/modules/dependencies?path=${encodeURIComponent("/app/Fixture")}`,
    );
    const tree = page.getByRole("tree", { name: "Module dependencies" });
    const facade = tree.getByRole("treeitem", { name: "Facade", exact: true });
    await facade.click();
    expect(
      backend.requests.filter((r) => r.key === "symbol.links").map((r) => r.args[0]),
    ).toEqual(["/app/Fixture"]);
    await expect(
      page.getByRole("complementary", { name: "Module relationship details" }),
    ).toContainText("call");
    backend.branchError = true;
    backend.delays["symbol.links"] = 500;
    await facade.getByRole("button", { name: "Expand Facade" }).click();
    await expect(facade).toHaveAttribute("aria-busy", "true");
    await expect(facade.getByRole("button", { name: "Retry Facade" }))
      .toBeVisible();
    backend.branchError = false;
    await facade.getByRole("button", { name: "Retry Facade" }).click();
    const provider = tree.getByRole("treeitem", {
      name: "provider",
      exact: true,
    });
    await expect(provider).toHaveAttribute("aria-level", "3");
    await provider.focus();
    await provider.press("ArrowRight");
    await expect(tree.getByText("Cycle in this branch", { exact: true }))
      .toBeVisible();
    expect(
      backend.requests.filter((r) => r.key === "symbol.links").map((r) => r.args[0]),
    ).toEqual(["/app/Fixture", "/facade", "/facade", "/provider"]);
    await facade.getByRole("button", { name: "Collapse Facade" }).click();
    await expect(provider).toHaveCount(0);
    await facade.getByRole("button", { name: "Expand Facade" }).click();
    await expect(provider).toBeVisible();
    expect(backend.calls.filter((key) => key === "symbol.links")).toHaveLength(4);
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.waitForTimeout(300);
      await page.screenshot({
        path: info.outputPath(`module-tree-${width}.png`),
      });
    }
    await page.getByLabel("Module relationship type").selectOption("resolved");
    await tree.getByRole("treeitem", { name: "Missing", exact: true }).click();
    await expect(page.getByRole("button", { name: /optional.*Unresolved/ }))
      .toBeDisabled();
    await expect(tree.getByRole("treeitem", { name: "Missing", exact: true }))
      .not.toHaveAttribute("aria-expanded");
  },
);

test(
  "dyld cache maps loaded images and lazily expands sections",
  async ({ page, backend }, info) => {
    backend.modules.push({
      name: "Loaded",
      path: "/System/Loaded",
      base: "0x1000",
      size: 8192,
    });
    await tool(page, "dyld Shared Cache");
    await expect.poll(() =>
      backend.calls.filter((key) => key === "dyld.capture").length
    ).toBe(1);
    const chart = page.getByRole("group", {
      name: "Interactive address layout",
      exact: true,
    });
    const image = chart.getByRole("button", {
      name: "Inspect Loaded sections",
      exact: true,
    });
    const compact = (await chart.boundingBox())!;
    expect(compact.width).toBeLessThan(1200);
    expect(backend.calls).not.toContain("dyld.inspect");
    await image.click();
    await expect.poll(() =>
      backend.calls.filter((key) => key === "dyld.inspect").length
    ).toBe(1);
    await expect(chart.getByText("__TEXT.__text", { exact: true }))
      .toBeVisible();
    const expanded = (await chart.boundingBox())!;
    expect(expanded.width).toBeGreaterThan(compact.width);
    expect(expanded.width).toBeLessThan(1600);
    const moduleSeparator = chart.getByRole("separator", {
      name: "Resize loaded dylib column",
      exact: true,
    });
    const before = Number(await moduleSeparator.getAttribute("aria-valuenow"));
    await moduleSeparator.focus();
    await moduleSeparator.press("ArrowRight");
    await expect(moduleSeparator).toHaveAttribute(
      "aria-valuenow",
      String(before + 20),
    );
    expect(backend.calls).not.toContain("dyld.symbols");
    expect(backend.calls).not.toContain("memory.dump");
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.waitForTimeout(400);
      await page.screenshot({
        path: info.outputPath(`dyld-cache-${width}.png`),
      });
    }
  },
);

test("shared cache overview loads on document creation without opening Modules", async ({ page, backend }) => {
  backend.modules.push({
    name: "Loaded",
    path: "/System/Loaded",
    base: "0x1000",
    size: 8192,
  });
  await page.goto(`${base}/modules/cache`);
  await expect(
    page.getByRole("group", {
      name: "Interactive address layout",
      exact: true,
    }),
  ).toBeVisible();
  await expect(page.getByText("2 images", { exact: true })).toBeVisible();
  await expect(page.getByText("1 loaded", { exact: true })).toBeVisible();
  expect(backend.calls.filter((key) => key === "dyld.capture")).toHaveLength(1);
  expect(backend.calls).not.toContain("dyld.inspect");
  expect(backend.calls).not.toContain("dyld.symbols");
  expect(backend.calls).not.toContain("memory.dump");
});

test("Android Mitigations keeps healthy modules usable after a read failure", async ({ page, backend }) => {
  backend.elfRows = [
    {
      name: "unreadable.so",
      path: "/data/app/unreadable.so",
      error: "access violation accessing 0x1234",
    },
    {
      name: "libchrome.so",
      path: "/data/app/libchrome.so",
      ...evaluate({ format: "ELF", source: "memory", arch: "ARM64", fileType: "DYN", imports: [], symbols: [], segments: [{ name: "GNU_RELRO", permissions: "r--" }], dynamic: [{ tag: "BIND_NOW", value: 0 }], properties: { bti: true } }),
    },
  ];
  await page.goto("/workspace/droid/fixture/app/test.fixture");
  await tool(page, "Mitigations");
  const details = page.getByRole("region", {
    name: "Mitigation details",
    exact: true,
  });
  await expect(details.getByRole("alert")).toContainText(
    "Unable to inspect this module: access violation",
  );
  await expect(details.getByRole("rowheader", { name: /libchrome.so/ }))
    .toBeVisible();
  await expect(details.getByText("RELRO", { exact: true })).toBeVisible();
  await expect(details.getByText("Full", { exact: true })).toBeVisible();
  await expect(details.getByText("BTI", { exact: true })).toBeVisible();
  await expect(details.getByRole("alert")).toHaveCount(1);
});

test("unavailable process mitigation checks show N/A rather than disabled", async ({ page, backend }) => {
  backend.runtimeUnavailable = true;
  await tool(page, "Mitigations");
  const process = page.getByRole("region", { name: "Process mitigations" });
  await expect(process).toContainText(
    "No enabled/disabled state was determined",
  );
  await expect(process.getByText("N/A", { exact: true })).toHaveCount(5);
  await expect(process.getByText("No", { exact: true })).toHaveCount(0);
  await expect(
    page.getByRole("table", { name: "Module mitigations" }).getByRole(
      "rowheader",
      { name: /Fixture/ },
    ),
  ).toBeVisible();
});

test(
  "dependency graph loads on demand, shares tree captures and draws cycles",
  async ({ page, backend }, info) => {
    await page.goto(
      `${base}/modules/dependencies?path=${encodeURIComponent("/app/Fixture")}`,
    );
    await expect(page.getByRole("treeitem", { name: "Facade", exact: true }))
      .toBeVisible();
    await page.getByRole("button", { name: "Graph", exact: true }).click();
    const graph = page.getByRole("region", {
      name: "Dependency graph",
      exact: true,
    });
    const facade = graph.getByRole("button", {
      name: "Module /facade",
      exact: true,
    });
    await facade.click();
    expect(
      backend.requests.filter((r) => r.key === "symbol.links").map((r) => r.args[0]),
    ).toEqual(["/app/Fixture"]);
    backend.branchError = true;
    await page.getByRole("button", { name: "Load dependencies", exact: true })
      .click();
    await expect(
      page.getByRole("button", { name: "Retry dependencies", exact: true }),
    ).toBeVisible();
    backend.branchError = false;
    await page.getByRole("button", { name: "Retry dependencies", exact: true })
      .click();
    const provider = graph.getByRole("button", {
      name: "Module /provider",
      exact: true,
    });
    await provider.focus();
    await provider.press("Enter");
    await page.getByRole("button", { name: "Load dependencies", exact: true })
      .click();
    await expect(graph.locator("[data-dependency-edge]")).toHaveCount(3);
    await expect(
      graph.getByRole("button", { name: "Module /app/Fixture", exact: true }),
    ).toHaveCount(1);
    await expect(graph.locator("path[stroke-dasharray]")).toHaveCount(1);
    for (const theme of ["light", "dark"]) {
      await page.evaluate((theme) => {
        document.documentElement.classList.remove("light", "dark");
        document.documentElement.classList.add(theme);
      }, theme);
      await page.setViewportSize({ width: 1024, height: 768 });
      await graph.getByRole("button", { name: "Fit graph", exact: true })
        .click();
      await page.screenshot({
        path: info.outputPath(`dependencies-${theme}.png`),
      });
    }
    await page.getByRole("button", { name: "Tree", exact: true }).click();
    await page.getByRole("button", { name: "Expand Facade", exact: true })
      .click();
    await expect(page.getByRole("treeitem", { name: "provider", exact: true }))
      .toBeVisible();
    expect(
      backend.requests.filter((r) => r.key === "symbol.links").map((r) => r.args[0]),
    ).toEqual(["/app/Fixture", "/facade", "/facade", "/provider"]);
    await page.getByRole("button", { name: "Graph", exact: true }).click();
    await page.getByLabel("Module relationship type").selectOption("resolved");
    await graph.getByRole("button", {
      name: "Module Unresolved: Missing",
      exact: true,
    }).click();
    await expect(
      page.getByRole("button", { name: "Load dependencies", exact: true }),
    ).toHaveCount(0);
  },
);

test("React Native code views follow the selected function", async ({ page }) => {
  const { hermes } = await import("../scripts/fixtures/hermes");
  await page.route("**/api/download/**", (route) => route.fulfill({
    body: Buffer.from(hermes(["main", "helper"], [[110, 0, 42, 92, 0], [110, 0, 7, 92, 0]])),
  }));
  await tool(page, "React Native Runtime");
  await page.getByRole("tab", { name: "Bundles / 0", exact: true }).click();
  await page.getByRole("button", { name: "Analyze current bundle", exact: true }).click();
  await page.getByRole("button", { name: "Open graph view", exact: true }).click();
  await expect(page.getByRole("tab", { name: "main · Graph", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Open decompiler view", exact: true }).click();
  await page.getByRole("button", { name: /^0x.* helper$/ }).click();
  await expect(page.getByRole("tab", { name: /helper · Graph/ })).toHaveCount(1);
  await expect(page.getByRole("tab", { name: /helper · Decompiled/ })).toHaveCount(1);
  await expect(page.getByRole("tab", { name: /main · (Graph|Decompiled)/ })).toHaveCount(0);
  await page.getByRole("tab", { name: /helper · Decompiled/ }).click();
  await expect(page.locator("pre:visible")).toContainText("7");
});

test("ELF analysis uses a contextual navigator in the session rail", async ({ page }, info) => {
  const { linkedElf } = await import("../scripts/fixtures/native");
  await page.route("**/api/download/**", (route) => route.fulfill({ body: Buffer.from(linkedElf()) }));
  await tool(page, "Loaded Modules");
  await moduleAction(page, "Open for analysis");
  const rail = page.getByRole("navigation", { name: "Navigation", exact: true });
  const entry = rail.getByRole("button", { name: "Analyze Fixture", exact: true });
  await expect(entry).toHaveAttribute("aria-pressed", "true");
  const category = page.getByRole("toolbar", { name: "Navigation category" });
  await expect(category.getByRole("button", { name: "Functions", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("navigation", { name: "Analysis sidebar" })).toHaveCount(0);
  await expect(page.getByRole("group", { name: "Analysis views" }).getByRole("button", { name: "Sections", exact: true })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Sections", exact: true })).toHaveCount(0);
  await category.getByRole("button", { name: "Memory map", exact: true }).click();
  await page.getByRole("table", { name: "Sections", exact: true }).getByRole("button", { name: ".data", exact: true }).click();
  await expect(page.getByRole("tab", { name: "Hex", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByLabel(/^Hex byte 0*1800: 63$/)).toBeVisible();
  await expect(category.getByRole("button", { name: "Memory map", exact: true })).toHaveAttribute("aria-pressed", "true");
  await page.reload();
  await expect(entry).toHaveAttribute("aria-pressed", "true");
  await expect(category.getByRole("button", { name: "Memory map", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("tab", { name: "Hex", exact: true })).toHaveAttribute("aria-selected", "true");
  await rail.getByRole("button", { name: "Loaded Modules", exact: true }).click();
  await expect(page.getByRole("complementary", { name: "Loaded Modules", exact: true })).toBeVisible();
  await expect(tab(page, "Fixture")).toBeVisible();
  await entry.click();
  await expect(category.getByRole("button", { name: "Memory map", exact: true })).toHaveAttribute("aria-pressed", "true");
  const history = page.getByRole("toolbar", { name: "Analysis history" });
  await expect(history.getByRole("button", { name: "Back", exact: true })).toBeVisible();
  expect((await history.boundingBox())!.x).toBeLessThan((await page.getByRole("tab", { name: "Hex", exact: true }).boundingBox())!.x);
  await expect(page.getByRole("toolbar", { name: "Analysis navigation" })).toHaveCount(0);
  await page.getByRole("button", { name: "Open view", exact: true }).click();
  await page.getByRole("menuitem", { name: "Checksec", exact: true }).click();
  await expect(page.getByText("RELRO", { exact: true })).toBeVisible();
  await page.screenshot({ path: info.outputPath("elf-session.png") });
});

test("file browser associates shared libraries with ELF analysis", async ({ page }) => {
  const { linkedElf } = await import("../scripts/fixtures/native");
  let requested = "";
  await page.route("**/api/download/**", (route) => {
    requested = new URL(route.request().url()).searchParams.get("path") ?? "";
    return route.fulfill({ body: Buffer.from(linkedElf()) });
  });
  await tool(page, "Files");
  await page.getByRole("treeitem", { name: "~", exact: true }).click();
  await page.getByRole("button", { name: "libfixture.so", exact: true }).click();
  const entry = page.getByRole("navigation", { name: "Navigation", exact: true }).getByRole("button", { name: "Analyze libfixture.so", exact: true });
  await expect(entry).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("toolbar", { name: "Navigation category" }).getByRole("button", { name: "Functions", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("region", { name: "Linear disassembly", exact: true })).toContainText("ret");
  expect(requested).toBe("/home/libfixture.so");
  await page.getByRole("navigation", { name: "Navigation", exact: true }).getByRole("button", { name: "Files", exact: true }).click();
  await expect(tab(page, "libfixture.so")).not.toBeVisible();
  await expect(page.getByRole("button", { name: "libfixture.so", exact: true })).toBeVisible();
  await entry.click();
  await page.reload();
  await expect(entry).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("region", { name: "Linear disassembly", exact: true })).toContainText("ret");
});

test("file analysis menus are scoped and support keyboard navigation", async ({ page }) => {
  const title = await page.getByRole("banner").getByText("test.fixture", { exact: true }).locator("..").boundingBox();
  expect(Math.abs(title!.x + title!.width / 2 - page.viewportSize()!.width / 2)).toBeLessThan(2);
  const bar = page.getByRole("menubar", { name: "File analysis menu" });
  await expect(bar).toHaveCount(0);
  const { linkedElf } = await import("../scripts/fixtures/native");
  await page.route("**/api/download/**", (route) => route.fulfill({ body: Buffer.from(linkedElf()) }));
  await tool(page, "Loaded Modules");
  await moduleAction(page, "Open for analysis");
  await bar.getByRole("menuitem", { name: "File", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Download", exact: true })).not.toHaveAttribute("aria-haspopup", "menu");
  await expect(page.getByRole("menu").getByRole("menuitem", { name: "Bookmarks", exact: true })).toHaveCount(0);
  await expect(page.getByRole("menuitem", { name: /Open as/ })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await bar.getByRole("menuitem", { name: "Bookmarks", exact: true }).click();
  await page.getByRole("menuitem", { name: "Add Bookmark", exact: true }).click();
  await bar.getByRole("menuitem", { name: "Bookmarks", exact: true }).click();
  await page.getByRole("menuitem", { name: "Remove Bookmark", exact: true }).click();
  await bar.getByRole("menuitem", { name: "View", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Hex", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: /Reset workspace/i })).toHaveCount(0);
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("menuitem", { name: "Go to address", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await bar.getByRole("menuitem", { name: "View", exact: true }).click();
  await page.getByRole("menuitem", { name: "Checksec", exact: true }).click();
  await expect(page.getByText("RELRO", { exact: true })).toBeVisible();
  const menu = await bar.boundingBox();
  const history = await page.getByRole("toolbar", { name: "Analysis history" }).boundingBox();
  expect(Math.abs(menu!.y - history!.y)).toBeLessThan(3);
  expect(history!.x + history!.width).toBeLessThan(menu!.x);
  const rail = await page.getByRole("navigation", { name: "Navigation", exact: true }).boundingBox();
  expect(menu!.x).toBeGreaterThanOrEqual(rail!.x + rail!.width);
  const fileBar = page.getByLabel("File workspace bar", { exact: true });
  const row = await fileBar.boundingBox();
  const filename = await fileBar.getByText("Fixture", { exact: true }).boundingBox();
  expect(Math.abs(filename!.x + filename!.width / 2 - (row!.x + row!.width / 2))).toBeLessThan(4);
  const close = page.getByRole("button", { name: "Close Fixture analysis", exact: true });
  const closeBox = await close.boundingBox();
  expect(Math.abs(closeBox!.y - menu!.y)).toBeLessThan(3);
  expect(closeBox!.x + closeBox!.width).toBeGreaterThan(page.viewportSize()!.width - 8);
  const chrome = await page.getByRole("banner").boundingBox();
  expect(menu!.y).toBe(chrome!.y + chrome!.height);
  await tool(page, "Loaded Modules");
  await expect(bar).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Frida Console", exact: true })).toBeVisible();
});

test("APK file opens block only the browser while downloading", async ({ page }) => {
  const { linkedElf } = await import("../scripts/fixtures/native");
  let release!: () => void;
  const transfer = new Promise<void>((resolve) => { release = resolve; });
  let downloads = 0;
  await page.route("**/api/download/**", async (route) => {
    downloads++;
    await transfer;
    await route.fulfill({ body: Buffer.from(linkedElf()) });
  });
  await page.goto(base.replace("fruity", "droid"));
  await tool(page, "Files");
  await page.getByRole("tab", { name: "App install", exact: true }).click();
  await page.getByRole("button", { name: "libfixture.so", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "Opening file…" })).toBeVisible();
  expect(await page.getByRole("button", { name: "libfixture.so", exact: true }).evaluate((element) => !!element.closest("[inert]"))).toBe(true);
  await expect(page.getByRole("navigation", { name: "Navigation", exact: true })).toBeVisible();
  expect(downloads).toBe(1);
  release();
  await expect(page.getByRole("button", { name: "Analyze libfixture.so", exact: true })).toBeVisible();
  await expect(page.getByText("Opening file…", { exact: true })).not.toBeVisible();
});

for (const encrypted of [false, true]) test(`Mach-O uses the shared workspace (${encrypted ? "encrypted" : "plain"})`, async ({ page }) => {
  const { macho } = await import("../scripts/fixtures/native");
  const data = macho(Uint8Array.of(0xc0, 3, 0x5f, 0xd6));
  if (encrypted) {
    const view = new DataView(data);
    view.setUint32(16, 3, true); view.setUint32(20, 200, true);
    view.setUint32(208, 0x2c, true); view.setUint32(212, 24, true);
    view.setUint32(216, 0x1000, true); view.setUint32(220, 4, true); view.setUint32(224, 1, true);
  }
  await page.route("**/api/download/**", (route) => route.fulfill({ body: Buffer.from(data) }));
  await tool(page, "Loaded Modules");
  await moduleAction(page, "Open for analysis");
  const rail = page.getByRole("navigation", { name: "Navigation", exact: true });
  await expect(rail.getByRole("button", { name: "Analyze Fixture", exact: true })).toBeVisible();
  const menu = page.getByRole("menubar", { name: "File analysis menu" });
  await expect(menu).toBeVisible();
  if (encrypted) {
    await expect(page.getByText(/^Encrypted Mach-O:/)).toBeVisible();
    await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Open decompiler view" })).toHaveCount(0);
    await page.getByRole("toolbar", { name: "Navigation category" }).getByRole("button", { name: "Load commands", exact: true }).click();
    await expect(page.getByRole("treeitem", { name: /ENCRYPTION_INFO_64/ })).toBeVisible();
    await menu.getByRole("menuitem", { name: "View", exact: true }).click();
    await page.getByRole("menuitem", { name: "Checksec", exact: true }).click();
    await expect(page.getByText("Encryption declaration", { exact: true })).toBeVisible();
    const capabilities = await page.evaluate(async (bytes) => {
      const { open } = await import("/src/lib/analysis/native.ts");
      const analysis = await open({ id: "encrypted-test", name: "encrypted", kind: "native", addedAt: 0, source: { type: "local" }, data: new Uint8Array(bytes).buffer }, new AbortController().signal, {});
      try {
        let blocked = false;
        try { await analysis.disassemble({ id: "0x2000", name: "entry", address: 0x2000 }); } catch { blocked = true; }
        return { blocked, strings: !!analysis.strings, references: !!analysis.references, graph: !!analysis.graph, linear: !!analysis.linear, decompile: !!analysis.decompile };
      } finally { analysis.dispose(); }
    }, Array.from(new Uint8Array(data)));
    expect(capabilities).toEqual({ blocked: true, strings: false, references: false, graph: false, linear: false, decompile: false });
  } else {
    await expect(page.getByRole("region", { name: "Linear disassembly", exact: true })).toContainText("ret");
  }
});

test("DEX uses the shared file navigator and independent code views", async ({ page }) => {
  const { fileURLToPath } = await import("node:url");
  await page.route("**/api/download/**", (route) => route.fulfill({ path: "scripts/fixtures/hello.dex" }));
  await tool(page, "Loaded Modules");
  await moduleAction(page, "Open for analysis");
  await expect(page.getByRole("button", { name: "Analyze Fixture", exact: true })).toBeVisible();
  await expect(page.getByRole("menubar", { name: "File analysis menu" })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Open graph view", exact: true }).click();
  await expect(page.getByRole("tab", { name: /Graph/ })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
});

test("moving analysis to a new window closes and reclaims the original temporary workspace", async ({ page }) => {
  const { linkedElf } = await import("../scripts/fixtures/native");
  await page.route("**/api/download/**", (route) => route.fulfill({ body: Buffer.from(linkedElf()) }));
  await tool(page, "Loaded Modules");
  await moduleAction(page, "Open for analysis");
  const bar = page.getByRole("menubar", { name: "File analysis menu" });
  await expect(bar).toBeVisible();
  await page.getByRole("button", { name: "Open graph view", exact: true }).click();
  await expect(page.getByRole("tab", { name: /Graph/ })).toBeVisible();
  const original = await page.locator("[data-file-id]").getAttribute("data-file-id");
  await bar.getByRole("menuitem", { name: "File", exact: true }).click();
  const popup = page.waitForEvent("popup");
  await page.getByRole("menuitem", { name: "Open in new window", exact: true }).click();
  const moved = await popup;
  await expect(moved).toHaveURL(/\/files\/.+/);
  await expect(moved.getByRole("tab", { name: "Disassembly", exact: true })).toBeVisible();
  await expect(moved.getByRole("tab", { name: /Graph/ })).toBeVisible();
  const id = new URL(moved.url()).pathname.split("/").at(-1);
  expect(id).not.toBe(original);
  await expect(bar).toHaveCount(0);
  await expect.poll(() => page.evaluate(async (id) => !!await (await import("/src/lib/analysis/store.ts")).file(id!), original)).toBe(false);
  await moved.close();
});

test("module rows reuse details and keep information in one tab", async ({ page, backend }, info) => {
  backend.modules = [{ name: "First", path: "/app/First", base: "0x1000", size: 4096 }, { name: "Second", path: "/app/Second", base: "0x2000", size: 4096 }];
  await tool(page, "Loaded Modules");
  const panel = page.getByRole("complementary", { name: "Loaded Modules", exact: true });
  const first = panel.getByRole("button", { name: "First", exact: true });
  await first.click();
  const count = await page.locator(".dv-tab").count();
  const detail = page.getByRole("region", { name: "Module First", exact: true });
  for (const name of ["Imports", "Exports", "Sections", "Symbols"]) {
    await detail.getByRole("button", { name, exact: true }).click();
    await expect(page.locator(".dv-tab")).toHaveCount(count);
  }
  await first.focus();
  await first.press("ArrowDown");
  await expect(tab(page, "Second")).toBeVisible();
  await expect(tab(page, "First")).toHaveCount(0);
  await page.getByRole("button", { name: "Previous module", exact: true }).click();
  await expect(tab(page, "First")).toBeVisible();
  const action = panel.getByRole("button", { name: "Open Second in new tab", exact: true });
  await action.focus();
  await action.press("Enter");
  await expect(tab(page, "First")).toBeVisible();
  await expect(tab(page, "Second")).toBeVisible();
  await expect(panel.getByRole("button", { name: /^Actions:/ })).toHaveCount(0);
  await page.screenshot({ path: info.outputPath("module-detail.png") });
});


test("Session returns to the current device launcher", async ({ page }) => {
  await page.goto(base);
  const link = page.getByRole("link", { name: "Session", exact: true });
  await expect(link).toHaveAttribute("href", "/list/fixture/apps?platform=fruity");
  await link.click();
  await expect(page).toHaveURL(/\/list\/fixture\/apps\?platform=fruity$/);
});
