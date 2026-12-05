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
    await expect(tab(page, "Fixture: Exports")).toBeVisible();
    await expect(page).toHaveURL(base);
    await page.getByRole("button", { name: "0x1000", exact: true }).click();
    await expect(page.getByRole("region", { name: "Linear disassembly", exact: true }))
      .toBeVisible();
    await expect(tab(page, "Fixture: Exports")).toBeVisible();
    await page.getByRole("button", { name: "Split right", exact: true })
      .click();
    await expect(page.locator(".dv-tabs-and-actions-container")).toHaveCount(2);
    await expect(page.getByText("entry", { exact: true }).first())
      .toBeVisible();
    await page.getByRole("complementary", { name: "Loaded Modules" }).getByRole(
      "button",
      { name: "0x1000–0x2000", exact: true },
    ).click();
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
    await expect(tab(page, "Fixture: Exports")).toBeVisible();
    expect(backend.sessions).toHaveLength(1);
  },
);

test("module menus retain all analysis and download actions in compact panels", async ({ page }) => {
  await tool(page, "Loaded Modules");
  const panel = page.getByRole("complementary", {
    name: "Loaded Modules",
    exact: true,
  });
  await expect(panel.getByRole("button", { name: "/app/Fixture", exact: true }))
    .toBeVisible();
  await panel.getByRole("button", { name: "Actions: Fixture" }).click();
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
    await expect(page.getByRole("menuitem", { name, exact: true }))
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
    await page.getByRole("button", { name: "Actions: UIKitCore", exact: true })
      .click();
    await page.getByRole("menuitem", { name: "Runtime types", exact: true }).click();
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
    await tab(page, "UIKitCore: Runtime types").click();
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

  test("findings link to exact endpoint traffic", async ({ page }, info) => {
    const navigation = page.getByRole("toolbar", { name: "Analysis navigation" });
    await expect(navigation.getByRole("button", { name: "Strings", exact: true })).toBeVisible();
    await expect(navigation.getByRole("button", { name: "Findings", exact: true })).toBeVisible();
    await page.screenshot({ path: info.outputPath("analysis-toolbar.png") });
    await page.route("**/api/history/nsurl/**", (route) => route.fulfill({ json: {
      total: 2,
      requests: ["?id=2", "0"].map((suffix, index) => ({
        id: String(index), method: "GET", url: endpoint + suffix,
        statusCode: 200, size: "12", startTime: 1000 + index, requestHeaders: {},
      })),
    } }));
    await page.getByRole("button", { name: "Findings", exact: true }).click();
    await expect(page.getByRole("row").filter({ hasText: endpoint })).toContainText("endpoint");
    await page.getByRole("tab", { name: "Disassembly", exact: true }).click();
    await page.getByText("Uses / 3", { exact: true }).click();
    await page.locator("details").getByRole("button").filter({ hasText: endpoint }).click();
    await page.getByRole("button", { name: "Find matches", exact: true }).click();
    await expect(page.getByText("1 endpoint matches", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Open traffic", exact: true }).click();
    await expect(page.getByRole("textbox", { name: "Filter requests" })).toBeVisible();
    await expect(page.getByRole("cell", { name: `${endpoint}?id=2`, exact: true })).toBeVisible();
    await expect(page.getByRole("cell", { name: `${endpoint}0`, exact: true })).toHaveCount(0);
    await tab(page, "main.jsbundle").click();
    await expect(page.getByRole("button", { name: "Hide matches", exact: true })).toBeVisible();
  });

  for (const value of ["FixtureStorage", "fixture/storage"]) {
    test(`strings link to registered runtime ${value}`, async ({ page }) => {
      await page.getByText("Uses / 3", { exact: true }).click();
      await page.locator("details").getByRole("button").filter({ hasText: value }).click();
      await page.getByRole("button", { name: "Find matches", exact: true }).click();
      await page.getByRole("region", { name: "Runtime evidence" })
        .getByRole("button", { name: value, exact: true }).click();
      if (value === "FixtureStorage") {
        await expect(page.getByText("- read:resolve:reject:", { exact: true })).toBeVisible();
      } else {
        await expect(tab(page, "Traffic / fixture/storage")).toBeVisible();
        await expect(page.getByRole("button", { name: "All channels", exact: true })).toBeVisible();
      }
      await tab(page, "main.jsbundle").click();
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
      name: "Range __text",
      exact: true,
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
    await expect(page.getByRole("button", { name: "Range __bss", exact: true }))
      .toHaveCount(0);
    await page.getByLabel("Address coordinates").selectOption("runtime");
    await expect(page.getByRole("button", { name: "Range __bss", exact: true }))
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
