import { expect } from "@playwright/test";
import { test, base, edit, tool, moduleAction, tab } from "./fixtures/workspace.ts";
import { globalNames } from "../src/lib/javascript.ts";

test.setTimeout(45_000);

for (const legacy of [false, true]) {
  test(`${legacy ? "migrates a PID-keyed" : "restores the current"} layout when attachment is delayed`, async ({ page, backend }) => {
    await tool(page, "Info.plist");
    await expect(tab(page, "Info.plist")).toBeVisible();
    const key = "workspace-stage-v2:fruity:fixture:app:test.fixture";
    await expect.poll(() => page.evaluate((key) => localStorage.getItem(key), key)).toContain("infoPlist");
    if (legacy) await page.evaluate((key) => {
      localStorage.setItem("workspace-stage-v1:fixture:app:test.fixture:42", localStorage.getItem(key)!);
      localStorage.removeItem(key);
    }, key);
    const ready = Promise.withResolvers<void>();
    backend.waits.ready = ready.promise;
    try {
      const connections = backend.sessions.length;
      await page.reload();
      await expect.poll(() => backend.sessions.length).toBeGreaterThan(connections);
      if (legacy) {
        await expect(page.getByRole("navigation", { name: "Navigation", exact: true })).toBeVisible();
        expect(await page.evaluate((key) => localStorage.getItem(key), key)).toBeNull();
      } else {
        await expect(tab(page, "Home")).toBeVisible();
        await expect(tab(page, "Info.plist")).toBeVisible();
      }
      ready.resolve();
      await expect(tab(page, "Info.plist")).toBeVisible();
      await expect.poll(() => page.evaluate((key) => localStorage.getItem(key), key)).toContain("infoPlist");
      await page.reload();
      await expect(tab(page, "Info.plist")).toBeVisible();
    } finally { ready.resolve(); }
  });
}

test(
  "rail selects panels and the device/app layout survives reload and process restart",
  async ({ page, backend }, info) => {
    const rail = page.getByRole("navigation", {
      name: "Navigation",
      exact: true,
    });
    const initialTabs = await page.locator(".dv-tab").count();
    for (const name of ["Files", "Loaded Modules", "Inspect"]) {
      await rail.getByRole("button", { name, exact: true }).click();
      await expect(page.getByRole("complementary", { name, exact: true }))
        .toBeVisible();
      await expect(page.locator(".dv-tab")).toHaveCount(initialTabs);
    }
    const inspect = rail.getByRole("button", { name: "Inspect", exact: true });
    await inspect.click();
    await expect(page.getByRole("complementary", { name: "Inspect", exact: true }))
      .toBeHidden();
    await expect(inspect).toHaveAttribute("aria-pressed", "false");
    await inspect.click();
    await expect(page.getByRole("complementary", { name: "Inspect", exact: true }))
      .toBeVisible();
    await rail.getByRole("button", { name: "Loaded Modules", exact: true }).hover();
    await expect(page.locator('[data-slot="tooltip-content"]')).toHaveText(
      "Loaded Modules",
    );
    await tool(page, "Info.plist");
    await expect(tab(page, "Info.plist")).toBeVisible();
    await page.getByRole("button", { name: "Split right", exact: true })
      .click();
    await tool(page, "Loaded Modules");
    await page.getByRole("complementary", { name: "Loaded Modules" }).getByRole("button", { name: "Fixture", exact: true }).click();
    await page.getByRole("region", { name: "Module Fixture", exact: true }).getByRole("button", { name: "0x1000–0x2000", exact: true }).click();
    await expect(
      page.getByRole("gridcell", {
        name: "Hex byte 00001000: 41",
        exact: true,
      }),
    ).toBeVisible();
    await tool(page, "Inspect");
    const groups = await page.locator(".dv-tabs-and-actions-container").count();
    const panel = page.getByRole("complementary", {
      name: "Inspect",
      exact: true,
    });
    const before = (await panel.boundingBox())!.width;
    await page.getByRole("separator").first().press("ArrowRight");
    await expect.poll(async () => (await panel.boundingBox())!.width)
      .toBeGreaterThan(before);
    const resized = (await panel.boundingBox())!.width;
    await page.reload();
    await expect(tab(page, "Fixture: 0x1000")).toBeVisible();
    await expect.poll(async () =>
      Math.abs((await panel.boundingBox())!.width - resized)
    ).toBeLessThan(2);

    await page.getByRole("button", { name: "Toggle sidebar", exact: true })
      .click();
    await page.reload();
    await expect(tab(page, "Fixture: 0x1000")).toBeVisible();
    await expect(
      page.getByRole("complementary", { name: "Inspect", exact: true }),
    ).toBeHidden();
    await expect(page.locator(".dv-tabs-and-actions-container")).toHaveCount(
      groups,
    );
    await expect(
      page.getByRole("gridcell", {
        name: "Hex byte 00001000: 41",
        exact: true,
      }),
    ).toBeVisible();
    await page.getByRole("button", { name: "Toggle sidebar", exact: true })
      .click();
    await expect(
      page.getByRole("complementary", { name: "Inspect", exact: true }),
    ).toBeVisible();
    const reads = backend.calls.filter((key) => key === "memory.dump").length;
    backend.processId = 43;
    await page.reload();
    await expect(
      page.getByText(
        "The process restarted. Open this address again from the current process.",
      ),
    ).toBeVisible();
    await expect(page.locator(".dv-tabs-and-actions-container")).toHaveCount(
      groups,
    );
    expect(backend.calls.filter((key) => key === "memory.dump")).toHaveLength(reads);
    await tool(page, "Home");
    for (
      const [name, width, height] of [["desktop", 2560, 1440], [
        "ipad",
        1024,
        768,
      ], ["ipad-portrait", 768, 1024]] as const
    ) {
      await page.setViewportSize({ width, height });
      if (
        width < 1200 &&
        await page.locator(".dv-tabs-and-actions-container").filter({
          has: tab(page, "Home"),
        }).getByRole("button", { name: "Maximize group", exact: true }).count()
      ) {
        await page.locator(".dv-tabs-and-actions-container").filter({
          has: tab(page, "Home"),
        }).getByRole("button", { name: "Maximize group", exact: true }).click();
      }
      await expect(
        page.getByRole("complementary", { name: "Inspect", exact: true }),
      ).toBeInViewport();
      await expect(page.getByRole("heading", { name: "Fixture", exact: true }))
        .toBeInViewport();
      await page.screenshot({ path: info.outputPath(`inspect-${name}.png`) });
    }
    await page.getByRole("button", { name: "Restore groups", exact: true })
      .click();
    await page.goto(base.replace("test.fixture", "other.app"));
    await expect(page.getByRole("heading", { name: "other.app" }))
      .toBeVisible();
    await expect(tab(page, "Fixture: 0x1000")).toHaveCount(0);
    await page.goto(base);
    await expect(tab(page, "Fixture: 0x1000")).toBeVisible();
    await expect(page.locator(".dv-tabs-and-actions-container")).toHaveCount(
      groups,
    );
  },
);

test("virtual tool panels retain filters and keyboard position without a route change", async ({ page, backend }) => {
  await tool(page, "Objective-C Classes");
  const first = page.getByRole("button", {
    name: "FixtureClass0000",
    exact: true,
  });
  await first.focus();
  await first.press("End");
  await expect(
    page.getByRole("button", { name: "FixtureClass1999", exact: true }),
  ).toBeFocused();
  await page.keyboard.press("Home");
  await expect(first).toBeFocused();
  await page.keyboard.press("ControlOrMeta+f");
  await expect(page.locator("input[data-search]").filter({ visible: true }))
    .toBeFocused();
  await tool(page, "Loaded Modules");
  await page.getByRole("textbox", { name: "Search modules or paths" }).fill(
    "Fixture",
  );
  await tool(page, "Home");
  await tool(page, "Loaded Modules");
  await expect(page.getByRole("textbox", { name: "Search modules or paths" }))
    .toHaveValue("Fixture");
  await expect(page).toHaveURL(base);
  expect(backend.calls.filter((key) => key === "symbol.modules")).toHaveLength(1);
});

test("device details stay global and unsupported small screens preserve the session", async ({ page, backend }) => {
  await page.getByRole("button", { name: "Device Info", exact: true }).click();
  await expect(
    page.getByRole("dialog").getByText("Fixture Phone", { exact: true }),
  ).toBeVisible();
  await page.keyboard.press("Escape");
  await page.setViewportSize({ width: 767, height: 900 });
  await expect(page.getByRole("alert").filter({ hasText: /desktop|tablet/i }))
    .toBeVisible();
  await page.setViewportSize({ width: 768, height: 1024 });
  await expect(page.getByRole("alert").filter({ hasText: /desktop|tablet/i }))
    .toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Fixture" })).toBeVisible();
  expect(backend.sessions).toHaveLength(1);
});

test("connection indicators follow app suspension and keep the workspace attached", async ({ page, backend }) => {
  const footer = page.getByRole("contentinfo");
  await expect(footer.getByRole("button", { name: "Connected", exact: true }))
    .toBeVisible();
  await expect(page.locator("#workspace-status").locator("..")).not
    .toContainText("Target");
  const loads = backend.calls.filter((key) => key === "info.plist").length;
  for (
    const [event, label] of [
      ["inactive", "Inactive"],
      ["background", "Suspended"],
      ["foreground", "Inactive"],
      ["active", "Connected"],
    ]
  ) {
    backend.sessions[0].emit("lifecycle", event);
    await expect(footer.getByRole("button", { name: label, exact: true }))
      .toBeVisible();
    expect(backend.sessions).toHaveLength(1);
    expect(backend.sessions[0].connected).toBe(true);
  }
  expect(backend.calls.filter((key) => key === "info.plist")).toHaveLength(loads);
  backend.sessions[0].emit("lifecycle", "background");
  await expect(footer.getByRole("button", { name: "Suspended", exact: true }))
    .toBeVisible();
  backend.sessions[0].disconnect(true);
  await expect(
    footer.getByRole("button", { name: "Disconnected", exact: true }),
  ).toBeVisible();
  await expect(footer.getByRole("button", { name: "Suspended", exact: true }))
    .toHaveCount(0);
});

test("Threads and Stalker are not exposed in the GUI", async ({ page, backend }) => {
  await expect(page.getByRole("button", { name: "Threads", exact: true }))
    .toHaveCount(0);
  await tool(page, "Loaded Modules");
  await moduleAction(page, "Exports");
  await expect(
    page.getByRole("button", { name: "Trace next call: entry", exact: true }),
  ).toHaveCount(0);
  await page.getByRole("button", { name: "0x1000", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Trace next call", exact: true }),
  ).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Trace analysis", exact: true }),
  ).toHaveCount(0);
  expect(backend.calls).not.toContain("threads.trace");
  expect(backend.calls).not.toContain("threads.start");
  expect(backend.calls).not.toContain("threads.arm");
  expect(backend.calls).not.toContain("threads.stop");
  expect(backend.calls).not.toContain("threads.code");
  expect(backend.calls).not.toContain("threads.list");
  expect(backend.calls).not.toContain("threads.stack");
});

test("Alt W closes documents, preserves pinned tabs and guards unsaved edits", async ({ page }) => {
  await page.keyboard.press("Alt+KeyW");
  await expect(tab(page, "Home")).toBeVisible();
  await tool(page, "KeyChain");
  await page.getByRole("row").filter({ hasText: "Fixture secret" }).click();
  const inspector = page.getByRole("region", {
    name: "Keychain item",
    exact: true,
  });
  await inspector.getByRole("button", { name: "Edit", exact: true }).click();
  await inspector.getByRole("gridcell", {
    name: "Hex byte 00000000: 00",
    exact: true,
  }).click();
  await page.keyboard.type("42");
  await page.getByRole("button", { name: "Reset Workspace", exact: true })
    .click();
  await expect(tab(page, "Home")).toBeVisible();
  await page.keyboard.press("Alt+KeyW");
  await expect(tab(page, "KeyChain")).toBeVisible();
  await inspector.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.keyboard.press("Alt+KeyW");
  await expect(tab(page, "KeyChain")).toHaveCount(0);
  await expect(tab(page, "Home")).toBeVisible();
  await tool(page, "KeyChain");
  await page.keyboard.press("ControlOrMeta+KeyK");
  await page.getByRole("dialog").getByRole("combobox").fill("Close");
  await page.getByRole("option").filter({ hasText: "Close" }).click();
  await expect(tab(page, "KeyChain")).toHaveCount(0);
  expect(page.isClosed()).toBe(false);
});

test("runtime tools and their documents remain separate across reload", async ({ page, backend }) => {
  await tool(page, "React Native Runtime");
  const panel = page.getByRole("complementary", {
    name: "React Native Runtime",
    exact: true,
  });
  await panel.getByRole("button", { name: "FixtureStorage", exact: true })
    .click();
  await panel.getByRole("button", { name: "Console 0x1234", exact: true })
    .click();
  await expect(tab(page, "FixtureStorage")).toBeVisible();
  await expect(tab(page, "Console / 0x1234")).toBeVisible();
  await expect.poll(() => backend.requests.filter((request) => request.key === "rn.inject" && request.args[2] === globalNames).length).toBe(1);
  const input = page.getByRole("textbox", { name: "React Native REPL input", exact: true });
  await edit(page, input, "1 + 1");
  await input.press("Enter");
  await expect.poll(() => backend.requests.filter((request) => request.key === "rn.inject" && request.args[2] !== globalNames).length)
    .toBe(1);
  await page.reload();
  await expect(tab(page, "FixtureStorage")).toBeVisible();
  await expect(tab(page, "Console / 0x1234")).toBeVisible();
  await expect(
    page.getByRole("navigation", { name: "Navigation", exact: true }).getByRole(
      "button",
      { name: "React Native Runtime", exact: true },
    ),
  ).toHaveAttribute("aria-pressed", "true");
  await tab(page, "FixtureStorage").click();
  await expect(page.getByText("- read:resolve:reject:", { exact: true }))
    .toBeVisible();
});

test("Home expands declared permission details without replacing the document", async ({ page }) => {
  await page.getByRole("button", { name: "Permissions / 1", exact: true })
    .click();
  await expect(page.getByRole("region", { name: "Declared permissions" }))
    .toContainText("NSCameraUsageDescription");
  await expect(page.getByRole("region", { name: "Declared permissions" }))
    .toContainText("Scan a test code");
  await expect(tab(page, "Info.plist")).toHaveCount(0);
});

test("reset restores a single pinned Home group and persists the default workspace", async ({ page }) => {
  await tool(page, "Info.plist");
  await page.getByRole("button", { name: "Split right", exact: true }).click();
  await expect(page.locator(".dv-tabs-and-actions-container")).toHaveCount(2);
  await page.getByRole("button", { name: "Reset Workspace", exact: true })
    .click();
  await expect(page.locator(".dv-tab")).toHaveCount(1);
  await expect(tab(page, "Home")).toBeVisible();
  await expect(page.locator(".dv-tabs-and-actions-container")).toHaveCount(1);
  await page.reload();
  await expect(page.locator(".dv-tab")).toHaveCount(1);
  await expect(tab(page, "Home")).toBeVisible();
});

test("command palette reaches global popovers without adding documents", async ({ page }) => {
  for (const label of ["Device Info", "Active hooks"]) {
    await page.getByRole("button", { name: "Command Palette", exact: true })
      .click();
    await page.getByRole("dialog").getByRole("combobox").fill(label);
    await page.getByRole("option", { name: label, exact: true }).click();
    await expect(page.locator('[data-slot="popover-content"]:visible'))
      .toBeVisible();
    await expect(page.locator(".dv-tab")).toHaveCount(1);
    await page.keyboard.press("Escape");
  }
});

test("modules show loading and retain results while refreshing", async ({ page, backend }) => {
  const initial = Promise.withResolvers<void>();
  backend.waits["symbol.modules"] = initial.promise;
  await tool(page, "Loaded Modules");
  const modules = page.getByRole("complementary", { name: "Loaded Modules", exact: true });
  await expect(modules.getByRole("status")).toBeVisible();
  await expect(modules.getByText("No results found")).toHaveCount(0);
  initial.resolve();
  const module = modules.getByText("/app/Fixture", { exact: true });
  await expect(module).toBeVisible();
  const refresh = Promise.withResolvers<void>();
  backend.waits["symbol.modules"] = refresh.promise;
  const calls = backend.calls.filter((key) => key === "symbol.modules").length;
  await modules.getByRole("button", { name: "Reload", exact: true }).click();
  await expect.poll(() => backend.calls.filter((key) => key === "symbol.modules").length).toBe(calls + 1);
  await expect(module).toBeVisible();
  await expect(modules.getByRole("status")).toHaveCount(0);
  refresh.resolve();
});

for (const [name, rpc] of [["KeyChain", "keychain.list"], ["React Native Runtime", "rn.list"]]) {
  test(`${name} shows loading until its response arrives`, async ({ page, backend }) => {
    const response = Promise.withResolvers<void>();
    backend.waits[rpc] = response.promise;
    await tool(page, name);
    const panel = name === "KeyChain"
      ? page.getByTestId("keychain-list")
      : page.getByRole("complementary", { name, exact: true });
    await expect(panel.getByRole("status")).toBeVisible();
    response.resolve();
    const row = name === "KeyChain"
      ? panel.getByRole("row").filter({ hasText: "Fixture secret" })
      : panel.getByRole("button", { name: "bridgeless RCTInstance 0x1234", exact: true });
    await expect(row).toBeVisible();
    await expect(panel.getByRole("status")).toHaveCount(0);
  });
}

test(
  "Home keeps details expanded and adapts its information columns",
  async ({ page }, info) => {
    await expect(page.getByRole("region", { name: "App details", exact: true }))
      .toBeVisible();
    await expect(
      page.getByRole("button", { name: "Copy Executable", exact: true }),
    ).toBeVisible();
    for (
      const [name, width, height] of [["desktop", 2560, 1440], [
        "ipad",
        1024,
        768,
      ]] as const
    ) {
      await page.setViewportSize({ width, height });
      const details = page.getByTestId("home-details"),
        insights = page.getByTestId("home-insights");
      await expect.poll(async () => {
        const a = (await details.boundingBox())!,
          b = (await insights.boundingBox())!;
        return width > 1200 ? b.x >= a.x + a.width : b.y >= a.y + a.height;
      }).toBe(true);
      expect(
        await page.getByTestId("home-columns").evaluate((el) =>
          el.scrollWidth <= el.clientWidth
        ),
      ).toBe(true);
      const paths = page.getByRole("region", {
        name: "Directories",
        exact: true,
      });
      const starts = await paths.locator("dd").evaluateAll((rows) =>
        rows.map((row) => row.getBoundingClientRect().left)
      );
      expect(Math.max(...starts) - Math.min(...starts)).toBeLessThan(1);
      const copies = await paths.getByRole("button", { name: /^Copy / })
        .evaluateAll((buttons) =>
          buttons.map((button) => button.getBoundingClientRect().right)
        );
      expect(Math.max(...copies) - Math.min(...copies)).toBeLessThan(1);
      await page.screenshot({ path: info.outputPath(`home-${name}.png`) });
    }
  },
);

test("detail panes yield space until a result or item is selected", async ({ page, backend }) => {
  await tool(page, "Memory Map");
  const documents = page.getByTestId("documents");
  await documents.getByRole("button", { name: "Scan", exact: true }).click();
  await expect(documents.getByRole("complementary", { name: /^Memory range/ }))
    .toHaveCount(0);
  for (const session of backend.sessions) {
    session.emit(
      "memoryScan",
      { event: "match", address: "0xfffffff000000000", size: 4 },
      Buffer.from([65, 66, 67, 68]),
    );
  }
  await documents.getByRole("button", {
    name: /0xfffffff000000000/,
  }).click();
  await expect(
    documents.getByRole("complementary", {
      name: "Memory range 0xfffffff000000000",
      exact: true,
    }),
  )
    .toBeVisible();
  await documents.getByRole("button", {
    name: "Close memory inspector",
    exact: true,
  }).click();
  await expect(documents.getByRole("complementary", { name: /^Memory range/ }))
    .toHaveCount(0);
  await tool(page, "KeyChain");
  await expect(page.getByTestId("keychain-inspector")).toHaveCount(0);
  await page.getByRole("row").filter({ hasText: "Fixture secret" }).click();
  await expect(page.getByTestId("keychain-inspector")).toBeVisible();
  await page.getByRole("textbox", {
    name: /Search.*service|Search.*account|Search.*keychain/i,
  }).fill("not found");
  await expect(page.getByTestId("keychain-inspector")).toHaveCount(0);
  await tool(page, "Assets.car");
  await expect(
    documents.getByRole("button", { name: "Fixture asset", exact: true }),
  ).toBeVisible();
  await expect(documents.getByText("Variants", { exact: true })).toHaveCount(0);
  await documents.getByRole("button", { name: "Empty asset", exact: true })
    .click();
  await expect(documents.getByText("No variants", { exact: true }))
    .toBeVisible();
  await expect(documents.getByText("Select a variant to preview")).toHaveCount(
    0,
  );
});

test(
  "memory map enumerates metadata on open and opens bytes only on explicit request",
  async ({ page, backend }, info) => {
    await tool(page, "Memory Map");
    const documents = page.getByTestId("documents");
    expect(backend.calls.filter((key) => key === "memory.regions")).toHaveLength(1);
    expect(backend.calls).not.toContain("memory.dump");
    await tab(page, "Home").click();
    await tab(page, "Memory Map").click();
    expect(backend.calls.filter((key) => key === "memory.regions")).toHaveLength(1);
    await documents.getByRole("button", {
      name: "Inspect region 0xfffffff000000000",
      exact: true,
    }).click();
    await expect.poll(() => backend.calls.includes("memory.dump")).toBe(true);
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.screenshot({
        path: info.outputPath(`memory-map-${width}.png`),
      });
      expect(
        await documents.evaluate((element) =>
          element.scrollWidth <= element.clientWidth
        ),
      ).toBe(true);
    }
    expect(backend.calls.filter((key) => key === "memory.regions")).toHaveLength(1);
    const read = backend.requests.find((request) => request.key === "memory.dump")
      ?.args;
    expect(read?.[0]).toBe("0xfffffff000000000");
    expect(Number(read?.[1])).toBeGreaterThan(0);
  },
);

test("closing a group removes documents and keeps its pinned home", async ({ page }) => {
  await tool(page, "Mitigations");
  await page.getByRole("tab", { name: "Hook Logs", exact: true }).click();
  await page.getByRole("button", { name: "Open Timeline", exact: true }).click();
  await expect(tab(page, "Mitigations")).toBeVisible();
  const header = page.getByLabel("Tab group controls", { exact: true });
  await expect(header.getByRole("button", { name: "Split right", exact: true }))
    .toBeVisible();
  await expect(
    header.getByRole("button", { name: "Maximize group", exact: true }),
  ).toBeVisible();
  await expect(
    header.getByRole("button", { name: "Note from this view", exact: true }),
  ).toHaveCount(0);
  await expect(
    header.getByRole("button", { name: "Keyboard shortcuts", exact: true }),
  ).toHaveCount(0);
  await header.getByRole("button", { name: "Tab group actions", exact: true })
    .click();
  await expect(
    page.getByRole("menuitem", { name: "Close 2 tabs", exact: true }),
  ).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(tab(page, "Mitigations")).toBeVisible();
  await header.getByRole("button", { name: "Tab group actions", exact: true })
    .click();
  await page.getByRole("menuitem", { name: "Close 2 tabs", exact: true })
    .click();
  await expect(tab(page, "Mitigations")).toHaveCount(0);
  await expect(tab(page, "Timeline")).toHaveCount(0);
  await expect(tab(page, "Home")).toBeVisible();
});
