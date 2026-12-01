import { expect } from "@playwright/test";
import { test, base, edit, tool, moduleAction, tab } from "./fixtures/workspace.ts";

test.setTimeout(45_000);

test("capture events continue away from their route and global controls stay accessible", async ({ page, backend }) => {
  await tool(page, "NSURL");
  await expect.poll(() => backend.calls.includes("pins.active")).toBe(true);
  await tool(page, "Home");
  backend.sessions[0].emit("nsurl", {
    event: "requestWillBeSent",
    requestId: "background",
    timestamp: 1,
    request: {
      method: "GET",
      url: "https://example.test/background",
      headers: {},
    },
  });
  await tool(page, "NSURL");
  await expect(
    page.getByText("https://example.test/background", { exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Hooks / 0", exact: true }).click();
  const hooks = page.getByRole("dialog", { name: "Hooks", exact: true });
  await expect(hooks.getByText("No active hooks", { exact: true }))
    .toBeVisible();
  await expect(hooks.getByRole("switch")).toHaveCount(0);
  await page.keyboard.press("Escape");
  await tool(page, "Built-in Hooks");
  await page.getByRole("button", { name: "Expand SQLite", exact: true })
    .click();
  await page.getByRole("checkbox", { name: "sqlite3_open", exact: true })
    .click();
  await page.getByRole("button", { name: "Apply", exact: true }).click();
  await expect(page.getByRole("button", { name: "Hooks / 1", exact: true }))
    .toBeVisible();
  await page.keyboard.press("Escape");
  await tool(page, "Home");
  await page.getByRole("button", { name: "Simulated Location", exact: true })
    .click();
  const location = page.getByRole("dialog", {
    name: "Simulated Location",
    exact: true,
  });
  await location.getByRole("textbox").fill("48.8584, 2.2945");
  await location.getByRole("button", { name: "Search...", exact: true })
    .click();
  await expect(location.getByText("48.858400, 2.294500", { exact: true }))
    .toBeVisible();
  await page.keyboard.press("Escape");
  await tool(page, "Loaded Modules");
  await page.getByRole("button", { name: "Simulated Location", exact: true })
    .click();
  await expect(location.getByText("48.858400, 2.294500", { exact: true }))
    .toBeVisible();
  await location.getByRole("button", { name: "Stop", exact: true }).click();
  await expect.poll(() => backend.calls.includes("geolocation.dismiss")).toBe(true);
  expect(backend.sessions).toHaveLength(1);
});

for (const platform of ["fruity", "droid"]) {
  test(
    `${platform} hook tree controls groups and the popover contains only active leaves`,
    async ({ page, backend }, info) => {
      if (platform === "droid") {
        await page.goto(base.replace("fruity", "droid"));
      }
      await page.setViewportSize({ width: 2560, height: 1440 });
      await tool(page, "Built-in Hooks");
      const panel = page.getByRole("complementary", {
        name: "Built-in Hooks",
        exact: true,
      });
      await expect(panel.getByRole("textbox")).toHaveCount(0);
      const group = panel.getByRole("checkbox", {
        name: "SQLite",
        exact: true,
      });
      await panel.getByRole("button", { name: "Expand SQLite", exact: true })
        .click();
      await panel.getByRole("checkbox", { name: "sqlite3_open", exact: true })
        .click();
      await expect(group).toHaveAttribute("aria-checked", "mixed");
      await group.click();
      await expect(group).toBeChecked();
      expect(backend.calls).not.toContain("pins.apply");
      await expect(page.getByRole("button", { name: "Hooks / 0", exact: true }))
        .toBeVisible();
      await panel.getByRole("button", { name: "Apply", exact: true }).click();
      await page.getByRole("button", { name: "Hooks / 3", exact: true })
        .click();
      const popup = page.getByRole("dialog", { name: "Hooks", exact: true });
      await expect(popup.getByText("Network", { exact: true })).toHaveCount(0);
      await expect(popup.getByText("absent", { exact: true })).toHaveCount(0);
      await popup.getByRole("checkbox", { name: "sqlite3_open", exact: true })
        .click();
      await expect(
        popup.getByRole("checkbox", { name: "sqlite3_open", exact: true }),
      ).not.toBeChecked();
      await popup.getByRole("button", { name: "Disable All", exact: true })
        .click();
      await expect(page.getByRole("button", { name: "Hooks / 0", exact: true }))
        .toBeVisible();
      await expect(popup.getByRole("checkbox")).toHaveCount(3);
      await popup.getByRole("button", { name: "Enable All", exact: true })
        .click();
      await expect(page.getByRole("button", { name: "Hooks / 3", exact: true }))
        .toBeVisible();
      await popup.getByRole("button", {
        name: "Remove sqlite3_open",
        exact: true,
      }).click();
      await expect(popup.getByRole("checkbox")).toHaveCount(2);
      await expect(group).toHaveAttribute("aria-checked", "mixed");
      await page.screenshot({ path: info.outputPath("hooks-desktop.png") });
      await page.keyboard.press("Escape");
      await page.setViewportSize({ width: 1024, height: 768 });
      const row = panel.getByRole("treeitem", { name: "SQLite", exact: true });
      await row.focus();
      await row.press("ArrowLeft");
      await expect(row).toHaveAttribute("aria-expanded", "false");
      await row.press("ArrowRight");
      await row.press("Space");
      await expect(group).toBeChecked();
      await row.press("Space");
      await expect(group).not.toBeChecked();
      await panel.getByRole("button", { name: "Apply", exact: true }).click();
      await expect(page.getByRole("button", { name: "Hooks / 0", exact: true }))
        .toBeVisible();
      expect(await panel.evaluate((el) => el.scrollWidth <= el.clientWidth))
        .toBe(true);
      await page.screenshot({ path: info.outputPath("hooks-ipad.png") });
    },
  );
}

test("hook expansion reports loading and retry, while draft selections can be discarded", async ({ page, backend }) => {
  backend.branchDelay = 700;
  backend.branchError = true;
  await tool(page, "Built-in Hooks");
  const panel = page.getByRole("complementary", {
    name: "Built-in Hooks",
    exact: true,
  });
  await panel.getByRole("button", { name: "Expand SQLite", exact: true })
    .click();
  await expect(panel.getByRole("treeitem", { name: "SQLite", exact: true }))
    .toHaveAttribute("aria-busy", "true");
  await expect(panel.getByRole("status")).toBeVisible();
  await expect(panel.getByRole("alert")).toContainText("Discovery failed");
  backend.branchError = false;
  await panel.getByRole("button", { name: "Retry", exact: true }).click();
  await panel.getByRole("checkbox", { name: "sqlite3_open", exact: true })
    .click();
  await expect(panel.getByRole("button", { name: "Apply", exact: true }))
    .toBeEnabled();
  await panel.getByRole("button", { name: "Discard", exact: true }).click();
  await expect(
    panel.getByRole("checkbox", { name: "sqlite3_open", exact: true }),
  ).not.toBeChecked();
  await expect(panel.getByRole("button", { name: "Apply", exact: true }))
    .toBeDisabled();
  expect(backend.calls).not.toContain("pins.apply");
  expect(backend.calls).not.toContain("pins.set");
});

test(
  "native hook prototypes validate in Monaco, complete types and retain their source when paused",
  async ({ page, backend }, info) => {
    await page.route(
      "**/api/signatures?**",
      (route) => route.fulfill({ json: { match: null } }),
    );
    await tool(page, "Loaded Modules");
    await moduleAction(page, "Exports");
    await page.getByRole("button", { name: "Hook", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "entry", exact: true });
    await dialog.getByRole("tab", { name: "C prototype", exact: true }).click();
    const input = dialog.getByRole("textbox", {
      name: "C prototype",
      exact: true,
    });
    await edit(page, input, "unknown_t entry(void);");
    await expect(dialog.getByRole("alert")).toContainText("Unknown");
    await expect(dialog.getByRole("button", { name: "Add Hook", exact: true }))
      .toBeDisabled();
    await edit(page, input, "int entry(int x,);");
    await expect(dialog.getByRole("alert")).toContainText("parameter");
    await edit(page, input, "uint");
    await input.press("Control+Space");
    await expect(
      dialog.getByRole("option").filter({ hasText: "uint32_t" }).first(),
    ).toBeVisible();
    await input.press("Escape");
    const prototype = "int entry(const char *name, pid_t pid, void *context);";
    await edit(page, input, prototype);
    await expect(dialog.getByRole("alert")).toHaveCount(0);
    await expect(
      dialog.getByText("int (char *, int, pointer)", { exact: true }),
    ).toBeVisible();
    await page.setViewportSize({ width: 1024, height: 768 });
    await page.screenshot({
      path: info.outputPath("native-prototype-ipad.png"),
    });
    await dialog.getByRole("button", { name: "Add Hook", exact: true }).click();
    await expect.poll(() =>
      backend.requests.filter((request) => request.key === "native.hook").length
    ).toBe(1);
    expect(backend.requests.find((request) => request.key === "native.hook")?.args)
      .toEqual(["/app/Fixture", "entry", {
        returns: "int",
        args: ["char *", "int", "pointer"],
        prototype,
      }]);
    const popup = page.getByRole("dialog", { name: "Hooks", exact: true });
    await popup.getByRole("checkbox", { name: "entry", exact: true }).click();
    await expect(popup.getByRole("checkbox", { name: "entry", exact: true }))
      .not.toBeChecked();
    await popup.getByRole("button", { name: "Enable All", exact: true })
      .click();
    await expect(popup.getByRole("checkbox", { name: "entry", exact: true }))
      .toBeChecked();
    await popup.getByRole("button", { name: "Remove entry", exact: true })
      .click();
    await expect(popup.getByRole("checkbox", { name: "entry", exact: true }))
      .toHaveCount(0);
  },
);

test(
  "ObjC selections expose batch actions and preserve failed methods for retry",
  async ({ page, backend }, info) => {
    await page.goto(`${base}/classes/detail?className=Fixture`);
    await page.getByRole("checkbox", { name: "Select - first", exact: true })
      .check();
    await page.getByRole("checkbox", { name: "Select - second", exact: true })
      .check();
    const actions = page.getByRole("group", { name: "Selected methods" });
    await page.setViewportSize({ width: 1024, height: 768 });
    await expect(
      actions.getByRole("button", { name: "Generate Code", exact: true }),
    ).toBeInViewport();
    await expect(actions.getByRole("button", { name: "Hook", exact: true }))
      .toBeInViewport();
    await page.screenshot({ path: info.outputPath("objc-selection-ipad.png") });
    await actions.getByRole("button", { name: "Hook", exact: true })
      .click();
    await page.keyboard.press("Escape");
    await expect(
      page.getByRole("checkbox", { name: "Select - first", exact: true }),
    ).not.toBeChecked();
    await expect(
      page.getByRole("checkbox", { name: "Select - second", exact: true }),
    ).toBeChecked();
    expect(
      backend.requests.find((request) => request.key === "objc.batchSwizzle")?.args,
    ).toEqual(["Fixture", ["- first", "- second"]]);
    await actions.getByRole("button", { name: "Clear selection", exact: true })
      .click();
    await expect(actions).toHaveCount(0);
  },
);

test(
  "Android UI graph reveals listeners and generates hooks only on request",
  async ({ page, backend }, info) => {
    await page.goto("/workspace/droid/fixture/app/test.fixture/ui/android");
    const doc = page.getByTestId("documents");
    await doc.getByRole("button", {
      name: "Graph object #1 Button",
      exact: true,
    }).click();
    const properties = doc.getByRole("complementary", {
      name: "Android UI handlers",
    });
    await expect(properties).toContainText("fixture:id/continue");
    await expect(properties).toContainText(
      "test.fixture.ClickListener.onClick",
    );
    expect(backend.calls).not.toContain("script.evaluate");
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.waitForTimeout(200);
      await doc.getByRole("button", { name: "Fit archive graph", exact: true })
        .click();
      await page.screenshot({
        path: info.outputPath(`android-ui-${width}.png`),
      });
    }
    await properties.getByRole("button", { name: "Generate hook", exact: true })
      .click();
    await expect(page.getByRole("tab", { name: "Scratch Pad", exact: true }))
      .toHaveAttribute("aria-selected", "true");
    await expect(page.locator(".monaco-editor .view-lines").last())
      .toContainText("onClick");
  },
);

for (const platform of ["fruity", "droid"]) {
  test(`${platform} privacy monitor shares partial capture state with Hooks`, async ({ page }) => {
    if (platform === "droid") await page.goto(base.replace("fruity", "droid"));
    await tool(page, "Privacy API");
    const doc = page.getByTestId("documents");
    await expect(doc.getByText("Capture stopped", { exact: true }))
      .toBeVisible();
    await doc.getByRole("button", { name: "Start", exact: true }).click();
    await expect(doc.getByText("2 access probes active", { exact: true }))
      .toBeVisible();
    await tool(page, "Built-in Hooks");
    const panel = page.getByRole("complementary", {
      name: "Built-in Hooks",
      exact: true,
    });
    await panel.getByRole("button", {
      name: "Expand Privacy APIs",
      exact: true,
    }).click();
    await panel.getByRole("checkbox", { name: "Camera", exact: true }).click();
    await panel.getByRole("button", { name: "Apply", exact: true }).click();
    await tab(page, "Privacy API").click();
    await expect(doc.getByText("Partially active (1 of 2)", { exact: true }))
      .toBeVisible();
    await doc.getByRole("button", { name: "Stop", exact: true }).click();
    await expect(doc.getByText("Capture stopped", { exact: true }))
      .toBeVisible();
    await expect(
      panel.getByRole("checkbox", { name: "Privacy APIs", exact: true }),
    ).not.toBeChecked();
  });
}
