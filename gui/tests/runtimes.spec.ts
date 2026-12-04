import { expect } from "@playwright/test";
import { test, base, tool, tab } from "./fixtures/workspace.ts";

test.setTimeout(45_000);

test(
  "React Native inspects native modules, exports a snapshot and retains selection",
  async ({ page, backend }, info) => {
    await page.setViewportSize({ width: 2560, height: 1440 });
    await tool(page, "React Native Runtime");
    await page.getByRole("button", { name: /bridgeless RCTInstance 0x1234/ })
      .click();
    const search = page.getByRole("textbox", {
      name: "Search native modules",
      exact: true,
    });
    await search.fill("Storage");
    await page.getByRole("button", { name: "FixtureStorage", exact: true })
      .click();
    await expect(page.getByText("file:///app/main.jsbundle", { exact: true }))
      .toBeVisible();
    await expect(page.getByText("- read:resolve:reject:", { exact: true }))
      .toBeVisible();
    await expect(page.getByText("v40@0:8@16@?24@?32", { exact: true }))
      .toBeVisible();
    const downloads = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export", exact: true }).click();
    expect((await downloads).suggestedFilename()).toBe("react-native.json");
    await page.screenshot({ path: info.outputPath("react-native.png") });
    const reads = backend.calls.filter((key) => key === "rn.inspect").length;
    await tool(page, "Home");
    await tool(page, "React Native Runtime");
    await expect(search).toHaveValue("Storage");
    await page.getByRole("complementary", { name: "React Native Runtime" }).getByRole(
      "button",
      { name: "FixtureStorage", exact: true },
    ).click();
    await expect(page.getByText("- read:resolve:reject:", { exact: true }))
      .toBeVisible();
    expect(backend.calls.filter((key) => key === "rn.inspect").length).toBe(reads);
    expect(backend.calls).not.toContain("rn.inject");
    await page.setViewportSize({ width: 1024, height: 768 });
    const panel = page.getByRole("complementary", {
      name: "React Native Runtime",
      exact: true,
    });
    expect(await panel.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
      true,
    );
    await page.screenshot({ path: info.outputPath("react-native-ipad.png") });
  },
);

test("IL2CPP reads static values, explicitly captures instances and opens native methods", async ({ page, backend }) => {
  await page.goto(
    `${base}/il2cpp/class?assemblyName=Assembly-CSharp&fullName=Fixture.GameState`,
  );
  await page.getByRole("tab", { name: "Static values", exact: true }).click();
  await expect(page.getByText("9223372036854775807", { exact: true }))
    .toBeVisible();
  await page.getByRole("tab", { name: "Instances", exact: true }).click();
  expect(backend.calls).not.toContain("il2cpp.instances");
  await page.getByRole("button", { name: "Capture heap", exact: true }).click();
  await expect(page.getByText("0x4321", { exact: true })).toBeVisible();
  const file = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export", exact: true }).click();
  expect((await file).suggestedFilename()).toBe(
    "Fixture.GameState-instances.json",
  );
  await page.getByRole("tab", { name: "Methods (1)", exact: true }).click();
  await page.getByRole("button", { name: "0x00001000", exact: true }).click();
  await expect(page.getByRole("region", { name: "Linear disassembly", exact: true }))
    .toBeVisible();
});

test("IL2CPP keeps version detection failures inside its panel", async ({ page, backend }) => {
  backend.il2cppVersionError = true;
  await tool(page, "IL2CPP Assemblies");
  const panel = page.getByRole("complementary", {
    name: "IL2CPP Assemblies",
    exact: true,
  });
  await expect(panel.getByRole("alert")).toContainText(
    "couldn't determine the Unity version",
  );
  await expect(panel.getByLabel("Unity version", { exact: true }))
    .toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Apply", exact: true }))
    .toHaveCount(0);
});

test(
  "Flutter tools open engine documents and channel-filtered Traffic tabs",
  async ({ page, backend }, info) => {
    await page.setViewportSize({ width: 2560, height: 1440 });
    await tool(page, "Flutter Runtime");
    const panel = page.getByRole("complementary", {
      name: "Flutter Runtime",
      exact: true,
    });
    await expect(panel.getByText("isolates/42", { exact: true })).toBeVisible();
    await panel.getByRole("button", {
      name: "FlutterEngine 0x4567",
      exact: true,
    }).click();
    await expect(
      page.getByRole("button", { name: "FixturePlugin", exact: true }),
    ).toBeVisible();
    const download = page.waitForEvent("download");
    await panel.getByRole("button", { name: "Export", exact: true }).click();
    expect((await download).suggestedFilename()).toBe("flutter.json");
    await panel.getByRole("tab", { name: /Channels/ }).click();
    await expect(panel).toContainText("FlutterStandardMethodCodec");
    await panel.getByRole("button", { name: "fixture/storage", exact: true })
      .click();
    await expect(tab(page, "Traffic / fixture/storage")).toBeVisible();
    await expect(
      page.getByRole("textbox", {
        name: "Search channel traffic",
        exact: true,
      }),
    ).toHaveValue("");
    await expect(
      page.getByRole("button", { name: "All channels", exact: true }),
    ).toBeVisible();
    await page.screenshot({ path: info.outputPath("flutter-desktop.png") });
    await page.getByRole("button", { name: "Start", exact: true }).click();
    await expect(page.getByRole("button", { name: "Hooks / 1", exact: true }))
      .toBeVisible();
    await page.getByRole("button", { name: "Hooks / 1", exact: true }).click();
    await page.getByRole("dialog", { name: "Hooks", exact: true }).getByRole(
      "checkbox",
      { name: "Flutter Channels", exact: true },
    ).click();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("button", { name: "Start", exact: true }))
      .toBeVisible();
    await page.setViewportSize({ width: 1024, height: 768 });
    await panel.getByRole("button", { name: "fixture/storage", exact: true })
      .click();
    await expect(tab(page, "Traffic / fixture/storage")).toHaveCount(1);
    expect(await panel.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
      true,
    );
    await page.screenshot({ path: info.outputPath("flutter-ipad.png") });
    expect(backend.sessions).toHaveLength(1);
  },
);

test(
  "IL2CPP searches unopened assemblies, reports failed indexing and keeps docked class views",
  async ({ page, backend }, info) => {
    backend.il2cppError = true;
    await page.setViewportSize({ width: 1024, height: 768 });
    await tool(page, "IL2CPP Assemblies");
    const panel = page.getByRole("complementary", {
      name: "IL2CPP Assemblies",
      exact: true,
    });
    await expect(panel.getByRole("button", { name: "Threads", exact: true }))
      .toHaveCount(0);
    const search = panel.getByRole("textbox", {
      name: "Search assemblies and classes",
    });
    await search.fill("GameState");
    await expect(
      panel.getByRole("treeitem", { name: "Fixture.GameState", exact: true }),
    ).toBeVisible();
    await expect(panel.getByRole("alert")).toContainText(
      "Assembly unavailable",
    );
    backend.il2cppError = false;
    await panel.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(
      panel.getByRole("treeitem", { name: "Optional.GameState", exact: true }),
    ).toBeVisible();
    await panel.getByRole("treeitem", {
      name: "Fixture.GameState",
      exact: true,
    }).click();
    await expect(tab(page, "Fixture.GameState")).toBeVisible();
    await page.getByRole("tab", { name: "Static values", exact: true }).click();
    await expect(page.getByText("9223372036854775807", { exact: true }))
      .toBeVisible();
    await expect(panel.getByRole("region", { name: "Unity runtime" }))
      .toContainText("Unity 2022.3");
    await expect(panel.getByRole("button", { name: "Runtime", exact: true }))
      .toHaveCount(0);
    await expect(tab(page, "Fixture.GameState")).toBeVisible();
    await expect(search).toHaveValue("GameState");
    await page.screenshot({ path: info.outputPath("il2cpp-ipad.png") });
    expect(await panel.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
      true,
    );
    await search.fill("");
    await panel.getByRole("treeitem", { name: "mscorlib / 2000", exact: true })
      .focus();
    await page.keyboard.press("ArrowRight");
    await expect(
      panel.getByRole("treeitem", {
        name: "System.FixtureType0000",
        exact: true,
      }),
    ).toBeVisible();
    expect(await panel.locator("[data-nav-index]").count()).toBeLessThan(100);
    await search.fill("mscorlib");
    await expect(
      panel.getByRole("treeitem", {
        name: "System.FixtureType0000",
        exact: true,
      }),
    ).toBeVisible();
    await panel.getByRole("treeitem", { name: "mscorlib", exact: true })
      .focus();
    await page.keyboard.press("ArrowRight");
    await expect(
      panel.getByRole("treeitem", {
        name: "System.FixtureType0000",
        exact: true,
      }),
    ).toBeFocused();
  },
);

test(
  "Flutter sequence pairs explicit call IDs and keeps large histories virtualized",
  async ({ page, backend }, info) => {
    const time = 1000;
    const records = [
      {
        phase: "request",
        callId: "a",
        direction: "dart",
        capturedAt: time,
        args: "first",
      },
      {
        phase: "request",
        callId: "b",
        direction: "dart",
        capturedAt: time + 10,
        args: "second",
      },
      {
        phase: "result",
        callId: "b",
        direction: "native",
        capturedAt: time + 20,
        result: "second result",
      },
      {
        phase: "result",
        callId: "a",
        direction: "native",
        capturedAt: time + 30,
        result: "first result",
      },
      ...Array.from(
        { length: 2000 },
        (_, i) => ({ direction: "dart", capturedAt: time + 40 + i, args: i }),
      ),
    ].map((data, id) => ({
      id,
      type: "method",
      direction: data.direction,
      channel: "fixture/storage",
      timestamp: new Date(data.capturedAt).toISOString(),
      data: { ...data, method: "read" },
    }));
    await page.route(
      "**/api/history/flutter/**",
      (route) =>
        route.fulfill({
          json: { logs: [...records].reverse(), total: records.length },
        }),
    );
    await tool(page, "Flutter Runtime");
    await page.getByRole("complementary", { name: "Flutter Runtime", exact: true })
      .getByRole("button", { name: "Flutter Traffic", exact: true }).click();
    const doc = page.getByTestId("documents");
    await expect(doc.getByText("2004 events", { exact: true })).toBeVisible();
    await expect.poll(() => doc.getByRole("option").count()).toBeLessThan(80);
    await doc.getByRole("option", {
      name: "fixture/storage / read / message",
      exact: true,
    }).first().click();
    await doc.getByRole("button", {
      name: "30 ms / Related result",
      exact: true,
    }).click();
    await expect(doc.getByText("first result", { exact: true })).toBeVisible();
    expect(backend.calls).not.toContain("pins.start");
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.screenshot({
        path: info.outputPath(`flutter-sequence-${width}.png`),
      });
    }
    await doc.getByRole("button", { name: "Close", exact: true }).click();
    await doc.getByRole("listbox", { name: "Bridge messages", exact: true })
      .focus();
    await page.keyboard.press("End");
    await expect(
      doc.getByText("No confirmed pair in captured history", { exact: true }),
    ).toBeVisible();
    await expect.poll(() => doc.getByRole("option").count()).toBeLessThan(80);
    await doc.getByRole("tab", { name: "table", exact: true }).click();
    await expect(doc.getByRole("table")).toBeVisible();
  },
);

test(
  "React Native bridge capture requires Start and links recorded modules",
  async ({ page, backend }, info) => {
    backend.rnArch = "legacy";
    await tool(page, "React Native Runtime");
    await page.getByRole("button", {
      name: "Bridge traffic 0x1234",
      exact: true,
    }).click();
    const doc = page.getByTestId("documents");
    await expect(doc.getByRole("button", { name: "Capture 60 s", exact: true }))
      .toBeEnabled();
    expect(
      backend.requests.filter((request) =>
        request.key === "rn.traffic" && request.args[2] === "start"
      ),
    ).toHaveLength(0);
    await doc.getByRole("button", { name: "Capture 60 s", exact: true })
      .click();
    await expect(doc.getByRole("button", { name: "Stop", exact: true }))
      .toBeVisible();
    await doc.getByRole("option", {
      name: "FixtureStorage / read / message",
      exact: true,
    }).click();
    await expect(
      doc.getByRole("complementary", { name: "React bridge payload" }),
    ).toContainText("account");
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.screenshot({
        path: info.outputPath(`react-sequence-${width}.png`),
      });
    }
    await doc.getByRole("button", { name: "Stop", exact: true }).click();
    await doc.getByRole("button", { name: "Native module", exact: true })
      .click();
    await expect(tab(page, "FixtureStorage")).toBeVisible();
  },
);

test("React Native bridge viewer reports bridgeless capture as unavailable", async ({ page }) => {
  await tool(page, "React Native Runtime");
  await page.getByRole("button", { name: "Bridge traffic 0x1234", exact: true })
    .click();
  await expect(
    page.getByText(
      "Bridgeless/JSI capture is not supported by the legacy bridge observer.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Capture 60 s", exact: true }))
    .toBeDisabled();
});
