import { expect } from "@playwright/test";
import { test, tool, tab, files, controlsNibFixture, nibFixture } from "./fixtures/workspace.ts";

test.setTimeout(45_000);

test(
  "UI inspection keeps a browser baseline and isolates 3D branches without new target reads",
  async ({ page, backend }, info) => {
    await tool(page, "Inspect UI");
    const documents = page.getByTestId("documents");
    await expect(documents.locator("[data-ui-layer]")).toHaveCount(4);
    await documents.getByRole("treeitem", { name: "UIView", exact: true })
      .click();
    const isolate = documents.getByRole("button", {
      name: "Isolate selected UI branch",
      exact: true,
    });
    await isolate.click();
    await expect(documents.locator("[data-ui-layer]")).toHaveCount(2);
    await isolate.click();
    await expect(documents.locator("[data-ui-layer]")).toHaveCount(4);
    await documents.getByRole("button", {
      name: "Keep UI baseline",
      exact: true,
    }).click();
    const before = backend.calls.filter((key) => key === "ui.dump").length;
    await documents.getByRole("button", {
      name: "Compare UI screenshots",
      exact: true,
    }).click();
    const slider = documents.getByRole("slider", {
      name: "Comparison position",
      exact: true,
    });
    await expect(slider).toBeVisible();
    const baselineSrc = await documents.getByRole("img", {
      name: "Baseline UI capture",
      exact: true,
    }).getAttribute("src");
    await slider.focus();
    await slider.press("ArrowRight");
    await expect(slider).toHaveValue("51");
    expect(backend.calls.filter((key) => key === "ui.dump")).toHaveLength(before);
    await documents.getByRole("button", { name: "Reload", exact: true })
      .click();
    await expect.poll(() => backend.calls.filter((key) => key === "ui.dump").length)
      .toBe(before + 1);
    await expect(
      documents.getByRole("img", { name: "Baseline UI capture", exact: true }),
    ).toHaveAttribute("src", baselineSrc!);
    await expect(
      documents.getByRole("img", { name: "Current UI capture", exact: true }),
    ).not.toHaveAttribute("src", baselineSrc!);
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.screenshot({
        path: info.outputPath(`ui-compare-${width}.png`),
      });
      expect(
        await documents.evaluate((element) =>
          element.scrollWidth <= element.clientWidth
        ),
      ).toBe(true);
    }
    await documents.getByRole("button", {
      name: "Clear UI baseline",
      exact: true,
    }).click();
    await expect(slider).toHaveCount(0);
    await expect(
      documents.getByRole("button", {
        name: "Compare UI screenshots",
        exact: true,
      }),
    ).toBeDisabled();
  },
);

test("UI events navigate from a selected view to handler code without invoking actions", async ({ page, backend }) => {
  await tool(page, "Inspect UI");
  const documents = page.getByTestId("documents");
  await documents.getByRole("treeitem", { name: "UIView", exact: true })
    .click();
  await documents.getByRole("button", { name: "Event handlers", exact: true })
    .click();
  await expect(documents.getByText("2 registrations", { exact: true }))
    .toBeVisible();
  await documents.getByRole("button", {
    name: "Graph object #2 - tap:",
    exact: true,
  }).click();
  const properties = documents.getByRole("complementary", {
    name: "UI handler properties",
  });
  await expect(properties).toContainText("FixtureController");
  expect(backend.calls).not.toContain("objc.swizzle");
  await properties.getByRole("button", { name: "Disassembly", exact: true })
    .click();
  await expect(documents.getByRole("region", { name: "Linear disassembly", exact: true }))
    .toBeVisible();
});

test("UI inspector refreshes node IDs after each edit", async ({ page, backend }) => {
  await tool(page, "Inspect UI");
  const doc = page.getByTestId("documents");
  await doc.getByRole("treeitem", { name: "UILabel", exact: true }).click();
  for (const epoch of [2, 3]) {
    await doc.getByRole("switch", { name: "Hidden", exact: true }).click();
    await doc.getByRole("button", { name: "Apply", exact: true }).click();
    await expect(doc.locator(`[data-ui-node="ui:${epoch}:3"]`)).toHaveAttribute(
      "data-selected",
      "true",
    );
    await expect(doc.getByRole("alert")).toHaveCount(0);
  }
  expect(backend.requests.filter((r) => r.key === "ui.update").map((r) => r.args[0]))
    .toEqual(["ui:1:3", "ui:2:3"]);
});

test(
  "compiled NIB files expose archive objects, outlet references and decoding errors",
  async ({ page, backend }, info) => {
    await page.route(
      "**/api/download/**",
      (route) =>
        route.fulfill({
          status: 206,
          headers: {
            "Content-Range": `bytes 0-${
              backend.nibBytes.length - 1
            }/${backend.nibBytes.length}`,
          },
          body: backend.nibBytes,
        }),
    );
    await files(page);
    await page.getByRole("button", { name: "Inspection.nib", exact: true })
      .click();
    const doc = page.getByTestId("documents");
    await expect(doc.getByLabel("Reconstructed interface")).toBeVisible();
    await expect(doc.getByText("NIB fixture label", { exact: true }))
      .toBeVisible();
    await doc.getByRole("button", { name: "UILabel object 8", exact: true })
      .click();
    await expect(doc.getByRole("complementary", { name: "Selected view" }))
      .toContainText("20, 80, 240 × 30");
    await page.screenshot({ path: info.outputPath("nib-preview.png") });
    await doc.getByRole("button", { name: "Objects", exact: true }).click();
    await expect(doc.getByText(/^27 objects/)).toBeVisible();
    await doc.getByRole("button", { name: "Object list", exact: true }).click();
    const search = doc.getByRole("textbox", { name: "Search archive objects" });
    await search.fill("UIRuntimeOutletConnection");
    await doc.getByRole("button", {
      name: "Object #24 UIRuntimeOutletConnection",
      exact: true,
    }).click();
    await expect(doc.getByRole("region", { name: "Object properties" }))
      .toContainText("UISource");
    await doc.getByRole("button", {
      name: "Object attributes view",
      exact: true,
    }).click();
    await doc.getByRole("button", { name: "Open object #25", exact: true })
      .click();
    await expect(doc.getByRole("region", { name: "Object properties" }))
      .toContainText('"view"');
    await search.fill("NIB fixture label");
    await expect(
      doc.getByRole("button", { name: "Object #9 NSString", exact: true }),
    ).toBeVisible();
    await doc.getByRole("button", { name: "Object #9 NSString", exact: true })
      .click();
    await doc.getByRole("button", { name: "Graph view", exact: true }).click();
    await page.screenshot({ path: info.outputPath("nib-archive.png") });
    expect(backend.calls).not.toContain("fs.plist");
    await tab(page, "Inspection.nib").locator(".dv-default-tab-action").click();
    backend.nibBytes = Buffer.from(nibFixture);
    backend.nibBytes.writeUInt32LE(0xffffffff, 22);
    await page.getByRole("button", { name: "Inspection.nib", exact: true })
      .click();
    await expect(doc.getByRole("alert")).toContainText(
      "Invalid NIB table offset",
    );
    backend.nibBytes = nibFixture;
    await doc.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(doc.getByLabel("Reconstructed interface")).toBeVisible();
  },
);

test("compiled control NIBs reconstruct nested UIKit content", async ({ page, backend }, info) => {
  backend.nibBytes = controlsNibFixture;
  await page.route(
    "**/api/download/**",
    route => route.fulfill({
      status: 206,
      headers: {
        "Content-Range": `bytes 0-${backend.nibBytes.length - 1}/${backend.nibBytes.length}`,
      },
      body: backend.nibBytes,
    }),
  );
  await files(page);
  await page.getByRole("button", { name: "Inspection.nib", exact: true })
    .click();
  const doc = page.getByTestId("documents");
  await expect(doc.getByLabel("Reconstructed interface")).toBeVisible();
  await expect(doc.getByText("Account setup", { exact: true })).toBeVisible();
  await expect(doc.getByText("Continue", { exact: true })).toBeVisible();
  await expect(doc.getByText("Email address", { exact: true })).toBeVisible();
  await expect(doc.getByRole("status", { name: "Runtime classes are shown statically and are never instantiated", exact: true }))
    .toBeVisible();
  await doc.getByRole("button", { name: "1 behavior-bearing object", exact: true })
    .click();
  const behaviors = page.getByText("Behavior-bearing objects", { exact: true });
  await expect(behaviors).toBeVisible();
  await expect(page.getByText("FixtureCardView", { exact: true })).toBeVisible();
  await expect(page.getByText(/Archive objects stay inert/))
    .toBeVisible();
  await page.keyboard.press("Escape");
  await doc.getByRole("button", {
    name: "FixtureCardView object 30",
    exact: true,
  }).press("Enter");
  const selected = doc.getByRole("complementary", { name: "Selected view" });
  await expect(selected).toContainText("Runtime classFixtureCardView");
  await expect(selected).toContainText("UIKit baseUIView");
  await expect(selected).toContainText("does not instantiate it");
  await page.screenshot({ path: info.outputPath("nib-controls.png") });
});

test("Foundation expression explorer builds an expandable graph", async ({ page, backend }) => {
  await tool(page, "Inspect");
  await page.getByRole("complementary", { name: "Inspect", exact: true })
    .getByRole("region", { name: "Foundation", exact: true })
    .getByRole("button", { name: "Predicates Explorer", exact: true })
    .click();
  const doc = page.getByTestId("documents");
  await expect(doc.getByText("Enter a Foundation format", { exact: true })).toBeVisible();
  await doc.getByRole("button", { name: "Parse", exact: true }).click();
  await expect(doc.getByRole("group", { name: "Foundation expression graph" })).toContainText("NSCompoundPredicate");
  await expect(doc.getByRole("group", { name: "Foundation expression graph" })).toContainText("NSKeyPathExpression");
  expect(backend.requests.some((request) => request.key === "expression.parse" && request.args[1] === "predicate" && request.args[2] === "standard")).toBe(true);
  await doc.getByRole("button", { name: "NSComparisonPredicate direct BEGINSWITH" }).click();
  await expect(doc.getByRole("group", { name: "Foundation expression graph" })).not.toContainText("NSKeyPathExpression");
  await tool(page, "Built-in Hooks");
  const hooks = page.getByRole("complementary", {
    name: "Built-in Hooks",
    exact: true,
  });
  await hooks.getByRole("button", {
    name: "Expand Predicate & Expression",
    exact: true,
  }).click();
  await expect(hooks.getByRole("checkbox", { name: "Construction", exact: true }))
    .toBeVisible();
  await expect(hooks.getByRole("checkbox", { name: "Evaluation", exact: true }))
    .toBeVisible();
});
