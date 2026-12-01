import { expect } from "@playwright/test";
import { test } from "./fixtures/workspace.ts";

test.setTimeout(45_000);

test(
  "Android component map preserves intent filter groups and prepares explicit actions",
  async ({ page, backend }, info) => {
    await page.goto("/workspace/droid/fixture/app/test.fixture/components/map");
    const properties = page.getByRole("complementary", {
      name: "Entry point properties",
    });
    await expect(properties).toContainText("test.fixture.LinkActivity");
    await expect(properties).toContainText(
      "PackageManager + manifest declarations",
    );
    await expect(properties).toContainText("test.permission.OPEN");
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.screenshot({
        path: info.outputPath(`components-${width}.png`),
      });
    }
    expect(backend.calls).not.toContain("activities.start");
    await properties.getByRole("button", {
      name: "declares Filter 1",
      exact: true,
    }).click();
    await expect(properties).toContainText("Intent filter");
    await properties.getByRole("button", {
      name: "Prepare intent",
      exact: true,
    }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.locator(".monaco-editor")).toBeVisible();
    await expect(dialog.locator(".view-lines")).toContainText(
      "test.fixture.LinkActivity",
    );
    expect(backend.calls).not.toContain("activities.start");
    await dialog.getByRole("button", { name: "Dispatch intent", exact: true })
      .click();
    await expect.poll(() =>
      backend.requests.filter((request) => request.key === "activities.start").map((
        request,
      ) => request.args)
    ).toEqual([[{
      component: "test.fixture.LinkActivity",
      action: "android.intent.action.VIEW",
      categories: ["android.intent.category.BROWSABLE"],
    }]]);
    await expect(dialog.getByRole("status")).toContainText("Intent dispatched");
  },
);

test("component maps normalize names, retain unknown exposure and reject invalid intent drafts", async ({ page }) => {
  const result = await page.evaluate(async () => {
    const { parse, intent } = await import("/src/lib/component-map.ts");
    const map = parse(
      '<manifest package="test.app"><application permission="test.permission.DEFAULT"><activity name=".Main"/><activity-alias name="Alias" targetActivity=".Main"/><provider name=".Data" authorities="test.data"/></application></manifest>',
      [],
    );
    let errors = 0;
    for (
      const value of [
        "[]",
        '{"unknown":true}',
        '{"extras":{"n":1.5}}',
        '{"categories":"VIEW"}',
        '{"flags":9999999999}',
      ]
    ) {
      try {
        intent(value);
      } catch {
        errors++;
      }
    }
    return { entries: map.entries, graph: map.graph, errors };
  });
  expect(result.entries[0].name).toBe("test.app.Main");
  expect(result.entries[0].details.Exported).toBe("Unknown");
  expect(result.entries[0].component?.permission).toBe(
    "test.permission.DEFAULT",
  );
  expect(
    result.graph.nodes[1].fields.some((field) =>
      field.name === "alias target" && field.target === 0
    ),
  ).toBe(true);
  expect(result.errors).toBe(5);
});
