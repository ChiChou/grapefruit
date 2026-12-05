import { expect } from "@playwright/test";
import { test, tool, tab } from "./fixtures/workspace.ts";

test.setTimeout(45_000);

test(
  "class tree expands subclasses and filters while keeping ancestors",
  async ({ page, backend }, info) => {
    await tool(page, "Objective-C Classes");
    await page.getByRole("button", { name: "Class tree", exact: true }).click();
    const tree = page.getByRole("tree", { name: "Objective-C class tree" });
    const root = tree.getByRole("treeitem", { name: "NSObject", exact: true });
    await expect(root).toBeVisible();
    await root.focus();
    await root.press("ArrowRight");
    await expect(tree.getByRole("treeitem", { name: "Sibling", exact: true }))
      .toBeVisible();
    await page.getByRole("textbox", { name: "Filter class tree" }).fill(
      "child",
    );
    await expect(tree.getByRole("treeitem")).toHaveCount(3);
    const child = tree.getByRole("treeitem", { name: "Child", exact: true });
    await expect(child).toHaveAttribute("aria-level", "3");
    await expect(tree.getByRole("treeitem", { name: "Sibling", exact: true }))
      .toHaveCount(0);
    expect(backend.requests.filter((r) => r.key === "classdump.inheritance"))
      .toHaveLength(1);
    await page.screenshot({ path: info.outputPath("class-tree.png") });
    await child.focus();
    await child.press("Enter");
    const preview = page.getByRole("complementary", {
      name: "Child class dump",
      exact: true,
    });
    await expect(preview).toBeVisible();
    await expect(tab(page, "Child")).toHaveCount(0);
    await preview.getByRole("button", {
      name: "Open class Child",
      exact: true,
    }).click();
    await expect(tab(page, "Child")).toBeVisible();
    await expect(page.getByRole("tab", { name: "Methods 2", exact: true }))
      .toHaveAttribute("aria-selected", "true");
    await page.getByRole("tab", { name: "Header", exact: true }).click();
    await expect(page.getByRole("button", {
      name: "Copy Child header",
      exact: true,
    })).toBeVisible();
    await expect(page.getByRole("tab", { name: "Header", exact: true }))
      .toHaveAttribute("aria-selected", "true");
    await expect(page.getByRole("tab", { name: "Methods 2", exact: true })).toBeVisible();
  },
);

 test("ObjC class selection reuses a preview and allows a separate tab", async ({ page }) => {
  await tool(page, "Objective-C Classes");
  const panel = page.getByRole("complementary", { name: "Objective-C Classes", exact: true });
  await panel.getByRole("button", { name: "FixtureClass0000", exact: true }).click();
  await expect(tab(page, "FixtureClass0000")).toBeVisible();
  await panel.getByRole("button", { name: "FixtureClass0001", exact: true }).click();
  await expect(tab(page, "FixtureClass0001")).toBeVisible();
  await expect(tab(page, "FixtureClass0000")).toHaveCount(0);
  await panel.getByRole("button", { name: "Open FixtureClass0001 in new tab", exact: true }).click();
  await expect(tab(page, "FixtureClass0001")).toHaveCount(2);
  await panel.getByRole("button", { name: "FixtureClass0000", exact: true }).focus();
  await expect(tab(page, "FixtureClass0000")).toBeVisible();
  await expect(tab(page, "FixtureClass0001")).toHaveCount(1);
});
