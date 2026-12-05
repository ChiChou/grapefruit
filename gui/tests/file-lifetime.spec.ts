import { test, expect, type Page } from "@playwright/test";

async function temporary(page: Page, name = "temporary.bin") {
  return page.evaluate(async (name) => {
    const store = await import("/src/lib/analysis/store.ts");
    return (await store.save(name, Uint8Array.of(1, 2, 3).buffer, { type: "session" }, "hex")).id;
  }, name);
}
async function exists(page: Page, id: string) {
  return page.evaluate(async (id) => !!await (await import("/src/lib/analysis/store.ts")).file(id), id);
}
async function open(page: Page, id: string) {
  await page.goto(`/files/${id}`);
  await expect(page.getByRole("tab", { name: "Hex", exact: true })).toBeVisible();
}

test("temporary workspaces survive reload, stay out of Recents and reclaim storage on close", async ({ page }) => {
  await page.goto("/files");
  const id = await temporary(page);
  await open(page, id);
  await page.reload();
  await expect(page.getByRole("tab", { name: "Hex", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Open binary library" }).click();
  await expect(page.getByRole("link", { name: "temporary.bin", exact: true })).toHaveCount(1); // workspace strip only
  await page.getByRole("button", { name: "Close temporary.bin", exact: true }).click();
  await expect.poll(() => exists(page, id)).toBe(false);
});

test("explicit saving keeps a session file in Recents after closing", async ({ page }) => {
  await page.goto("/files");
  const id = await temporary(page);
  await open(page, id);
  await page.getByRole("button", { name: "More analysis actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Save to Binaries", exact: true }).click();
  await page.getByRole("button", { name: "Close temporary.bin", exact: true }).click();
  await expect(page).toHaveURL(/\/files$/);
  await expect(page.getByRole("link", { name: "temporary.bin", exact: true })).toBeVisible();
  expect(await exists(page, id)).toBe(true);
});

test("a new window receives an independent temporary snapshot", async ({ page, context }) => {
  await page.goto("/files");
  const id = await temporary(page);
  await open(page, id);
  const copy = await page.evaluate(async (id) => (await (await import("/src/lib/analysis/store.ts")).copy(id)).id, id);
  expect(copy).not.toBe(id);
  const other = await context.newPage();
  await open(other, copy);
  await page.getByRole("button", { name: "Close temporary.bin", exact: true }).click();
  await expect.poll(() => exists(page, id)).toBe(false);
  expect(await exists(other, copy)).toBe(true);
  await other.getByRole("button", { name: "Close temporary.bin", exact: true }).click();
  await expect.poll(() => exists(other, copy)).toBe(false);
});

for (const choice of ["Discard", "Save to Binaries"]) test(`temporary byte edits ask before close: ${choice}`, async ({ page }) => {
  await page.goto("/files");
  const id = await temporary(page);
  await open(page, id);
  await page.evaluate(async (id) => { await (await import("/src/lib/analysis/store.ts")).patch(id, 3, [{ offset: 0, before: [1], after: [7] }]); }, id);
  await page.getByRole("button", { name: "Close temporary.bin", exact: true }).click();
  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toContainText("Save changes to temporary.bin?");
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  expect(await exists(page, id)).toBe(true);
  await page.getByRole("button", { name: "Close temporary.bin", exact: true }).click();
  await dialog.getByRole("button", { name: choice, exact: true }).click();
  await expect(page).toHaveURL(/\/files$/);
  await expect.poll(() => exists(page, id)).toBe(choice !== "Discard");
});

test("saving at close commits pending hex drafts before retaining the file", async ({ page }) => {
  await page.goto("/files");
  const id = await temporary(page);
  await open(page, id);
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByRole("gridcell", { name: "Hex byte 00000000: 01", exact: true }).click();
  await page.keyboard.type("FF");
  await page.getByRole("button", { name: "Close temporary.bin", exact: true }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Save to Binaries", exact: true }).click();
  await expect(page).toHaveURL(/\/files$/);
  const saved = await page.evaluate(async (id) => {
    const file = await (await import("/src/lib/analysis/store.ts")).file(id);
    return { saved: file?.saved, byte: file && new Uint8Array(file.data)[0] };
  }, id);
  expect(saved).toEqual({ saved: true, byte: 255 });
});
