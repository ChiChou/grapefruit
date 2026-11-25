import { test, expect } from "@playwright/test";
import { fileURLToPath } from "node:url";
import { elf } from "../scripts/fixtures/native";

const binary = Buffer.from(elf(62, Uint8Array.of(0xb8, 42, 0, 0, 0, 0xc3), true));

test.beforeEach(async ({ context }) => {
  await context.route("**/radare2.wasm", (route) => route.fulfill({ contentType: "application/wasm", path: fileURLToPath(new URL("../../radare2.wasm", import.meta.url)) }));
});

test("keeps the application frame mounted across target selection and file analysis", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(() => { (window as any).originalFrame = document.querySelector("header"); });
  await page.getByRole("link", { name: "Files", exact: true }).click();
  await page.locator('input[type="file"]').setInputFiles({ name: "return42.elf", mimeType: "application/octet-stream", buffer: binary });
  await expect(page).toHaveURL(/\/files\/.+/);
  await expect(page.getByText("x86", { exact: true })).toBeVisible();
  expect(await page.evaluate(() => (window as any).originalFrame === document.querySelector("header"))).toBe(true);
  await page.getByRole("button", { name: /^Functions/ }).click();
  await page.getByRole("button", { name: /entry0/ }).click();
  await expect(page.locator("pre")).toContainText("ret");
  await expect(page.locator("pre .hljs-keyword").first()).toBeVisible();
  await expect(page.locator("pre")).not.toContainText("\u001b");
  await page.getByRole("button", { name: "Decompiled", exact: true }).click();
  await expect(page.locator("pre")).toContainText(/return (42|0x2a);/);
  await expect(page.locator("pre[data-language=c] .hljs-keyword")).toContainText(["return"]);
  await page.getByRole("button", { name: "Graph", exact: true }).click();
  await expect(page.locator('svg tspan[fill="var(--r2-c35)"]').first()).toBeVisible();
  await page.getByRole("button", { name: "Decompiled", exact: true }).click();
  await page.getByRole("button", { name: "Toggle bookmark" }).click();
  await expect(page.getByRole("button", { name: "Toggle bookmark" })).toHaveAttribute("aria-pressed", "true");
  const url = page.url();
  await page.reload();
  await expect(page.getByRole("button", { name: "Toggle bookmark" })).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator("pre")).toContainText(/return (42|0x2a);/);
  const second = await page.context().newPage();
  await second.goto(url);
  await expect(second.getByRole("button", { name: "Toggle bookmark" })).toHaveAttribute("aria-pressed", "true");
  await second.getByRole("button", { name: "Toggle bookmark" }).click();
  await expect(page.getByRole("button", { name: "Toggle bookmark" })).toHaveAttribute("aria-pressed", "false");
  await second.close();
  await page.getByRole("button", { name: "Bytes", exact: true }).click();
  await expect(page.getByRole("rowheader", { name: "00000000", exact: true })).toBeVisible();
});

test("opens DEX in the same workspace and decompiles the selected method", async ({ page }) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles("scripts/fixtures/hello.dex");
  await expect(page).toHaveURL(/\/files\/.+/);
  await expect(page.getByText("dalvik", { exact: true }).first()).toBeVisible();
  await page.getByRole("textbox", { name: "Go to symbol / address" }).fill("0x22c");
  await page.getByRole("textbox", { name: "Go to symbol / address" }).press("Enter");
  await page.getByRole("button", { name: "Decompiled", exact: true }).click();
  await expect(page.locator("pre[data-language=java]")).toContainText("class Greeter");
  await expect(page.locator("pre .hljs-string").first()).toBeVisible();
  await expect(page.locator("pre")).toContainText('return "hi " + this.name;');
});

test("shows a usable error without losing navigation for malformed files", async ({ page }) => {
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "broken.hbc", mimeType: "application/octet-stream", buffer: Buffer.from([1, 2, 3]) });
  await expect(page.getByRole("alert")).toContainText("Failed to parse");
  await page.getByRole("button", { name: "Bytes", exact: true }).click();
  await expect(page.getByRole("gridcell", { name: "Hex byte 00000002: 03", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Files", exact: true })).toBeVisible();
});

test("opens Hermes through the same code and references operations", async ({ page }) => {
  const { hermes } = await import("../scripts/fixtures/hermes");
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles({ name: "return42.hbc", mimeType: "application/octet-stream", buffer: Buffer.from(hermes()) });
  await page.getByRole("button", { name: /^Functions/ }).click();
  await page.getByRole("button", { name: /main/ }).click();
  await expect(page.locator("pre")).toContainText("ret");
  await expect(page.locator("pre .hljs-keyword").first()).toBeVisible();
  await expect(page.locator("pre")).not.toContainText("\u001b");
  await page.getByRole("button", { name: "Decompiled", exact: true }).click();
  await expect(page.locator("pre[data-language=javascript]")).toContainText("42");
  await expect(page.getByText("References · 0", { exact: true })).toBeVisible();
});

test("fetches into the session, opens a saved copy separately, and refetches a new snapshot", async ({ page, context }) => {
  await context.route("**/api/download/fixture/42?*", (route) => route.fulfill({ contentType: "application/octet-stream", body: binary }));
  await page.goto("/files");
  await page.evaluate(async () => { const { mount } = await import("/tests/fixture.tsx"); mount("source"); });
  await page.getByRole("button", { name: "Open target file" }).click();
  await expect(page.getByText("x86", { exact: true })).toBeVisible();
  await expect(page.getByText("/app/return42.elf", { exact: true })).toBeVisible();
  const popupPromise = page.waitForEvent("popup");
  await page.getByRole("button", { name: "Open in new window", exact: true }).click();
  const popup = await popupPromise;
  await expect(popup).toHaveURL(/\/files\/.+/);
  const original = popup.url();
  await context.unroute("**/api/download/fixture/42?*");
  await context.route("**/api/download/fixture/42?*", (route) => route.fulfill({ status: 410 }));
  await popup.reload();
  await expect(popup.getByText("x86", { exact: true })).toBeVisible();
  await popup.getByRole("button", { name: "Fetch again" }).click();
  await expect(popup.getByText("Could not fetch return42.elf (410)")).toBeVisible();
  await expect(popup).toHaveURL(original);
  await context.unroute("**/api/download/fixture/42?*");
  await context.route("**/api/download/fixture/42?*", (route) => route.fulfill({ contentType: "application/octet-stream", body: binary }));
  await popup.getByRole("button", { name: "Fetch again" }).click();
  await expect(popup).not.toHaveURL(original);
  await expect(popup.getByText("x86", { exact: true })).toBeVisible();
  await expect(page.getByText("x86", { exact: true })).toBeVisible();
  await popup.close();
});

test("opens a Flutter snapshot with the shared functions, types, strings and bytes views", async ({ page }) => {
  test.skip(!process.env.FLUTTER_FIXTURE, "Set FLUTTER_FIXTURE to a Dart AOT sample");
  await page.goto("/files");
  await page.locator('input[type="file"]').setInputFiles(process.env.FLUTTER_FIXTURE!);
  await expect(page.getByRole("button", { name: /^Functions/ })).toBeVisible();
  await page.getByRole("button", { name: /^Functions/ }).click();
  await page.locator("button[title][aria-pressed]").first().click();
  await expect(page.locator("pre")).toContainText(/0x[\da-f]+/);
  await expect(page.getByRole("button", { name: "Decompiled", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: /^Types/ }).click();
  await page.getByRole("button", { name: /^Strings/ }).click();
  await page.getByRole("button", { name: "Bytes", exact: true }).click();
  await expect(page.getByRole("rowheader", { name: "00000000", exact: true })).toBeVisible();
});
