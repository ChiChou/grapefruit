import { expect } from "@playwright/test";
import { test, edit, text, tool, tab } from "./fixtures/workspace.ts";

test.setTimeout(45_000);

test("URL scheme sidebar retains drafts and history without opening documents", async ({ page, backend }, info) => {
  await tool(page, "URL Schemes");
  const panel = page.getByRole("complementary", { name: "URL Schemes", exact: true });
  const tabs = await page.locator(".dv-tab").count();
  await expect(panel.getByRole("textbox", { name: "URL", exact: true })).toHaveCount(0);
  await expect(panel.getByRole("separator")).toHaveCount(0);
  const first = page.getByRole("button", {
    name: "fixture:// Account",
    exact: true,
  });
  await first.click();
  await expect(page.locator(".dv-tab")).toHaveCount(tabs);
  await expect(panel.getByRole("button", { name: "Info.plist", exact: true })).toHaveCount(0);
  const divider = panel.getByRole("separator", { name: "Resize scheme list and editor" });
  const before = (await divider.boundingBox())!.y;
  await divider.press("ArrowUp");
  await expect.poll(async () => (await divider.boundingBox())!.y).toBeLessThan(before);
  const url = page.getByRole("textbox", { name: "URL", exact: true }).filter({
    visible: true,
  });
  await text(url, "fixture://");
  await edit(page, url, "fixture://account/42?mode=test");
  await first.focus();
  await first.press("ArrowDown");
  await expect(
    page.getByRole("button", { name: "fixture-auth:// Account", exact: true }),
  ).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator(".dv-tab")).toHaveCount(tabs);
  expect(backend.calls.filter((key) => key === "url.open")).toHaveLength(0);
  await text(url, "fixture-auth://");
  await first.click();
  await text(url, "fixture://account/42?mode=test");
  await page.getByRole("button", { name: "Send", exact: true }).click();
  await expect(page.getByText("Dispatched", { exact: true })).toBeVisible();
  expect(
    backend.requests.filter((request) => request.key === "url.open").map((request) =>
      request.args
    ),
  ).toEqual([["fixture://account/42?mode=test"]]);
  await edit(page, url, "fixture://fail");
  await page.getByRole("button", { name: "Send", exact: true }).click();
  await expect(page.getByText(/Handler unavailable/)).toBeVisible();
  await page.getByRole("button", {
    name: "fixture://account/42?mode=test",
    exact: true,
  }).click();
  await text(url, "fixture://account/42?mode=test");
  await tool(page, "Loaded Modules");
  await tool(page, "URL Schemes");
  await first.click();
  await text(url, "fixture://account/42?mode=test");
  expect(backend.calls.filter((key) => key === "info.urls")).toHaveLength(1);
  await panel.getByRole("button", { name: "Expand editor", exact: true }).click();
  await expect(page.locator(".dv-tab")).toHaveCount(tabs + 1);
  const expanded = page.getByTestId("documents").getByRole("textbox", { name: "URL", exact: true });
  await text(expanded, "fixture://account/42?mode=test");
  await edit(page, expanded, "fixture://shared-draft");
  await text(panel.getByRole("textbox", { name: "URL", exact: true }), "fixture://shared-draft");
  await tab(page, "Home").click();
  for (const width of [1440, 1024]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await panel.evaluate((element) => element.scrollWidth <= element.clientWidth)).toBe(true);
    await expect(panel.getByRole("textbox", { name: "URL", exact: true })).toBeInViewport();
  }
  await page.screenshot({ path: info.outputPath("url-sidebar.png") });
});

test(
  "URL builder completes protocols and previews JavaScript without dispatching",
  async ({ page, backend }, info) => {
    await tool(page, "URL Schemes");
    await page.getByRole("button", { name: "fixture:// Account", exact: true })
      .click();
    await page.getByRole("button", { name: "Expand editor", exact: true }).click();
    await tool(page, "Files");
    const url = page.getByRole("textbox", { name: "URL", exact: true });
    await edit(page, url, "fixture-a");
    await url.press("Control+Space");
    await page.getByRole("option", { name: /fixture-auth/ }).click();
    await text(url, "fixture-auth://");
    await page.getByRole("tab", { name: "JavaScript", exact: true }).click();
    const code = page.getByRole("textbox", {
      name: "URL JavaScript",
      exact: true,
    });
    await expect.poll(() => code.evaluate((element) => element.closest(".monaco-editor")?.querySelector(".view-lines")?.textContent?.replace(/\u00a0/g, " "))).toContain("new URLSearchParams(target.search)");
    const baseURL = page.getByRole("textbox", { name: "Base URL", exact: true });
    await baseURL.fill("fixture-auth://account?keep=a%2Bb");
    await page.getByRole("button", { name: "Generate", exact: true }).click();
    await text(page.getByRole("textbox", { name: "Generated URL", exact: true }), "fixture-auth://account?keep=a%2Bb&message=hello+world&data=%7B%22enabled%22%3Atrue%7D");
    await page.screenshot({ path: info.outputPath("url-template.png") });
    await baseURL.fill("fixture-auth://");
    await edit(
      page,
      code,
      'return scheme + "?data=" + encodeURIComponent(btoa("a+b"));',
    );
    await page.getByRole("button", { name: "Generate", exact: true }).click();
    const preview = page.getByRole("textbox", {
      name: "Generated URL",
      exact: true,
    });
    await text(preview, "fixture-auth://?data=YSti");
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await expect(preview).toBeInViewport();
      await expect(page.getByRole("button", { name: "Send", exact: true })).toBeInViewport();
      expect(await page.getByTestId("documents").evaluate((element) => element.scrollWidth <= element.clientWidth)).toBe(true);
      await page.screenshot({ path: info.outputPath(`url-builder-${width}.png`) });
    }
    await page.setViewportSize({ width: 2560, height: 1440 });
    const actions = page.getByRole("toolbar", { name: "URL actions" });
    const modes = await page.getByRole("tab", { name: "JavaScript", exact: true })
      .boundingBox();
    const send = await actions.getByRole("button", {
      name: "Send",
      exact: true,
    }).boundingBox();
    expect(send!.y).toBeGreaterThan(modes!.y + modes!.height);
    const previewBox = await preview.locator("xpath=ancestor::div[contains(@class, 'monaco-editor')][1]").boundingBox();
    expect(send!.y).toBeGreaterThanOrEqual(previewBox!.y + previewBox!.height);
    await page.screenshot({ path: info.outputPath("url-builder-desktop.png") });
    expect(backend.requests.filter((request) => request.key === "url.open"))
      .toHaveLength(0);
    await page.getByRole("button", { name: "Send", exact: true }).click();
    await expect.poll(() =>
      backend.requests.filter((request) => request.key === "url.open").map((request) =>
        request.args
      )
    ).toEqual([["fixture-auth://?data=YSti"]]);
    await edit(page, code, "return 42;");
    await expect(page.getByRole("button", { name: "Send", exact: true }))
      .toBeDisabled();
    await page.getByRole("button", { name: "Generate", exact: true }).click();
    await expect(page.getByRole("alert").filter({ hasText: "string" }))
      .toBeVisible();
    await edit(page, code, "while (true) {}");
    await page.getByRole("button", { name: "Generate", exact: true }).click();
    await expect(page.getByRole("alert").filter({ hasText: /timed out/i }))
      .toBeVisible({ timeout: 5000 });
    await expect(page.getByRole("button", { name: "Generate", exact: true }))
      .toBeEnabled();
    await expect(page.getByRole("button", { name: "Reload", exact: true }))
      .toHaveCount(0);
  },
);

test("URL sidebar evaluates one-line expressions and expands them into return statements", async ({ page, backend }, info) => {
  await tool(page, "URL Schemes");
  const panel = page.getByRole("complementary", { name: "URL Schemes", exact: true });
  await panel.getByRole("button", { name: "fixture:// Account", exact: true }).click();
  await panel.getByRole("tab", { name: "JavaScript", exact: true }).click();
  const expression = panel.getByRole("textbox", { name: "JavaScript expression", exact: true });
  await edit(page, expression, "JSON.str");
  await expression.press("Control+Space");
  await page.getByRole("option", { name: /^stringify/ }).first().click();
  await text(expression, "JSON.stringify");
  await expression.press("Enter");
  await text(expression, "JSON.stringify");
  await edit(page, expression, 'scheme +\n "account?id=" + (20 + 22)');
  await text(expression, 'scheme +  "account?id=" + (20 + 22)');
  await expect(expression.locator("xpath=ancestor::div[contains(@class, 'monaco-editor')][1]").locator(".view-line")).toHaveCount(1);
  await expression.press("ControlOrMeta+Enter");
  await expect(panel.getByRole("textbox", { name: "Generated URL", exact: true })).toHaveValue("fixture://account?id=42");
  expect(backend.calls.filter((key) => key === "url.open")).toHaveLength(0);
  await panel.getByRole("button", { name: "Expand editor", exact: true }).click();
  const doc = page.getByTestId("documents");
  const code = doc.getByRole("textbox", { name: "URL JavaScript", exact: true });
  await text(code, 'return (scheme +  "account?id=" + (20 + 22));');
  const baseURL = doc.getByRole("textbox", { name: "Base URL", exact: true });
  await baseURL.fill("fixture-auth://");
  await expect(doc.getByRole("button", { name: "Send", exact: true })).toBeDisabled();
  await doc.getByRole("button", { name: "Generate", exact: true }).click();
  await text(doc.getByRole("textbox", { name: "Generated URL", exact: true }), "fixture-auth://account?id=42");
  await expect(panel.getByRole("textbox", { name: "Generated URL", exact: true })).toHaveValue("fixture-auth://account?id=42");
  const divider = doc.getByRole("separator", { name: "Resize code and generated URL", exact: true });
  const before = (await divider.boundingBox())!.y;
  await divider.press("ArrowUp");
  await expect.poll(async () => (await divider.boundingBox())!.y).toBeLessThan(before);
  await panel.getByRole("button", { name: "Send", exact: true }).click();
  await expect.poll(() => backend.requests.filter((request) => request.key === "url.open").map((request) => request.args)).toEqual([["fixture-auth://account?id=42"]]);
  await expect(doc.getByText("Dispatched", { exact: true })).toBeVisible();
  await page.screenshot({ path: info.outputPath("url-expression-expanded.png") });
  await edit(page, expression, "42");
  await panel.getByRole("button", { name: "Generate", exact: true }).click();
  await expect(panel.getByRole("alert")).toContainText("string");
  await expect(panel.getByRole("button", { name: "Send", exact: true })).toBeDisabled();
});

test("Android schemes preserve host metadata and dispatch a VIEW intent", async ({ page, backend }) => {
  await page.goto("/workspace/droid/fixture/app/test.fixture/urls");
  await page.getByRole("button", {
    name: "https:// test.fixture.LinkActivity",
    exact: true,
  }).click();
  const url = page.getByRole("textbox", { name: "URL", exact: true });
  await text(url, "https://links.fixture.test");
  await page.getByText("Details", { exact: true }).click();
  await expect(page.getByText("android.intent.action.VIEW", { exact: true }))
    .toBeVisible();
  await edit(page, url, "https://links.fixture.test/account?id=42");
  await url.press("ControlOrMeta+Enter");
  await expect.poll(() =>
    backend.requests.filter((r) => r.key === "activities.start").map((r) => r.args)
  ).toEqual([[{
    action: "android.intent.action.VIEW",
    data: "https://links.fixture.test/account?id=42",
  }]]);
});
