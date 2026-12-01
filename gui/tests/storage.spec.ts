import { expect } from "@playwright/test";
import { test, text, tool, tab } from "./fixtures/workspace.ts";

test.setTimeout(45_000);

test("KeyChain password edits survive tab closing and commit through the keychain API", async ({ page, backend }) => {
  await tool(page, "KeyChain");
  await page.getByRole("row").filter({ hasText: "Fixture secret" }).click();
  await page.getByRole("region", { name: "Keychain item", exact: true })
    .getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByRole("gridcell", {
    name: "Hex byte 00000000: 00",
    exact: true,
  }).click();
  await page.keyboard.type("42");
  await expect(page.getByRole("gridcell", { name: "Hex byte 00000000: 42", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Commit", exact: true })).toBeEnabled();
  expect(backend.calls).not.toContain("keychain.patch");
  await tab(page, "KeyChain").click({ button: "middle" });
  await expect(tab(page, "KeyChain")).toBeVisible();
  await page.getByRole("button", { name: "Commit", exact: true }).click();
  await expect(
    page.getByRole("gridcell", { name: "Hex byte 00000000: 42", exact: true }),
  ).toBeVisible();
  expect(backend.requests.find((request) => request.key === "keychain.patch")?.args)
    .toEqual(["fixture-ref", "generic", 256, [{
      offset: 0,
      before: [0],
      after: [66],
    }]]);
});

test("inline UserDefaults bytes commit through the preferences API", async ({ page, backend }) => {
  await tool(page, "UserDefaults");
  await page.getByRole("button", { name: "Bytes / BinaryPreference" }).click();
  await page.getByRole("row").filter({ has: page.getByRole("grid") }).getByRole(
    "button",
    { name: "Edit", exact: true },
  ).click();
  await page.getByRole("gridcell", {
    name: "Hex byte 00000000: 00",
    exact: true,
  }).click();
  await page.keyboard.type("AB");
  await page.getByRole("button", { name: "Commit", exact: true }).click();
  await expect(
    page.getByRole("gridcell", { name: "Hex byte 00000000: AB", exact: true }),
  ).toBeVisible();
  expect(backend.requests.find((request) => request.key === "userdefaults.patch")?.args)
    .toEqual(["BinaryPreference", 4, [{
      offset: 0,
      before: [0],
      after: [171],
    }]]);
});

test("KeyChain raw data uses the interactive hex viewer", async ({ page }) => {
  await tool(page, "KeyChain");
  await page.getByRole("row").filter({ hasText: "Fixture secret" }).click();
  const first = page.getByRole("gridcell", {
    name: "Hex byte 00000000: 00",
    exact: true,
  });
  await first.click();
  await first.press("Shift+ArrowRight");
  await expect(
    page.getByRole("gridcell", { name: "Hex byte 00000001: 01", exact: true }),
  ).toHaveAttribute("aria-selected", "true");
  const inspector = page.getByRole("complementary", {
    name: "Inspector",
    exact: true,
  });
  if (!(await inspector.isVisible())) {
    await page.getByRole("button", { name: "Inspector", exact: true }).click();
  }
  await expect(
    inspector.locator("div").filter({
      has: page.locator("dt", { hasText: /^Uint16$/ }),
    }).last(),
  ).toContainText("256");
  await page.getByRole("textbox", { name: "Offset", exact: true }).fill("0xf0");
  await page.getByRole("button", { name: "Go", exact: true }).click();
  await expect(
    page.getByRole("gridcell", { name: "Hex byte 000000F0: F0", exact: true }),
  ).toBeFocused();
  await page.getByRole("row").filter({ hasText: "Invalid secret" }).click();
  await expect(
    page.getByRole("alert").filter({ hasText: "Invalid Base64 data" }),
  ).toBeVisible();
  await expect(page.getByRole("grid")).toHaveCount(0);
});

test("UserDefaults edits numbers and strings inline without losing focus or large integers", async ({ page, backend }) => {
  await tool(page, "UserDefaults");
  const row = page.getByRole("row").filter({ hasText: "Rating" });
  await row.locator("pre").dblclick();
  const input = row.getByRole("textbox", { name: "Value / Rating" });
  await expect(input).toBeFocused();
  await input.fill("");
  await input.pressSequentially("9223372036854775807");
  await expect(input).toHaveValue("9223372036854775807");
  await expect(input).toBeFocused();
  await input.press("Enter");
  await expect(row.locator("pre")).toHaveText("9223372036854775807");
  expect(
    backend.requests.find((request) => request.key === "userdefaults.update")?.args,
  ).toEqual(["Rating", "9223372036854775807", {
    type: "number",
    readable: "100",
  }]);
  await row.locator("pre").dblclick();
  await input.fill("invalid");
  await input.press("Enter");
  await expect(row.getByRole("alert")).toContainText("finite decimal");
  await expect(input).toHaveValue("invalid");
  await input.press("Escape");
  await expect(row.locator("pre")).toHaveText("9223372036854775807");
  const greeting = page.getByRole("row").filter({ hasText: "Greeting" });
  await greeting.locator("pre").dblclick();
  const text = greeting.getByRole("textbox", { name: "Value / Greeting" });
  await text.fill("updated");
  await text.press("Enter");
  await expect(greeting.locator("pre")).toHaveText("updated");
});

test(
  "KeyChain uses a separate inspector at desktop and tablet sizes and opens dockable items",
  async ({ page }, info) => {
    await page.setViewportSize({ width: 2560, height: 1440 });
    await tool(page, "KeyChain");
    const row = page.getByRole("row").filter({ hasText: "Fixture secret" });
    await row.click();
    const list = page.getByTestId("keychain-list");
    const inspector = page.getByTestId("keychain-inspector");
    const left = (await list.boundingBox())!,
      right = (await inspector.boundingBox())!;
    expect(right.x).toBeGreaterThanOrEqual(left.x + left.width - 1);
    expect(Math.abs(right.y - left.y)).toBeLessThan(2);
    await expect(row.getByRole("grid")).toHaveCount(0);
    await page.screenshot({ path: info.outputPath("keychain-desktop.png") });
    await inspector.getByRole("button", { name: "Edit", exact: true }).click();
    await inspector.getByRole("gridcell", {
      name: "Hex byte 00000000: 00",
      exact: true,
    }).click();
    await page.keyboard.type("42");
    await page.getByRole("row").filter({ hasText: "Invalid secret" }).click();
    await expect(row).toHaveAttribute("aria-selected", "true");
    await page.getByRole("tab", { name: "Certificates", exact: true }).click();
    await expect(page.getByRole("tab", { name: "All Items", exact: true }))
      .toHaveAttribute("aria-selected", "true");
    await page.setViewportSize({ width: 1024, height: 768 });
    await expect.poll(async () =>
      Math.abs(
        (await inspector.boundingBox())!.x - (await list.boundingBox())!.x,
      )
    ).toBeLessThan(2);
    const top = (await list.boundingBox())!,
      bottom = (await inspector.boundingBox())!;
    expect(bottom.y).toBeGreaterThanOrEqual(top.y + top.height - 1);
    await expect(inspector.getByRole("button", { name: "Commit", exact: true }))
      .toBeEnabled();
    await expect(
      inspector.getByRole("gridcell", {
        name: "Hex byte 00000000: 42",
        exact: true,
      }),
    ).toBeVisible();
    await inspector.getByRole("button", { name: "Cancel", exact: true })
      .click();
    await page.screenshot({ path: info.outputPath("keychain-ipad.png") });
    await row.dblclick();
    await expect(tab(page, "Fixture secret")).toBeVisible();
    const saved = await page.evaluate(() =>
      Object.values(localStorage).filter((value) =>
        value.includes('"keychainItem"')
      )
    );
    expect(saved.join("")).not.toContain('"raw"');
    expect(saved.join("")).toContain('"reference":"fixture-ref"');
    await page.reload();
    await expect(tab(page, "Fixture secret")).toBeVisible();
    await expect(
      page.getByRole("gridcell", {
        name: "Hex byte 00000000: 00",
        exact: true,
      }),
    ).toBeVisible();
    await tab(page, "KeyChain").click();
    await page.getByRole("tab", { name: "Certificates", exact: true }).click();
    await page.getByRole("row").filter({ hasText: "Fixture certificate" })
      .click();
    await expect(inspector.getByRole("button", { name: "Edit", exact: true }))
      .toHaveCount(0);
    await inspector.getByRole("tab", { name: "Attributes", exact: true })
      .click();
    await expect(inspector.getByText("Certificate", { exact: true }).last())
      .toBeVisible();
  },
);

for (
  const [toolName, column, storage] of [[
    "UserDefaults",
    "Key",
    "user-defaults",
  ], ["Binary Cookies", "Name", "binary-cookies"]]
) {
  test(`${toolName} restores resized columns after reload`, async ({ page }) => {
    await tool(page, toolName);
    const header = page.getByRole("columnheader", {
      name: column,
      exact: true,
    });
    const initial = await header.evaluate((element) =>
      parseFloat((element as HTMLElement).style.width)
    );
    const grip = await header.locator(".cursor-col-resize").boundingBox();
    expect(grip).not.toBeNull();
    await page.mouse.move(
      grip!.x + grip!.width / 2,
      grip!.y + grip!.height / 2,
    );
    await page.mouse.down();
    await page.mouse.move(grip!.x + 90, grip!.y + grip!.height / 2, {
      steps: 5,
    });
    await page.mouse.up();
    const resized = await header.evaluate((element) =>
      parseFloat((element as HTMLElement).style.width)
    );
    expect(resized).toBeGreaterThan(initial + 60);
    await expect.poll(() =>
      page.evaluate(
        (key) => localStorage.getItem(`igf:columns:v1:${key}`),
        storage,
      )
    ).not.toBeNull();
    await page.reload();
    await expect(header).toHaveCSS("width", `${resized}px`);
  });
}
