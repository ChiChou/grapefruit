import { expect } from "@playwright/test";
import { test, base, edit, text, tool, tab } from "./fixtures/workspace.ts";
import { globalNames } from "../src/lib/javascript.ts";

test.setTimeout(45_000);

test("generated code reveals the scratch pad and focuses the inserted code", async ({ page }) => {
  await page.route("**/api/d.ts/pack", (route) => route.fulfill({ json: {} }));
  await page.goto(`${base}/classes/detail?className=Fixture`);
  await page.getByRole("checkbox", { name: "Select - first", exact: true })
    .check();
  await page.getByRole("group", { name: "Selected methods" }).getByRole(
    "button",
    { name: "Generate Code", exact: true },
  ).click();
  const editor = page.getByRole("textbox", {
    name: "Code scratch pad",
    exact: true,
  });
  await expect(editor).toBeFocused();
  await editor.press("ControlOrMeta+s");
  await expect.poll(() =>
    page.evaluate(() => localStorage.getItem("igf:repl:content"))
  ).toContain("first");
  await page.getByRole("button", { name: "Collapse bottom panel", exact: true })
    .click();
  await expect(editor).toBeHidden();
  await page.getByRole("group", { name: "Selected methods" }).getByRole(
    "button",
    { name: "Generate Code", exact: true },
  ).click();
  await expect(editor).toBeFocused();
});

for (const platform of ["fruity", "droid"]) {
  test(`${platform} Monaco REPLs complete without evaluation and retain single-line history`, async ({ page, backend }, info) => {
    await page.route("**/api/d.ts/pack", (route) => route.fulfill({ json: {
      "gum.d.ts": "declare namespace Process { function enumerateModules(): { name: string }[]; }",
    } }));
    if (platform === "droid") await page.goto(base.replace("fruity", "droid"));
    await page.locator("#workspace-controls").getByRole("button", { name: "Frida Console", exact: true }).click();
    const input = page.getByRole("textbox", { name: "Frida REPL input", exact: true });
    await edit(page, input, "Process.enumerateModu");
    await input.press("Control+Space");
    await expect(page.getByRole("option", { name: /^enumerateModules,/ })).toBeVisible();
    await input.press("Tab");
    await text(input, "Process.enumerateModules");
    await edit(page, input, "JSON.str");
    await input.press("Control+Space");
    await expect(page.getByRole("option", { name: /^stringify,/ })).toBeVisible();
    await input.press("Tab");
    await text(input, "JSON.stringify");
    expect(backend.calls).not.toContain("script.complete");
    expect(backend.calls).not.toContain("script.evaluate");
    await edit(page, input, "(1 +\n 2)");
    await text(input, "(1 +  2)");
    await input.press("Shift+Enter");
    await text(input, "(1 +  2)");
    expect(backend.calls).not.toContain("script.evaluate");
    await input.press("Enter");
    await expect(page.getByRole("region", { name: /Evaluation/ }).last()).toContainText("3");
    expect(backend.requests.filter((request) => request.key === "script.evaluate")).toHaveLength(1);
    expect(backend.requests.filter((request) => request.key === "script.evaluate")[0].args[0]).toBe("(1 +  2)");
    await edit(page, input, "40 + 2");
    await input.press("ArrowUp");
    await text(input, "(1 +  2)");
    await input.press("ArrowDown");
    await text(input, "40 + 2");
    expect(await input.evaluate((element) => element.closest(".monaco-editor")!.getBoundingClientRect().height)).toBeLessThanOrEqual(32);
    await page.screenshot({ path: info.outputPath("frida-repl.png") });
    await input.press("ControlOrMeta+k");
    await expect(page.getByRole("region", { name: /Evaluation/ })).toHaveCount(0);
    expect(backend.calls.filter((key) => key === "script.clearValues")).toHaveLength(1);
    await text(input, "40 + 2");
    await expect(input).toBeFocused();
    await expect(page.getByRole("dialog")).toHaveCount(0);

    await tool(page, "React Native Runtime");
    const panel = page.getByRole("complementary", { name: "React Native Runtime", exact: true });
    await panel.getByRole("button", { name: "Console 0x1234", exact: true }).click();
    const rn = page.getByRole("textbox", { name: "React Native REPL input", exact: true });
    await edit(page, rn, "JSON.str");
    await rn.press("Control+Space");
    await expect(page.getByRole("option", { name: /^stringify,/ })).toBeVisible();
    await rn.press("Tab");
    await text(rn, "JSON.stringify");
    await expect.poll(() => backend.requests.filter((request) => request.key === "rn.inject" && request.args[2] === globalNames).length).toBe(1);
    await edit(page, rn, "FixtureNative");
    await rn.press("Control+Space");
    await expect(page.getByRole("option", { name: /^FixtureNativeBridge,/ })).toBeVisible();
    await rn.press("Tab");
    await text(rn, "FixtureNativeBridge");
    expect(backend.requests.filter((request) => request.key === "rn.inject" && request.args[2] !== globalNames)).toHaveLength(0);
    await edit(page, rn, "1 + 1");
    await rn.press("Enter");
    await expect.poll(() => backend.requests.filter((request) => request.key === "rn.inject" && request.args[2] !== globalNames).length).toBe(1);
    await edit(page, rn, "2 + 2");
    await rn.press("ArrowUp");
    await text(rn, "1 + 1");
    await rn.press("ArrowDown");
    await text(rn, "2 + 2");
    await page.screenshot({ path: info.outputPath("react-native-repl.png") });
    await rn.press("ControlOrMeta+k");
    await expect(page.getByLabel("React Native console output", { exact: true })).toBeEmpty();
    await text(rn, "2 + 2");
    expect(backend.requests.filter((request) => request.key === "rn.inject" && request.args[2] === globalNames)).toHaveLength(1);
    await expect(rn).toBeFocused();
    await expect(page.getByRole("dialog")).toHaveCount(0);
  });
}

test("scratch pad runs the active script in the Frida console", async ({ page, backend }) => {
  await page.getByRole("tab", { name: "Scratch Pad", exact: true }).click();
  const editor = page.getByRole("textbox", { name: "Code scratch pad", exact: true });
  await edit(page, editor, "1 + 1");
  const actions = page.getByRole("toolbar", { name: "Scratch Pad actions", exact: true });
  await expect(actions).toBeVisible();
  await actions.getByRole("button", { name: "Run script in Frida Console", exact: true }).click();
  await expect(tab(page, "Console")).toBeVisible();
  await expect(page.getByRole("region", { name: /Evaluation/ }).last()).toContainText("2");
  expect(backend.requests.filter((request) => request.key === "script.evaluate").at(-1)?.args).toEqual(["1 + 1", "console"]);
  await expect(page.getByText("Output", { exact: true })).toHaveCount(0);
  await edit(page, editor, "2 + 2");
  await actions.getByRole("button", { name: "Run script in Frida Console", exact: true }).click();
  await expect(page.getByRole("region", { name: /Evaluation/ }).last()).toContainText("4");
  await expect(tab(page, "Console")).toHaveCount(1);
  const input = page.getByRole("textbox", { name: "Frida REPL input", exact: true });
  await edit(page, input, "globalThis");
  await input.press("Enter");
  const global = page.getByRole("region", { name: /Evaluation/ }).last();
  await global.getByRole("button", { name: /Inspect Result/ }).click();
  await expect(global.getByRole("button", { name: "Inspect [[Prototype]]", exact: true })).toBeVisible();
  const evaluations = backend.requests.filter((request) => request.key === "script.evaluate").length;
  await page.getByRole("button", { name: "Collapse bottom panel", exact: true }).click();
  await page.locator("#workspace-controls").getByRole("button", { name: "Frida Console", exact: true }).click();
  await expect(tab(page, "Console")).toHaveCount(1);
  await expect(page.getByRole("region", { name: /Evaluation/ }).last()).toBeVisible();
  expect(backend.requests.filter((request) => request.key === "script.evaluate")).toHaveLength(evaluations);
  await expect(page.getByRole("button", { name: "Expand bottom panel", exact: true })).toBeVisible();
});

test("collapsed bottom panel keeps its tabs available and restores the selected view", async ({ page }) => {
  await page.route("**/api/d.ts/pack", (route) => route.fulfill({ json: {} }));
  await expect(
    page.getByRole("button", { name: "Expand bottom panel", exact: true }),
  ).toBeVisible();
  for (const name of ["Logs", "Hook Logs", "Agent Logs", "Scratch Pad"]) {
    const trigger = page.getByRole("tab", { name, exact: true });
    await expect(trigger).toBeVisible();
    await trigger.click();
    await expect(trigger).toHaveAttribute("aria-selected", "true");
    await page.getByRole("button", {
      name: "Collapse bottom panel",
      exact: true,
    }).click();
    await expect(trigger).toBeVisible();
    await trigger.click();
    await expect(
      page.getByRole("button", { name: "Collapse bottom panel", exact: true }),
    ).toBeVisible();
    await page.getByRole("button", {
      name: "Collapse bottom panel",
      exact: true,
    }).click();
  }
  await page.reload();
  await expect(page.getByRole("tab", { name: "Scratch Pad", exact: true }))
    .toBeVisible();
  await expect(
    page.getByRole("button", { name: "Expand bottom panel", exact: true }),
  ).toBeVisible();
});

test(
  "JSContext console expands live values lazily and evaluates getters explicitly",
  async ({ page, backend }, info) => {
    await tool(page, "JSContext");
    const context = page.getByRole("combobox", {
      name: "JavaScript context",
      exact: true,
    });
    await expect(context).toHaveValue("0x111");
    const input = page.getByRole("textbox", {
      name: "JSContext REPL input",
      exact: true,
    });
    async function run(code: string) {
      await edit(page, input, code);
      await input.press("Enter");
      await expect(
        page.getByRole("button", { name: "Clear console", exact: true }),
      ).toBeEnabled();
    }
    await run(
      "var reads = 0; var item = { count: 1, get secret() { reads++; return 42; } }; item.self = item; item",
    );
    const root = page.getByRole("button", {
      name: "Inspect Result 1",
      exact: true,
    });
    await expect(root).toContainText("Object");
    expect(backend.calls).not.toContain("jsc.properties");
    await run("item.count = 2");
    await root.click();
    await expect(
      page.getByRole("button", { name: "Inspect count", exact: true }),
    ).toContainText("2");
    const self = page.getByRole("button", {
      name: "Inspect self",
      exact: true,
    });
    await expect(self).toContainText("[Circular reference]");
    await expect(self).not.toHaveAttribute("aria-expanded");
    expect(backend.calls).not.toContain("jsc.getter");
    await run("reads");
    await expect(
      page.getByRole("button", { name: "Inspect Result 3", exact: true }),
    ).toContainText("0");
    await page.getByRole("button", {
      name: "Evaluate getter secret",
      exact: true,
    }).click();
    await expect(
      page.getByRole("button", { name: "Inspect secret", exact: true }),
    ).toContainText("42");
    expect(backend.calls.filter((key) => key === "jsc.getter")).toHaveLength(1);
    await run("reads");
    await expect(
      page.getByRole("button", { name: "Inspect Result 4", exact: true }),
    ).toContainText("1");
    await run('throw new Error("fixture failure")');
    await expect(page.getByText("Uncaught exception", { exact: true }))
      .toBeVisible();
    await page.getByRole("button", { name: "Inspect Result 5", exact: true })
      .click();
    await expect(
      page.getByRole("button", { name: "Inspect message", exact: true }),
    ).toContainText("fixture failure");
    for (const theme of ["light", "dark"]) {
      await page.evaluate((theme) => {
        document.documentElement.classList.remove("light", "dark");
        document.documentElement.classList.add(theme);
      }, theme);
      await page.setViewportSize({ width: 1024, height: 768 });
      await page.screenshot({
        path: info.outputPath(`jsc-${theme}.png`),
        animations: "disabled",
      });
    }
    await page.getByRole("button", { name: "Clear console", exact: true })
      .click();
    await expect(root).toHaveCount(0);
    expect(backend.calls).toContain("jsc.clearValues");
  },
);

test("JSContext full values preserve strings, clipboard content and keyboard navigation", async ({ page, context }) => {
  await tool(page, "JSContext");
  const input = page.getByRole("textbox", { name: "JSContext REPL input", exact: true });
  const source =
    '({ long: "α😀 long string ".repeat(500), nested: { value: 42 }, fn: function example() { return 1; } })';
  await edit(page, input, source);
  await input.press("Enter");
  const root = page.getByRole("button", {
    name: "Inspect Result 1",
    exact: true,
  });
  await expect(root).toBeVisible();
  await root.focus();
  await root.press("ArrowRight");
  await expect(root).toHaveAttribute("aria-expanded", "true");
  await root.press("ArrowRight");
  const long = page.getByRole("button", { name: "Inspect long", exact: true });
  await expect(long).toBeFocused();
  await long.press("Enter");
  const full = page.getByRole("textbox", { name: "Full value", exact: true });
  await expect(full).toHaveValue("α😀 long string ".repeat(500));
  await expect(full).toBeFocused();
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.getByRole("button", { name: "Copy full value", exact: true })
    .click();
  await expect(
    page.getByRole("status").filter({ hasText: "Copied full value" }),
  ).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
    "α😀 long string ".repeat(500),
  );
  await expect(
    page.getByRole("button", { name: "Download full value", exact: true }),
  ).toHaveCount(0);
  await full.press("Escape");
  await expect(long).toBeFocused();
  await long.press("ArrowDown");
  const nested = page.getByRole("button", {
    name: "Inspect nested",
    exact: true,
  });
  await expect(nested).toBeFocused();
  await nested.press("ArrowRight");
  await expect(nested).toHaveAttribute("aria-expanded", "true");
  await nested.press("ArrowRight");
  const child = page.getByRole("button", {
    name: "Inspect value",
    exact: true,
  });
  await expect(child).toBeFocused();
  await child.press("ArrowLeft");
  await expect(nested).toBeFocused();
  await expect(page.getByRole("button", { name: "View source fn", exact: true }))
    .toHaveCount(0);
  await input.focus();
  await input.press("ArrowUp");
  await text(input, source);
  await input.press("ArrowDown");
  await text(input, "");
});

test("JSContext binary values show their bytes", async ({ page }) => {
  await tool(page, "JSContext");
  const input = page.getByRole("textbox", { name: "JSContext REPL input", exact: true });
  await edit(page, input, "new Uint8Array([0, 1, 2, 65, 66]).buffer");
  await input.press("Enter");
  const buffer = page.getByRole("button", {
    name: "Inspect Result 1",
    exact: true,
  });
  await expect(buffer).toContainText("ArrayBuffer(5)");
  await buffer.click();
  await expect(page.getByLabel("ArrayBuffer hex view", { exact: true }))
    .toContainText("00 01 02 41 42");
});

test("JSContext completion and history stay isolated across context switches", async ({ page, backend }) => {
  await tool(page, "JSContext");
  const input = page.getByRole("textbox", { name: "JSContext REPL input", exact: true });
  const contexts = page.getByRole("combobox", { name: "JavaScript context", exact: true });
  await expect(contexts).toHaveValue("0x111");
  await page.getByRole("button", { name: "Enable Web Inspector", exact: true }).click();
  await expect(page.getByRole("button", { name: "Disable Web Inspector", exact: true })).toBeVisible();
  await expect.poll(() => backend.requests.filter((request) => request.key === "jsc.globals" && request.args[0] === "0x111").length).toBe(1);
  await edit(page, input, "FixtureContext");
  await input.press("Control+Space");
  await expect(page.getByRole("option", { name: /^FixtureContextOne,/ })).toBeVisible();
  await input.press("Escape");
  await edit(page, input, "glob");
  await input.press("Control+Space");
  await expect(page.getByRole("option", { name: /^globalThis,/ }).first()).toBeVisible();
  await input.press("Tab");
  await text(input, "globalThis");
  await input.press("Enter");
  const root = page.getByRole("button", { name: "Inspect Result 1", exact: true });
  await expect(root).toBeVisible();
  await contexts.selectOption("0x222");
  await expect(root).toHaveCount(0);
  await expect.poll(() => backend.requests.filter((request) => request.key === "jsc.globals" && request.args[0] === "0x222").length).toBe(1);
  await edit(page, input, "FixtureContext");
  await input.press("Control+Space");
  await expect(page.getByRole("option", { name: /^FixtureContextTwo,/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /^FixtureContextOne,/ })).toHaveCount(0);
  await input.press("Escape");
  await edit(page, input, "typeof item");
  await input.press("Enter");
  await expect(
    page.getByRole("button", { name: "Inspect Result 1", exact: true }),
  ).toContainText('"undefined"');
  await input.press("ControlOrMeta+k");
  await expect(page.getByRole("region", { name: /Evaluation/ })).toHaveCount(0);
  expect(backend.requests.filter((request) => request.key === "jsc.clearValues").at(-1)?.args).toEqual(["0x222"]);
  expect(backend.calls).not.toContain("jsc.complete");
  await expect(input).toBeFocused();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await input.press("ArrowUp");
  await text(input, "typeof item");
  await contexts.selectOption("0x111");
  await edit(page, input, "FixtureContext");
  await input.press("Control+Space");
  await expect(page.getByRole("option", { name: /^FixtureContextOne,/ })).toBeVisible();
  expect(backend.requests.filter((request) => request.key === "jsc.globals")).toHaveLength(2);
});
