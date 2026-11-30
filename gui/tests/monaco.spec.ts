import { expect, test } from "@playwright/test";

test("JavaScript editors isolate libraries, globals and diagnostics and release workers", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("**/monaco-fixture", (route) => route.fulfill({ contentType: "text/html", body: '<html><body><script type="module" src="/tests/fixtures/monaco.ts"></script></body></html>' }));
  await page.goto("/monaco-fixture");
  await page.waitForFunction(() => "fixture" in window);
  const original = await page.evaluate(() => (window as any).fixture.state());
  await page.evaluate(() => {
    const fixture = (window as any).fixture;
    fixture.mount("frida", { libs: { "runtime.d.ts": "declare const Process: { id: number }; declare const fixtureValue: number;" }, compilerOptions: { checkJs: true } }, "fixtureValue.toFixed();\nProcess.id;\ndocument.title;\nconst privateFridaName = 1;");
    fixture.mount("browser", { libs: { "runtime.d.ts": "declare const fixtureValue: string;" }, compilerOptions: { lib: ["esnext", "dom"], checkJs: true } }, "fixtureValue.toUpperCase();\ndocument.title;\nProcess.id;\nprivateFridaName;");
  });
  await expect.poll(() => page.evaluate(() => (window as any).fixture.markers("frida"))).toEqual([
    expect.objectContaining({ message: expect.stringContaining("Cannot find name 'document'") }),
  ]);
  await expect.poll(() => page.evaluate(() => (window as any).fixture.markers("browser"))).toEqual([
    expect.objectContaining({ message: expect.stringContaining("Cannot find name 'Process'") }),
    expect.objectContaining({ message: expect.stringContaining("Cannot find name 'privateFridaName'") }),
  ]);
  for (const [name, expected, absent] of [["frida", "toFixed", "toUpperCase"], ["browser", "toUpperCase", "toFixed"]]) {
    const input = page.getByRole("textbox", { name, exact: true });
    await input.focus();
    await input.press("ControlOrMeta+KeyA");
    await page.keyboard.insertText("fixtureValue.to");
    await input.press("Control+Space");
    await expect(page.getByRole("option", { name: new RegExp(expected) })).toBeVisible();
    await expect(page.getByRole("option", { name: new RegExp(absent) })).toHaveCount(0);
    await input.press("Escape");
  }
  for (const name of ["frida", "browser"]) {
    await page.evaluate((name) => (window as any).fixture.peek(name), name);
    await expect.poll(() => page.evaluate(() => (window as any).fixture.declarations())).toHaveLength(name === "frida" ? 1 : 2);
    await page.keyboard.press("Escape");
  }
  const declarations = await page.evaluate(() => (window as any).fixture.declarations());
  expect(declarations[0].uri).not.toBe(declarations[1].uri);
  expect(declarations[0].text).toContain("fixtureValue: number");
  expect(declarations[1].text).toContain("fixtureValue: string");
  const state = await page.evaluate(() => (window as any).fixture.state());
  expect(state.compiler).toEqual(original.compiler);
  expect(state.libs).toEqual(original.libs);
  await page.evaluate(() => { (window as any).fixture.dispose("frida"); (window as any).fixture.dispose("browser"); });
  await expect.poll(() => page.workers().length).toBe(0);
  expect(await page.evaluate(() => (window as any).fixture.declarations())).toEqual([]);
  await page.evaluate(() => (window as any).fixture.mount("fresh", { compilerOptions: { checkJs: true } }, "fixtureValue;"));
  await expect.poll(() => page.evaluate(() => (window as any).fixture.markers("fresh"))).toEqual([
    expect.objectContaining({ message: expect.stringContaining("Cannot find name 'fixtureValue'") }),
  ]);
  expect((await page.evaluate(() => (window as any).fixture.state())).languages).toBe(state.languages);
  await page.evaluate(() => (window as any).fixture.dispose("fresh"));
  await expect.poll(() => page.workers().length).toBe(0);
  expect(await page.evaluate(() => (window as any).fixture.declarations())).toEqual([]);
  expect(errors).toEqual([]);
});
