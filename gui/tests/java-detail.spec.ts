import { expect } from "@playwright/test";
import { test, base, tab } from "./fixtures/workspace.ts";

test("Java details filter signatures, preserve overload selection and load metadata on demand", async ({ page, backend }, info) => {
  backend.javaDetail = {
    superClass: "android.app.Activity", interfaces: ["java.lang.Runnable"],
    methods: [
      { name: "open", returnType: "void", argumentTypes: ["java.lang.String"], isStatic: false },
      { name: "open", returnType: "boolean", argumentTypes: ["int"], isStatic: true },
      { name: "close", returnType: "void", argumentTypes: [], isStatic: false },
    ],
    fields: [{ name: "title", type: "java.lang.String", isStatic: false }, { name: "COUNT", type: "int", isStatic: true }],
  };
  backend.javaConstants = {
    staticConstants: [{ name: "VERSION", type: "java.lang.String", value: "1.2.3" }],
    innerClasses: ["com.example.Main$Listener"],
    annotations: [{ method: "open", annotations: ["@androidx.annotation.Nullable"] }],
  };
  await page.goto(base.replace("fruity", "droid") + "/classes/java?className=com.example.Main");
  const detail = page.getByRole("region", { name: "Java class com.example.Main", exact: true });
  await expect(detail.getByRole("button", { name: "android.app.Activity", exact: true })).toBeVisible();
  expect(backend.calls.includes("classes.constants")).toBe(false);
  const search = detail.getByRole("textbox", { name: "Filter class members" });
  await search.fill("java.lang.String");
  await expect(detail.getByRole("checkbox", { name: "Select void open(java.lang.String)", exact: true })).toBeVisible();
  await expect(detail.getByRole("checkbox", { name: "Select static boolean open(int)", exact: true })).toHaveCount(0);
  await detail.getByRole("checkbox", { name: "Select visible methods", exact: true }).click();
  await search.fill("");
  await expect(detail.getByRole("checkbox", { name: "Select visible methods", exact: true })).toHaveAttribute("aria-checked", "mixed");
  await detail.getByRole("checkbox", { name: "Select static boolean open(int)", exact: true }).click();
  await detail.getByRole("button", { name: "Generate hooks (2)", exact: true }).click();
  await expect(page.getByRole("tab", { name: "Scratch Pad", exact: true })).toHaveAttribute("aria-selected", "true");
  await page.getByRole("button", { name: "Save script", exact: true }).click();
  const script = await page.evaluate(() => localStorage.getItem("igf:repl:content"));
  expect(script).toContain('overload("int")');
  expect(script).toContain('overload("java.lang.String")');
  expect(backend.calls.includes("script.evaluate")).toBe(false);
  await detail.getByRole("button", { name: /^Fields/ }).click();
  await search.fill("java.lang.String");
  await expect(detail.getByText("title", { exact: true })).toBeVisible();
  await expect(detail.getByText("COUNT", { exact: true })).toHaveCount(0);
  await detail.getByRole("button", { name: "Metadata", exact: true }).click();
  await expect(detail.getByText("1.2.3", { exact: true })).toBeVisible();
  await expect(detail.getByText("@androidx.annotation.Nullable", { exact: true })).toBeVisible();
  await detail.getByRole("button", { name: "com.example.Main$Listener", exact: true }).click();
  await expect(tab(page, "com.example.Main$Listener")).toBeVisible();
  await page.getByRole("button", { name: "Previous class", exact: true }).click();
  await detail.getByRole("button", { name: /^Methods/ }).click();
  await expect(detail.getByRole("button", { name: "Generate hooks (2)", exact: true })).toBeVisible();
  await detail.getByRole("button", { name: "java.lang.Runnable", exact: true }).click();
  await expect(tab(page, "java.lang.Runnable")).toBeVisible();
  await page.getByRole("button", { name: "Previous class", exact: true }).click();
  await page.screenshot({ path: info.outputPath("java-class-detail.png") });
});

test("large Java classes virtualize members and find offscreen overloads", async ({ page, backend }) => {
  backend.javaDetail = { methods: Array.from({ length: 10_000 }, (_, i) => ({ name: `method${i}`, returnType: "void", argumentTypes: ["int"], isStatic: false })) };
  await page.goto(base.replace("fruity", "droid") + "/classes/java?className=com.example.Large");
  const detail = page.getByRole("region", { name: "Java class com.example.Large", exact: true });
  await expect(detail.getByRole("checkbox", { name: "Select void method0(int)", exact: true })).toBeVisible();
  expect(await detail.locator("[data-nav-index]").count()).toBeLessThan(100);
  await detail.locator("[data-nav-index]").first().focus();
  await page.keyboard.press("End");
  await expect(detail.locator('[data-nav-index="9999"]')).toBeFocused();
  await detail.getByRole("textbox", { name: "Filter class members" }).fill("method9999");
  await expect(detail.getByRole("checkbox", { name: "Select void method9999(int)", exact: true })).toBeVisible();
  await detail.getByRole("textbox", { name: "Filter class members" }).fill("no-such-method");
  await expect(detail.getByRole("status")).toContainText("No results");
});
