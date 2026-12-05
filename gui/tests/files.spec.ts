import { readFileSync } from "node:fs";
import { expect, type Page } from "@playwright/test";
import { test, base, tool, tab, files } from "./fixtures/workspace.ts";

test.setTimeout(45_000);

test("Finder keeps its logical root when Android resolves a directory alias", async ({ page, backend }) => {
  backend.canonicalHome = "/data/data/test.fixture";
  await page.goto(base.replace("fruity", "droid"));
  await files(page);
  const finder = page.locator("[data-finder]");
  await finder.getByRole("table").getByRole("button", { name: "Documents", exact: true }).click();
  await expect.poll(() => backend.requests.some((request) => request.key === "fs.ls" && request.args[0] === "/home/Documents")).toBe(true);
  await finder.getByRole("table").getByRole("button", { name: "Documents", exact: true }).click();
  await expect.poll(() => backend.requests.some((request) => request.key === "fs.ls" && request.args[0] === "/home/Documents/Documents")).toBe(true);
  await expect(page.getByText("Path is outside the current Finder root", { exact: false })).toHaveCount(0);
});

test("Android classes have no hierarchy action or deep-linked hierarchy view", async ({ page, backend }) => {
  await page.goto(base.replace("fruity", "droid") + "/classes/hierarchy");
  await tool(page, "Java Classes");
  await expect(page.getByRole("button", { name: "Hierarchy", exact: true })).toHaveCount(0);
  await expect(tab(page, "Class hierarchy")).toHaveCount(0);
  expect(backend.calls.some((key) => key.startsWith("hierarchy."))).toBe(false);
});

test("app resources discover, filter and open supported viewers without scanning on search", async ({ page, backend }, info) => {
  backend.resources = { items: [
    { path: "/app/Metadata.appintents/extract.actionsdata", relative: "Metadata.appintents/extract.actionsdata", kind: "intents", viewer: "text", origin: "Bundle", size: 1024, modified: 1796000000000 },
    { path: "/app/Frameworks/SDK.framework/PrivacyInfo.xcprivacy", relative: "Frameworks/SDK.framework/PrivacyInfo.xcprivacy", kind: "privacy", viewer: "xcprivacy", origin: "Bundle", size: 500, modified: 1796000000000 },
    { path: "/home/Library/SplashBoard/Snapshots/sceneID:fixture/downscaled/scene@3x.ktx", relative: "Library/SplashBoard/Snapshots/sceneID:fixture/downscaled/scene@3x.ktx", kind: "snapshots", viewer: "ktx", origin: "Data", size: 800, modified: 1796000000000 },
    { path: "/app/Settings.bundle/Root.plist", relative: "Settings.bundle/Root.plist", kind: "settings", viewer: "plist", origin: "Bundle", size: 200, modified: 1796000000000 },
  ], issues: [], truncated: false };
  const le = (value: number) => { const data = Buffer.alloc(4); data.writeUInt32LE(value); return data; };
  const head = Buffer.concat([0, 0, 0, 0, 0x93b0, 0, 4, 4, 0, 0, 1, 0, 0].map(le));
  const block = Buffer.from([0xfc, 0x0d, 0, 0, 0, 0, 0, 0, 0, 10, 0, 20, 0, 30, 0, 255]);
  const texture = Buffer.concat([Buffer.from([0x41, 0x41, 0x50, 0x4c, 0x0d, 0x0a, 0x1a, 0x0a]), le(head.length), Buffer.from("HEAD"), head, le(block.length + 4), Buffer.from("astc"), le(block.length), block]);
  await page.route("**/api/download/**", (route) => new URL(route.request().url()).searchParams.get("path")?.endsWith(".ktx") ? route.fulfill({ body: texture }) : route.fallback());
  await tool(page, "App Resources");
  const list = page.getByRole("table", { name: "Discovered app resources" });
  await expect(list.getByRole("row")).toHaveCount(5);
  await page.screenshot({ path: info.outputPath("app-resources.png") });
  await page.getByLabel("Resource category").selectOption("privacy");
  await expect(list.getByRole("row")).toHaveCount(2);
  await list.getByRole("button", { name: "PrivacyInfo.xcprivacy", exact: true }).click();
  await expect(tab(page, "PrivacyInfo.xcprivacy")).toBeVisible();
  expect(backend.requests.some((request) => request.key === "fs.plist" && request.args[0] === backend.resources!.items[1].path)).toBe(true);
  await tab(page, "App Resources").click();
  await page.getByLabel("Resource category").selectOption("all");
  await page.getByLabel("Search app resources").fill("metadata.appintents");
  await expect(list.getByRole("row")).toHaveCount(2);
  await list.getByRole("button", { name: "extract.actionsdata", exact: true }).click();
  await expect(tab(page, "extract.actionsdata")).toBeVisible();
  await expect(page.getByTestId("documents").locator(".view-lines")).toContainText("SearchIntent");
  await tab(page, "App Resources").click();
  await page.getByLabel("Search app resources").fill("");
  await page.getByLabel("Resource category").selectOption("snapshots");
  await list.getByRole("button", { name: "scene@3x.ktx", exact: true }).click();
  await expect(page.getByRole("img", { name: "scene@3x.ktx, decoded AAPL texture" })).toBeVisible();
  await tab(page, "App Resources").click();
  await list.getByRole("button", { name: /^Show .* in Files$/ }).click();
  await expect(tab(page, "Browser")).toBeVisible();
  await expect.poll(() => backend.requests.some((request) => request.key === "fs.ls" && request.args[0] === "/home/Library/SplashBoard/Snapshots/sceneID:fixture/downscaled")).toBe(true);
  await tab(page, "App Resources").click();
  expect(backend.calls.filter((key) => key === "resources.list")).toHaveLength(1);
  backend.resources = { items: [], truncated: true, issues: [{ path: "/app/Secret.bundle", message: "Permission denied" }] };
  await page.getByRole("button", { name: "Refresh app resources" }).click();
  await expect(page.getByText("Discovery limit reached.", { exact: false })).toBeVisible();
  await page.getByText("Some locations could not be read", { exact: true }).click();
  await expect(page.getByText("/app/Secret.bundle: Permission denied", { exact: true })).toBeVisible();
  await expect(list.getByRole("row")).toHaveCount(1);
  expect(backend.calls.filter((key) => key === "resources.list")).toHaveLength(2);
});

test("file tree opens a pinned Browser and previews share the document stage", async ({ page }) => {
  await files(page);
  const browser = tab(page, "Browser");
  await expect(browser.locator(".dv-default-tab-action")).toHaveCount(0);
  const row = page.getByRole("row").filter({
    has: page.getByRole("button", { name: "Music.plist", exact: true }),
  });
  await row.focus();
  await row.press("Space");
  await expect(row.getByRole("checkbox")).toBeChecked();
  await row.press("Enter");
  await expect(tab(page, "Music.plist")).toBeVisible();
  await page.keyboard.press("ControlOrMeta+Alt+KeyW");
  await expect(tab(page, "Music.plist")).toHaveCount(0);
  await browser.click({ button: "middle" });
  await expect(browser).toBeVisible();
  await page.keyboard.press("ControlOrMeta+Alt+KeyW");
  await expect(browser).toBeVisible();
  const home = page.getByRole("tab", { name: "Home", exact: true });
  const bundle = page.getByRole("tab", { name: "Bundle", exact: true });
  const a = (await home.boundingBox())!, b = (await bundle.boundingBox())!;
  const heading = (await page.getByRole("heading", { name: "Files", exact: true }).boundingBox())!;
  expect(Math.abs(a.y - b.y)).toBeLessThan(2);
  expect(heading.x + heading.width).toBeLessThanOrEqual(a.x);
  expect(Math.abs(heading.y + heading.height / 2 - a.y - a.height / 2)).toBeLessThan(2);
});

test("session hex reads bounded HTTP ranges at large offsets", async ({ page, backend }) => {
  const size = 2 ** 31 + 3;
  const ranges: string[] = [];
  await page.route("**/api/download/**", async (route) => {
    const value = route.request().headers().range;
    ranges.push(value);
    const [, first, last] = /^bytes=(\d+)-(\d+)$/.exec(value)!;
    const start = Number(first), end = Number(last);
    expect(end - start + 1).toBeLessThanOrEqual(65536);
    const bytes = Buffer.from(
      Array.from({ length: end - start + 1 }, (_, i) => (start + i) % 256),
    );
    for (
      const request of backend.requests.filter((request) => request.key === "fs.patch")
    ) {
      for (
        const patch of request.args[2] as { offset: number; after: number[] }[]
      ) {
        patch.after.forEach((byte, index) => {
          if (patch.offset + index >= start && patch.offset + index <= end) {
            bytes[patch.offset + index - start] = byte;
          }
        });
      }
    }
    await route.fulfill({
      status: 206,
      headers: { "Content-Range": `bytes ${start}-${end}/${size}` },
      body: bytes,
    });
  });
  await files(page);
  const file = page.getByRole("row").filter({
    has: page.getByRole("button", { name: "Music.plist", exact: true }),
  });
  await file.getByRole("button", { name: "Actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Open as Hex", exact: true }).click();
  await expect(
    page.getByRole("gridcell", { name: "Hex byte 00000000: 00", exact: true }),
  ).toBeVisible();
  await page.getByRole("textbox", { name: "Offset", exact: true }).fill(
    "0x80000000",
  );
  await page.getByRole("button", { name: "Go", exact: true }).click();
  await expect(
    page.getByRole("gridcell", { name: "Hex byte 80000000: 00", exact: true }),
  ).toBeVisible();
  expect(ranges).toContain("bytes=2147483648-2147483650");
  expect(backend.calls).not.toContain("fs.read");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByRole("gridcell", {
    name: "Hex byte 80000000: 00",
    exact: true,
  }).click();
  await page.keyboard.press("F");
  await expect(page.getByRole("gridcell", { name: "Hex byte 80000000: F0", exact: true })).toBeVisible();
  await page.keyboard.press("F");
  await expect(page.getByRole("gridcell", { name: "Hex byte 80000000: FF", exact: true })).toBeVisible();
  expect(backend.calls).not.toContain("fs.patch");
  await page.getByRole("button", { name: "Commit", exact: true }).click();
  expect(backend.requests.find((request) => request.key === "fs.patch")?.args).toEqual([
    "/home/Music.plist",
    size,
    [{ offset: 2147483648, before: [0], after: [255] }],
  ]);
  await page.getByRole("textbox", { name: "Offset", exact: true }).fill(
    "0x80000000",
  );
  await page.getByRole("button", { name: "Go", exact: true }).click();
  await expect(
    page.getByRole("gridcell", { name: "Hex byte 80000000: FF", exact: true }),
  ).toBeVisible();
});

test("Home stays pinned and its directory links reveal folders in the pinned Browser", async ({ page }) => {
  await expect(page.getByRole("region", { name: "App summary" })).toContainText(
    "Fixture",
  );
  await page.getByRole("button", { name: "Languages / 3", exact: true })
    .click();
  await expect(page.getByRole("dialog")).toContainText("Italian");
  await page.keyboard.press("Escape");
  await expect(page.getByText("Bundle container", { exact: true })).toHaveCount(
    0,
  );
  await expect(page.getByRole("region", { name: "App details", exact: true }))
    .toBeVisible();
  await expect(page.getByRole("button", { name: "/home/tmp", exact: true }))
    .toBeVisible();
  await expect(
    page.getByRole("button", { name: "Copy Executable", exact: true }),
  ).toBeVisible();
  const home = tab(page, "Home");
  await expect(home.locator(".dv-default-tab-action")).toHaveCount(0);
  await home.click({ button: "middle" });
  await expect(home).toBeVisible();
  await home.click();
  await page.keyboard.press("ControlOrMeta+Alt+KeyW");
  await expect(home).toBeVisible();
  for (const path of ["/home", "/app"]) {
    await home.click();
    await page.getByRole("region", { name: "Directories", exact: true })
      .getByRole("button", { name: path, exact: true }).click();
    await expect(tab(page, "Browser")).toBeVisible();
    await expect(
      page.getByRole("complementary", { name: "Files", exact: true }),
    ).toBeVisible();
    await expect(page.getByTestId("browser-directory")).toHaveText(path);
    await expect(home).toBeVisible();
  }
  await page.reload();
  await expect(home).toBeVisible();
  await expect(home.locator(".dv-default-tab-action")).toHaveCount(0);
  await expect(tab(page, "Browser")).toBeVisible();
});

test("folder trees include hidden folders independently of the file list", async ({ page }) => {
  await files(page);
  const tree = page.getByRole("complementary", { name: "Files", exact: true });
  await expect(tree.getByRole("checkbox")).toHaveCount(0);
  const root = tree.getByRole("treeitem", { name: "~", exact: true });
  if (await root.getAttribute("aria-expanded") !== "true") await root.click();
  await expect(tree.getByRole("treeitem", { name: ".cache", exact: true }))
    .toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: ".secret" }))
    .toHaveCount(0);
  await page.getByRole("checkbox", { name: "Hidden Files", exact: true })
    .check();
  await expect(page.getByRole("row").filter({ hasText: ".secret" }))
    .toBeVisible();
});

test(
  "plist documents filter nested values and retain tree context across text view",
  async ({ page }, info) => {
    await tool(page, "Info.plist");
    const content = page.getByTestId("documents");
    const tree = content.getByRole("tree");
    await expect(
      tree.getByRole("treeitem", { name: "UILaunchScreen: {}", exact: true }),
    ).toBeVisible();
    const filter = content.getByRole("textbox", {
      name: "Filter keys or values",
      exact: true,
    });
    await filter.fill("needle");
    await expect(
      tree.getByRole("treeitem", { name: '[1]: "needle"', exact: true }),
    ).toBeVisible();
    await expect(tree.getByRole("treeitem", { name: /Nested:/ })).toBeVisible();
    await expect(tree.getByRole("treeitem", { name: /UIFileSharingEnabled:/ }))
      .toHaveCount(0);
    await content.getByRole("tab", { name: "Text", exact: true }).click();
    await expect(
      content.getByRole("textbox", { name: "Info.plist", exact: true }),
    ).toBeVisible();
    await content.getByRole("tab", { name: "Tree", exact: true }).click();
    await expect(filter).toHaveValue("needle");
    await filter.press("Escape");
    const nested = tree.getByRole("treeitem", { name: /Nested:/ });
    await expect(filter).toHaveValue("");
    await expect(nested).toHaveAttribute("aria-expanded", "false");
    await nested.focus();
    await expect(nested).toBeFocused();
    await nested.press("ArrowRight");
    await expect(nested).toHaveAttribute("aria-expanded", "true");
    await expect(
      tree.getByRole("treeitem", { name: "enabled: false", exact: true }),
    ).toBeVisible();
    await expect(tree.getByRole("treeitem", { name: "count: 0", exact: true }))
      .toBeVisible();
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      expect(await tree.evaluate((el) => el.scrollWidth <= el.clientWidth))
        .toBe(true);
      await page.screenshot({ path: info.outputPath(`plist-${width}.png`) });
    }
    await tool(page, "Entitlements");
    await expect(
      content.getByRole("treeitem", {
        name: "get-task-allow: false",
        exact: true,
      }),
    ).toBeVisible();
    await content.getByRole("textbox", {
      name: "Filter keys or values",
      exact: true,
    }).fill("group.shared");
    await expect(
      content.getByRole("treeitem", {
        name: '[1]: "group.shared"',
        exact: true,
      }),
    ).toBeVisible();
  },
);

test("Android resources only reserve panes for selected categories and entries", async ({ page }) => {
  await page.goto("/workspace/droid/fixture/app/test.fixture/resources");
  const documents = page.getByTestId("documents");
  await expect(documents.getByRole("button", { name: "string 1", exact: true }))
    .toBeVisible();
  await expect(documents.getByRole("separator")).toHaveCount(0);
  await documents.getByRole("button", { name: "string 1", exact: true })
    .click();
  await expect(documents.getByText("Fixture resource", { exact: true }))
    .toBeVisible();
  await expect(documents.getByRole("separator")).toHaveCount(2);
  await documents.getByRole("button", { name: "empty 0", exact: true }).click();
  await expect(documents.getByRole("separator")).toHaveCount(1);
  await expect(documents.getByText("No resources", { exact: true }))
    .toBeVisible();
});

async function archive(page: Page) {
  await files(page);
  const row = page.getByRole("row").filter({ hasText: "Music.plist" });
  await row.getByTitle("Actions", { exact: true }).click();
  await page.getByRole("menuitem", { name: "Inspect Keyed Archive", exact: true })
    .click();
  const documents = page.getByTestId("documents");
  await expect(documents.getByRole("tab", { name: "Archive", exact: true }))
    .toBeVisible();
  const detail = documents.getByRole("region", {
    name: "Archive object",
    exact: true,
  });
  await expect(
    detail.getByRole("heading", { name: "#1 / NSDictionary", exact: true }),
  ).toBeVisible();
  await expect(
    documents.getByRole("complementary", { name: "Archive objects" }),
  ).toHaveCount(0);
  return { documents, detail };
}

test("archive graph controls preserve selection, metadata visibility and focus history", async ({ page }) => {
  const { documents, detail } = await archive(page);
  await expect(
    detail.getByRole("button", { name: "Graph view", exact: true }),
  ).toHaveAttribute("aria-pressed", "true");
  const graph = detail.getByRole("group", {
    name: "Object references",
    exact: true,
  });
  await graph.getByRole("button", {
    name: "Graph object #4 NSDate",
    exact: true,
  }).click();
  await expect(
    detail.getByRole("region", { name: "Object properties", exact: true }),
  ).toContainText("2001-01-01T00:00:00.000Z");
  await detail.getByRole("button", { name: "Previous object", exact: true })
    .click();
  await detail.getByRole("button", {
    name: "Archive graph actual size",
    exact: true,
  }).click();
  await expect(
    detail.getByRole("button", {
      name: "Archive graph actual size",
      exact: true,
    }),
  ).toHaveText("100%");
  await detail.getByRole("button", {
    name: "Zoom in archive graph",
    exact: true,
  }).click();
  await expect(
    detail.getByRole("button", {
      name: "Archive graph actual size",
      exact: true,
    }),
  ).toHaveText("125%");
  await detail.getByRole("button", { name: "Fit archive graph", exact: true })
    .click();
  await detail.getByRole("checkbox", { name: "Class metadata", exact: true })
    .check();
  await expect(graph.locator('[data-archive-node="5"]')).toHaveCount(1);
  await detail.getByRole("checkbox", { name: "Class metadata", exact: true })
    .uncheck();
  await expect(graph.locator('[data-archive-node="5"]')).toHaveCount(0);
  const beforeFocus = await graph.locator("[data-graph-viewport]")
    .getAttribute("transform");
  const beforeNodes = await graph.locator("[data-archive-node]").count();
  await detail.getByRole("button", {
    name: "Focus graph on selected object",
    exact: true,
  }).click();
  await detail.getByRole("button", { name: "Undo graph focus", exact: true })
    .click();
  await expect(graph.locator("[data-archive-node]")).toHaveCount(beforeNodes);
  await expect(graph.locator("[data-graph-viewport]")).toHaveAttribute(
    "transform",
    beforeFocus!,
  );
  await detail.getByRole("button", { name: "Object list", exact: true })
    .click();
  await expect(
    documents.getByRole("button", {
      name: "Object #1 NSDictionary",
      exact: true,
    }),
  ).toBeVisible();
  await detail.getByRole("button", { name: "Object list", exact: true })
    .click();
  await expect(
    documents.getByRole("complementary", { name: "Archive objects" }),
  ).toHaveCount(0);

});

test(
  "container plist documents reuse the viewer and navigate keyed archive references",
  async ({ page }, info) => {
    const { documents, detail } = await archive(page);
    await expect(
      detail.getByRole("region", { name: "Decoded contents", exact: true }),
    ).toContainText("created");
    await detail.getByRole("button", { name: "Open object #4", exact: true })
      .first().click();
    await expect(detail).toContainText("2001-01-01T00:00:00.000Z");
    await detail.getByRole("button", { name: "Previous object", exact: true })
      .click();
    await expect(
      detail.getByRole("heading", { name: "#1 / NSDictionary", exact: true }),
    ).toBeVisible();
    await detail.getByRole("button", { name: "Open object #1", exact: true })
      .first().click();
    await expect(
      detail.getByRole("heading", { name: "#1 / NSDictionary", exact: true }),
    ).toBeVisible();
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      expect(await detail.evaluate((el) => el.scrollWidth <= el.clientWidth))
        .toBe(true);
      await page.screenshot({ path: info.outputPath(`archive-${width}.png`) });
    }
    await documents.getByRole("tab", { name: "Tree", exact: true }).click();
    await expect(
      documents.getByRole("textbox", {
        name: "Filter keys or values",
        exact: true,
      }),
    ).toBeVisible();
    await documents.getByRole("tab", { name: "Text", exact: true }).click();
    await expect(
      documents.getByRole("textbox", { name: "Music.plist", exact: true }),
    ).toBeVisible();
    await documents.getByRole("tab", { name: "Archive", exact: true }).click();
    await expect(
      detail.getByRole("heading", { name: "#1 / NSDictionary", exact: true }),
    ).toBeVisible();
  },
);

test("archive graph limits retain the canvas and neighborhood focus can be undone", async ({ page, backend }) => {
  const uid = (id: number) =>
    `<dict><key>CF$UID</key><integer>${id}</integer></dict>`;
  backend.archiveXml =
    `<plist><dict><key>$archiver</key><string>NSKeyedArchiver</string><key>$version</key><integer>100000</integer><key>$top</key><dict><key>root</key>${
      uid(1)
    }</dict><key>$objects</key><array><string>$null</string><dict><key>refs</key><array>${
      Array.from({ length: 500 }, (_, i) => uid(i + 2)).join("")
    }</array></dict>${
      Array.from({ length: 500 }, (_, i) => `<string>item ${i}</string>`).join(
        "",
      )
    }</array></dict></plist>`;
  await files(page);
  await page.getByRole("row").filter({ hasText: "Music.plist" }).getByRole(
    "button",
    { name: "Music.plist", exact: true },
  ).click();
  const detail = page.getByRole("region", {
    name: "Archive object",
    exact: true,
  });
  const canvas = detail.getByRole("group", {
    name: "Object references",
    exact: true,
  });
  const expand = detail.getByRole("button", {
    name: "Expand selected object references",
    exact: true,
  });
  await expect(canvas.locator("[data-archive-node]")).toHaveCount(21);
  await detail.getByRole("button", {
    name: "Archive graph actual size",
    exact: true,
  }).click();
  for (let count = 21; count < 400; count = Math.min(count + 20, 400)) {
    await expand.click();
    await expect(canvas.locator("[data-archive-node]")).toHaveCount(
      Math.min(count + 20, 400),
    );
    await expect(
      detail.getByRole("button", {
        name: "Archive graph actual size",
        exact: true,
      }),
    ).toHaveText("100%");
  }
  await expect(expand).toBeDisabled();
  const center = () =>
    canvas.evaluate((svg) => {
      const matrix =
        svg.querySelector<SVGGElement>("[data-graph-viewport]")!.transform
          .baseVal.consolidate()!.matrix;
      const rect = svg.getBoundingClientRect();
      return [
        (rect.width / 2 - matrix.e) / matrix.a,
        (rect.height / 2 - matrix.f) / matrix.d,
      ];
    });
  const before = await center();
  await detail.getByRole("button", { name: "Object list", exact: true })
    .click();
  await page.getByRole("textbox", {
    name: "Search archive objects",
    exact: true,
  }).fill("item 498");
  await page.getByRole("button", { name: "Object #500 string", exact: true })
    .click();
  await expect(detail).toContainText(
    "Selected object #500 is outside this canvas.",
  );
  await expect(canvas.locator("[data-archive-node]")).toHaveCount(400);
  await detail.getByRole("button", { name: "Object list", exact: true })
    .click();
  await expect.poll(async () =>
    (await center()).map((value, i) => Math.abs(value - before[i]) < 1)
  ).toEqual([true, true]);
  const focused = await center();
  await detail.getByRole("button", {
    name: "Focus graph on selected object",
    exact: true,
  }).click();
  await expect(canvas.locator('[data-archive-node="500"]')).toHaveCount(1);
  await detail.getByRole("button", { name: "Undo graph focus", exact: true })
    .click();
  await expect(canvas.locator("[data-archive-node]")).toHaveCount(400);
  await expect.poll(async () =>
    (await center()).map((value, i) => Math.abs(value - focused[i]) < 1)
  ).toEqual([true, true]);
});

test("plist XML inspection preserves wide integers and rejects excessive or ambiguous inputs", async ({ page }) => {
  const result = await page.evaluate(async () => {
    const { parse } = await import("/src/lib/plist.ts");
    const errors: string[] = [];
    for (
      const xml of [
        '<!DOCTYPE plist [<!ENTITY x "text">]><plist><string>&x;</string></plist>',
        "<plist><dict><key>a</key><true/><key>a</key><false/></dict></plist>",
        "<plist>" + "<array>".repeat(66) + "<true/>" + "</array>".repeat(66) +
        "</plist>",
        "<plist><string>" + "x".repeat(4 * 1024 * 1024) + "</string></plist>",
        "<plist><data>!!!</data></plist>",
      ]
    ) {
      try {
        parse(xml);
      } catch (error) {
        errors.push(String(error));
      }
    }
    return {
      wide: parse("<plist><integer>18446744073709551615</integer></plist>"),
      prototype: Object.keys(
        parse(
          "<plist><dict><key>__proto__</key><string>safe</string></dict></plist>",
        ),
      ),
      errors,
    };
  });
  expect(result.wide).toEqual({ $integer: "18446744073709551615" });
  expect(result.prototype).toEqual(["__proto__"]);
  expect(result.errors).toHaveLength(5);
});

test("Core Data model diagrams expose semantic relationships and the original archive", async ({ page, backend }) => {
  backend.archiveXml = readFileSync(
    new URL("./fixtures/core-data.plist", import.meta.url),
    "utf8",
  );
  await files(page);
  await page.getByRole("row").filter({ hasText: "Music.plist" }).getByRole(
    "button",
    { name: "Music.plist", exact: true },
  ).click();
  await expect(page.getByRole("tab", { name: "Model", exact: true }))
    .toHaveAttribute("aria-selected", "true");
  const properties = page.getByRole("complementary", {
    name: "Entity properties",
  });
  await expect(properties).toContainText("0..*");
  await expect(properties).toContainText("Cascade");
  await properties.getByRole("button", { name: "Item", exact: true }).click();
  await expect(properties.getByRole("heading", { name: "Item", exact: true }))
    .toBeVisible();
  await page.getByRole("button", { name: "Archive object", exact: true })
    .click();
  await expect(
    page.getByRole("region", { name: "Archive object", exact: true }).getByRole(
      "heading",
      { name: "#3 / NSEntityDescription", exact: true },
    ),
  ).toBeVisible();
  await page.getByRole("tab", { name: "Model", exact: true }).click();
  await expect(properties.getByRole("heading", { name: "Item", exact: true }))
    .toBeVisible();
});

test(
  "SQLite workbench stages edits, navigates schema and bounds results",
  async ({ page, backend }, info) => {
    await page.goto(`${base}/files`);
    const row = page.getByRole("row").filter({ hasText: "Music.plist" });
    await row.getByRole("button", { name: "Actions", exact: true }).click();
    await page.getByRole("menuitem", { name: /SQLite/ }).click();
    const doc = page.getByTestId("documents");
    await expect(doc.getByRole("option", { name: "records", exact: true }))
      .toBeVisible();
    await expect(doc.getByRole("button", { name: "original", exact: true }))
      .toBeVisible();
    await doc.getByRole("button", { name: "original", exact: true }).click();
    await doc.getByRole("button", { name: "Edit cell", exact: true }).click();
    await doc.getByRole("textbox", { name: "Cell value", exact: true }).fill(
      "updated",
    );
    await doc.getByRole("button", { name: "Stage cell", exact: true }).click();
    await expect(doc.getByRole("tab", { name: "SQL", exact: true }))
      .toBeDisabled();
    expect(backend.calls.filter((key) => key === "sqlite.commit")).toHaveLength(0);
    await expect(doc.getByRole("complementary", { name: "Cell inspector" }))
      .toContainText("Original");
    await doc.getByRole("button", { name: "Commit changes", exact: true })
      .click();
    await expect.poll(() =>
      backend.calls.filter((key) => key === "sqlite.commit").length
    ).toBe(1);
    expect(backend.requests.find((request) => request.key === "sqlite.commit")?.args[2])
      .toEqual([{
        before: [{ kind: "integer", value: "1" }, {
          kind: "text",
          value: "original",
        }, { kind: "integer", value: "2" }],
        changes: [{
          column: "name",
          value: { kind: "text", value: "updated" },
        }],
      }]);
    await expect(doc.getByRole("button", { name: "updated", exact: true }))
      .toBeVisible();
    await doc.getByRole("tab", { name: "Structure", exact: true }).click();
    await expect(doc.getByText(/ON DELETE CASCADE/)).toBeVisible();
    await doc.getByRole("tab", { name: "Relationships", exact: true }).click();
    await expect(doc.locator("[data-archive-node]").first()).toBeVisible();
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.waitForTimeout(300);
      await doc.getByRole("button", { name: "Fit archive graph", exact: true })
        .click();
      await page.screenshot({
        path: info.outputPath(`sqlite-graph-${width}.png`),
      });
    }
    await doc.getByRole("tab", { name: "Data", exact: true }).click();
    await doc.getByRole("combobox", { name: "Filter column", exact: true })
      .selectOption("name");
    await doc.getByRole("textbox", { name: "Filter rows", exact: true }).fill(
      "quote'",
    );
    await doc.getByRole("button", { name: "Filter", exact: true }).click();
    await expect.poll(() =>
      (backend.requests.filter((request) => request.key === "sqlite.page").at(-1)
        ?.args[2] as { filter?: string } | undefined)?.filter
    ).toBe("quote'");
    await page.screenshot({ path: info.outputPath("sqlite-tablet.png") });
    await doc.getByRole("tab", { name: "SQL", exact: true }).click();
    await doc.getByRole("button", {
      name: "Run selection / statement",
      exact: true,
    }).click();
    await expect.poll(() =>
      backend.calls.filter((key) => key === "sqlite.execute").length
    ).toBe(1);
    await expect(doc.getByRole("button", { name: "records", exact: true }))
      .toBeVisible();
  },
);

test("asset variant failures show an error and can be retried", async ({ page, backend }) => {
  backend.assetError = true;
  await tool(page, "Assets.car");
  const doc = page.getByTestId("documents");
  await doc.getByRole("button", { name: "Fixture asset", exact: true }).click();
  await expect(doc.getByRole("alert")).toContainText(
    "CoreUI variant lookup failed",
  );
  await expect(doc.getByText("No variants", { exact: true })).toHaveCount(0);
  backend.assetError = false;
  await doc.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(doc.getByRole("button", { name: "10x10 / @1x", exact: true }))
    .toBeVisible();
  await doc.getByRole("button", { name: "Zoom out", exact: true }).press(
    "Enter",
  );
  await expect(doc.getByText("75%", { exact: true })).toBeVisible();
  await doc.getByRole("button", { name: "Zoom in", exact: true }).press(
    "Enter",
  );
  await expect(doc.getByText("100%", { exact: true })).toBeVisible();
});
