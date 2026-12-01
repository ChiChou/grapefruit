import { expect } from "@playwright/test";
import { test, base, tool, tab } from "./fixtures/workspace.ts";

test.setTimeout(45_000);

test("writable memory ranges expose guarded live hex commits", async ({ page, backend }) => {
  await tool(page, "Memory Map");
  await page.getByRole("button", {
    name: "Inspect region 0xfffffff000001000",
    exact: true,
  }).click();
  await expect(page.getByText("Live write", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const byte = page.getByRole("gridcell", {
    name: /Hex byte FFFFFFF000001000: 41/,
  }).first();
  await byte.focus();
  await byte.press("4");
  await byte.press("2");
  await page.getByRole("button", { name: "Commit", exact: true }).click();
  await expect.poll(() =>
    backend.requests.filter((request) => request.key === "memory.patch").length
  ).toBe(1);
  expect(backend.requests.find((request) => request.key === "memory.patch")?.args)
    .toEqual(["0xfffffff000001000", 4096, [{
      offset: 0,
      before: [65],
      after: [66],
    }]]);
});

for (const platform of ["fruity", "droid"]) {
  test(
    `${platform} lsof filters paths and endpoints with accessible sorting`,
    async ({ page, backend }, info) => {
      backend.handleRows = platform === "fruity"
        ? [
          {
            fd: 8,
            type: "vnode",
            path: "/home/Library/Application Support/Fixture/Cache.db",
          },
          { fd: 3, type: "pipe" },
          {
            fd: 10,
            type: "socket",
            protocol: "TCP6",
            lip: "::1",
            lport: 1234,
            rip: "::1",
            rport: 8080,
          },
        ]
        : [
          {
            fd: 8,
            type: "file",
            path: "/data/user/0/test.fixture/cache/Cache.db",
          },
          { fd: 3, type: "file", path: "/dev/null" },
          {
            fd: null,
            type: "tcp6",
            localIp: "::1",
            localPort: 1234,
            remoteIp: "::1",
            remotePort: 8080,
            state: "ESTABLISHED",
          },
        ];
      if (platform === "droid") {
        await page.goto(base.replace("fruity", "droid"));
      }
      await tool(page, "lsof");
      const view = page.getByRole("region", {
        name: "Open handles",
        exact: true,
      });
      await expect(view.getByRole("status", { name: "Handle count" }))
        .toHaveText("3 / 3 handles");
      const types = platform === "fruity"
        ? ["vnode", "pipe", "socket"]
        : ["file", "tcp6"];
      for (const type of types) {
        await expect(view.locator(`[data-handle-type="${type}"]`).first())
          .toHaveClass(/border-l-(emerald|amber|sky)-500/);
      }
      await view.getByLabel("Search handles").fill("8080");
      await expect(view.getByRole("table")).toContainText(
        "[::1]:1234 to [::1]:8080",
      );
      await expect(view.getByRole("status", { name: "Handle count" }))
        .toHaveText("1 / 3 handles");
      await view.getByLabel("Search handles").fill("no-match");
      await expect(view.getByText("No handles match these filters."))
        .toBeVisible();
      await view.getByLabel("Search handles").fill("");
      await view.getByRole("button", {
        name: platform === "fruity" ? "vnode 1" : "file 2",
        exact: true,
      }).click();
      await expect(view.getByRole("table")).not.toContainText("8080");
      await view.getByRole("button", { name: "FD", exact: true }).focus();
      await page.keyboard.press("Enter");
      await expect(view.getByRole("columnheader", { name: "FD", exact: true }))
        .toHaveAttribute("aria-sort", "descending");
      for (const theme of ["light", "dark"]) {
        await page.evaluate((theme) => {
          document.documentElement.classList.remove("light", "dark");
          document.documentElement.classList.add(theme);
        }, theme);
        await page.setViewportSize({ width: 1024, height: 768 });
        expect(await view.evaluate((el) => el.scrollWidth <= el.clientWidth))
          .toBe(true);
        await page.screenshot({ path: info.outputPath(`lsof-${theme}.png`) });
      }
      if (platform === "fruity") {
        await view.getByRole("button", { name: "Reveal FD 8 in Files" })
          .click();
        await expect(tab(page, "Browser")).toBeVisible();
        await expect(
          page.getByRole("complementary", { name: "Files", exact: true }),
        ).toBeVisible();
      }
    },
  );
}
