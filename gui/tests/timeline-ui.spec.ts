import { expect } from "@playwright/test";
import { test } from "./fixtures/workspace.ts";

test.setTimeout(45_000);

test(
  "timeline aligns recorded events with interval filtering and links request evidence",
  async ({ page, backend }, info) => {
    const time = Date.parse("2026-11-26T12:00:00Z");
    const traffic = [
      {
        id: "r1",
        method: "GET",
        url: "https://fixture.test/first",
        startTime: time,
        endTime: time + 200,
        duration: 200,
        size: "0",
        requestHeaders: {},
        statusCode: 200,
      },
      {
        id: "r2",
        method: "POST",
        url: "https://fixture.test/second",
        startTime: time + 500,
        endTime: time + 900,
        duration: 400,
        size: "0",
        requestHeaders: {},
        statusCode: 500,
      },
    ];
    await page.route(
      "**/api/history/nsurl/**",
      (route) => route.fulfill({ json: { requests: traffic, total: 2 } }),
    );
    await page.route(
      "**/api/hooks/**",
      (route) =>
        route.fulfill({
          json: {
            hooks: [{
              id: 1,
              symbol: "sqlite3_open",
              direction: "enter",
              timestamp: new Date(time + 100).toISOString(),
              category: "SQLite",
              line: "fixture.db",
            }],
            total: 1,
          },
        }),
    );
    await page.getByRole("tab", { name: "Hook Logs", exact: true }).click();
  await page.getByRole("button", { name: "Open Timeline", exact: true }).click();
    const documents = page.getByTestId("documents");
    await expect(documents.getByText("3 events", { exact: true }))
      .toBeVisible();
    const offset = documents.getByRole("spinbutton", {
      name: "Request clock offset (ms)",
      exact: true,
    });
    await offset.fill("100");
    await documents.getByRole("button", {
      name: "sqlite3_open / enter",
      exact: true,
    }).click();
    await expect(
      documents.getByRole("region", { name: "Selected timeline event" }),
    ).toContainText("fixture.db");
    await documents.getByRole("spinbutton", {
      name: "Timeline end (ms)",
      exact: true,
    }).fill("250");
    await expect(documents.getByText("2 events", { exact: true }))
      .toBeVisible();
    await expect(
      documents.getByRole("button", {
        name: "POST https://fixture.test/second",
        exact: true,
      }),
    ).toHaveCount(0);
    await documents.getByRole("button", { name: "Reset interval", exact: true })
      .click();
    await expect(documents.getByText("3 events", { exact: true }))
      .toBeVisible();
    const chart = documents.getByRole("img", {
      name: /Recorded requests and hooks timeline/,
    });
    const box = (await chart.boundingBox())!;
    await page.mouse.move(box.x + box.width * 0.25, box.y + 20);
    await page.mouse.down();
    await page.mouse.move(box.x + box.width * 0.75, box.y + 20);
    await page.mouse.up();
    await expect(documents.getByText("1 events", { exact: true }))
      .toBeVisible();
    await documents.getByRole("button", { name: "Reset interval", exact: true })
      .click();
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.screenshot({ path: info.outputPath(`timeline-${width}.png`) });
      expect(
        await documents.evaluate((element) =>
          element.scrollWidth <= element.clientWidth
        ),
      ).toBe(true);
    }
    await documents.getByRole("button", {
      name: "GET https://fixture.test/first",
      exact: true,
    }).click();
    await documents.getByRole("button", { name: "Open request", exact: true })
      .click();
    await expect(documents.getByRole("tab", { name: /Request/ }).first())
      .toBeVisible();
    await expect(
      documents.getByRole("tabpanel", { name: "Request", exact: true }),
    ).toContainText("Host: fixture.test");
    expect(
      backend.requests.filter((request) =>
        ["pins.start", "pins.set", "pins.apply", "memory.dump"].includes(
          request.key,
        )
      ),
    ).toHaveLength(0);
  },
);

test("Android timeline preserves available history when one source fails", async ({ page }) => {
  await page.route(
    "**/api/history/http/**",
    (route) =>
      route.fulfill({
        json: {
          requests: [{
            id: "a1",
            method: "GET",
            url: "https://android.test",
            startTime: 1000,
            endTime: 1010,
          }],
          total: 1,
        },
      }),
  );
  await page.route(
    "**/api/hooks/**",
    (route) => route.fulfill({ status: 503 }),
  );
  await page.goto("/workspace/droid/fixture/app/test.fixture/timeline");
  const documents = page.getByTestId("documents");
  await expect(documents.getByRole("alert")).toContainText(
    "Hooks: Error: HTTP 503",
  );
  await expect(
    documents.getByRole("button", {
      name: "GET https://android.test",
      exact: true,
    }),
  ).toBeVisible();
});
