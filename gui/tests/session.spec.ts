import { test, expect } from "@playwright/test";
import { createServer, type Server as HttpServer } from "node:http";
import { Server, type Socket } from "socket.io";

let http: HttpServer;
let io: Server;
let origin: string;
let sessions: Socket[];

test.beforeEach(async ({ page }) => {
  sessions = [];
  http = createServer();
  io = new Server(http, { transports: ["polling"], pingInterval: 5000 });
  io.of("/session").on("connection", (socket) => {
    sessions.push(socket);
    socket.on("rpc", (_ns, _method, _args, ack) => ack(null, { arch: socket.handshake.query.bundle }));
    if (socket.handshake.query.bundle !== "pending") socket.emit("ready", 42);
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${(http.address() as { port: number }).port}`;
  await page.route("**/socket.io/**", async (route) => {
    const url = new URL(route.request().url());
    try {
      const response = await route.fetch({ url: `${origin}${url.pathname}${url.search}` });
      await route.fulfill({ response });
    } catch { await route.abort(); }
  });
  await page.goto("/files");
  await page.evaluate(async () => { const { mount } = await import("/tests/session.tsx"); mount(); });
});

test.afterEach(async () => { await new Promise<void>((resolve) => io.close(() => resolve())); });

test("StrictMode session serves RPC, switches target, and detaches on the logo", async ({ page }) => {
  await expect(page.getByTestId("session-status")).toHaveText("ready");
  await expect(page.getByTestId("session-reply")).toHaveText("first");
  expect(sessions).toHaveLength(1);
  const nav = page.getByRole("navigation", { name: "Workspace navigation" });
  await expect(page.getByRole("button", { name: "Switch session" })).toHaveCount(0);
  await expect(nav.getByRole("link", { name: "Binaries" })).toBeVisible();
  await page.getByRole("link", { name: "Second target" }).click();
  await expect(page.getByTestId("session-reply")).toHaveText("second");
  expect(sessions).toHaveLength(2);
  await expect.poll(() => sessions.filter((s) => s.connected).length).toBe(1);
  expect(sessions[0].connected).toBe(false);
  await page.getByRole("link", { name: "Grapefruit", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Home" })).toBeVisible();
  await expect.poll(() => sessions.some((s) => s.connected)).toBe(false);
  await expect(page.getByRole("button", { name: "Switch session" })).toHaveCount(0);
  await expect(nav.getByRole("link", { name: "Binaries" })).toBeVisible();
});

test("leaving a target before ready also closes its connection", async ({ page }) => {
  await expect(page.getByTestId("session-reply")).toHaveText("first");
  await page.getByRole("link", { name: "Pending target" }).click();
  await expect(page.getByTestId("session-status")).toHaveText("connecting");
  await expect.poll(() => sessions.some((s) => s.connected && s.handshake.query.bundle === "pending")).toBe(true);
  await page.getByRole("link", { name: "Grapefruit", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Home" })).toBeVisible();
  await expect.poll(() => sessions.some((s) => s.connected)).toBe(false);
});

test("lifecycle before ready is retained and switching targets clears it", async ({ page }) => {
  await expect(page.getByTestId("session-status")).toHaveText("ready");
  await page.getByRole("link", { name: "Pending target" }).click();
  await expect(page.getByTestId("session-status")).toHaveText("connecting");
  await expect.poll(() => sessions.some((s) => s.connected && s.handshake.query.bundle === "pending")).toBe(true);
  const socket = sessions.find((s) => s.connected && s.handshake.query.bundle === "pending")!;
  socket.emit("lifecycle", "background");
  await expect(page.getByTestId("session-activity")).toHaveText("connecting");
  socket.emit("ready", 43);
  await expect(page.getByTestId("session-activity")).toHaveText("suspended");
  await page.getByRole("link", { name: "Second target" }).click();
  await expect(page.getByTestId("session-reply")).toHaveText("second");
  await expect(page.getByTestId("session-activity")).toHaveText("ready");
});
