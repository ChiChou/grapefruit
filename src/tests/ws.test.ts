import { type AddressInfo } from "node:net";
import { createServer } from "node:http";
import assert from "node:assert/strict";
import { describe, it, type TestContext } from "node:test";

import frida from "../lib/xvii.ts";
import ioc, { type Socket } from "socket.io-client";

import attach from "../ws.ts";
import { deviceId, live, target } from "./helpers/device.ts";

async function server(t: TestContext) {
  const http = createServer();
  const io = attach(http, { host: "127.0.0.1" });
  t.after(() => new Promise<void>((resolve) => io.close(() => resolve())));
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  return `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
}

function client(url: string, options: Parameters<typeof ioc>[1] = {}) {
  return ioc(url, { extraHeaders: { Origin: new URL(url).origin }, ...options });
}

function event(socket: Socket, name: string, timeout = 5000) {
  return new Promise<unknown>((resolve, reject) => {
    const finish = (error: Error | null, value?: unknown) => {
      clearTimeout(timer);
      socket.off(name, receive);
      socket.off("connect_error", fail);
      socket.off("disconnect", disconnected);
      if (error) reject(error);
      else resolve(value);
    };
    const receive = (value: unknown) => finish(null, value);
    const fail = (error: Error) => finish(error);
    const disconnected = (reason: string) => fail(new Error(`Disconnected before ${name}: ${reason}`));
    const timer = setTimeout(() => fail(new Error(`Timed out waiting for ${name}`)), timeout);
    socket.once(name, receive);
    socket.once("connect_error", fail);
    socket.once("disconnect", disconnected);
  });
}

function rpc<T>(socket: Socket, ns: string, method: string, args: unknown[] = []): Promise<T> {
  return new Promise((resolve, reject) => {
    socket.timeout(15_000).emit("rpc", ns, method, args, (timeout: Error | null, error: string | null, result: T) => {
      if (timeout) reject(timeout);
      else if (error) reject(new Error(error));
      else resolve(result);
    });
  });
}

describe("socket.io", () => {
  it("rejects the removed live radare2 namespace", { timeout: 10_000 }, async (t) => {
    const socket = client(`${await server(t)}/r2`, { reconnection: false });
    try {
      await assert.rejects(event(socket, "connect"), /Invalid namespace/);
    } finally {
      socket.disconnect();
    }
  });

  it("notifies clients on device changes", { timeout: 10_000 }, async (t) => {
    const origin = await server(t);
    const socket = client(`${origin}/devices`);
    const manager = frida.getDeviceManager();
    const address = new URL(origin).host;
    try {
      await event(socket, "connect");
      const changed = event(socket, "change");
      await manager.addRemoteDevice(address);
      await changed;
    } finally {
      socket.disconnect();
      await manager.removeRemoteDevice(address).catch(() => {});
    }
  });

  it("rejects sessions with missing parameters", { timeout: 10_000 }, async (t) => {
    const socket = client(`${await server(t)}/session`, { query: { device: "fake" } });
    try {
      await event(socket, "invalid");
    } finally {
      socket.disconnect();
    }
  });

  it("reads files and resources and evaluates the REPL over a live session", { ...live, timeout: 60_000 }, async (t) => {
    const { pid } = await target();
    const socket = client(`${await server(t)}/session`, {
      query: { device: deviceId, platform: "fruity", mode: "daemon", pid: String(pid), name: "e2e" },
    });
    try {
      assert.equal(await event(socket, "ready", 30_000), pid);
      const roots = await rpc<{ bundle: string; home: string }>(socket, "fs", "roots");
      assert(roots.bundle.startsWith("/"));
      assert(roots.home.startsWith("/"));
      const listing = await rpc<{ list: { name: string }[] }>(socket, "fs", "ls", [roots.bundle]);
      assert(listing.list.some((item) => item.name === "Info.plist"));
      const resources = await rpc<{
        items: { path: string; viewer: string }[];
        issues: unknown[];
        truncated: boolean;
      }>(socket, "resources", "list");
      assert(resources.items.some((item) => item.path === `${roots.bundle}/Info.plist` && item.viewer === "plist"));
      assert.deepEqual(resources.issues, []);
      assert.equal(resources.truncated, false);
      const result = await rpc<{ exception: boolean; value: { type: string; description: string } }>(
        socket, "script", "evaluate", ["6 * 7"],
      );
      assert.equal(result.exception, false);
      assert.equal(result.value.type, "number");
      assert.equal(result.value.description, "42");
      await assert.rejects(rpc(socket, "fs", "missingMethod"), /fs\.missingMethod.*not found/);
    } finally {
      socket.disconnect();
    }
  });
});

describe("Socket.IO origin policy", () => {
  it("checks direct WebSocket upgrades, including missing and null origins", { timeout: 10000 }, async (t) => {
    const url = await server(t);
    for (const origin of [undefined, "null", "https://other.example", url]) {
      const socket = ioc(url + "/devices", {
        transports: ["websocket"], forceNew: true, reconnection: false,
        extraHeaders: origin ? { Origin: origin } : {},
      });
      try {
        if (origin === url) await event(socket, "connect");
        else await assert.rejects(event(socket, "connect"), /websocket error/i);
      } finally {
        socket.disconnect();
      }
    }
  });

  it("checks polling on handshake and subsequent requests", async (t) => {
    const url = await server(t);
    const path = url + "/socket.io/?EIO=4&transport=polling";
    const foreign = { Origin: "https://other.example" };
    assert.equal((await fetch(path, { headers: foreign })).ok, false);
    const response = await fetch(path);
    assert.equal(response.status, 200);
    const { sid } = JSON.parse((await response.text()).slice(1));
    const poll = path + "&sid=" + sid;
    assert.equal((await fetch(poll, { method: "POST", headers: foreign, body: "1" })).ok, false);
    assert.equal((await fetch(poll, { method: "POST", headers: { Origin: url }, body: "1" })).ok, true);
  });
});
