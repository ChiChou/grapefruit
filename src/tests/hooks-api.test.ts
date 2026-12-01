import { describe, it, afterEach } from "node:test";
import assert from "node:assert";
import app from "../app.ts";
import { HookStore } from "../lib/store/hooks.ts";

const device = "test-hooks-api";
const identifier = "com.test.app";

describe("Hooks API", () => {
  afterEach(() => {
    new HookStore(device, identifier).rm();
  });

  it("should return empty hooks list", async () => {
    const r = await app.request(`/api/hooks/${device}/${identifier}`);
    assert.strictEqual(r.status, 200);
    const body = (await r.json()) as {
      hooks: unknown[];
      total: number;
      limit: number;
      offset: number;
    };
    assert.deepStrictEqual(body.hooks, []);
    assert.strictEqual(body.total, 0);
    assert.strictEqual(body.limit, 1000);
    assert.strictEqual(body.offset, 0);
  });

  it("should return inserted hooks", async () => {
    const hookStore = new HookStore(device, identifier);
    hookStore.append({
      category: "network",
      symbol: "send",
      dir: "out",
    });
    hookStore.append({
      category: "crypto",
      symbol: "encrypt",
      dir: "in",
    });

    const r = await app.request(`/api/hooks/${device}/${identifier}`);
    const body = (await r.json()) as { hooks: any[]; total: number };
    assert.strictEqual(body.total, 2);
    assert.strictEqual(body.hooks.length, 2);
    // newest first
    assert.strictEqual(body.hooks[0].category, "crypto");
    assert.strictEqual(body.hooks[1].category, "network");
    assert.strictEqual(body.hooks[0].symbol, "encrypt");
    assert.strictEqual(body.hooks[0].direction, "in");
  });

  it("should return extra as parsed object", async () => {
    const hookStore = new HookStore(device, identifier);
    hookStore.append({
      category: "c",
      symbol: "s",
      dir: "out",
      extra: { key: "value", num: 42 },
    });

    const r = await app.request(`/api/hooks/${device}/${identifier}`);
    const body = (await r.json()) as { hooks: any[] };
    assert.strictEqual(typeof body.hooks[0].extra, "object");
    assert.strictEqual(body.hooks[0].extra.key, "value");
    assert.strictEqual(body.hooks[0].extra.num, 42);
  });

  it("should filter by category", async () => {
    const hookStore = new HookStore(device, identifier);
    hookStore.append({
      category: "network",
      symbol: "send",
      dir: "out",
    });
    hookStore.append({
      category: "crypto",
      symbol: "enc",
      dir: "in",
    });

    const r = await app.request(
      `/api/hooks/${device}/${identifier}?category=crypto`,
    );
    const body = (await r.json()) as { hooks: any[]; total: number };
    assert.strictEqual(body.total, 1);
    assert.strictEqual(body.hooks.length, 1);
    assert.strictEqual(body.hooks[0].category, "crypto");
  });

  it("should store and query flutter.channel hooks", async () => {
    const hookStore = new HookStore(device, identifier);
    hookStore.append({
      category: "flutter.channel",
      symbol: "flutter.method",
      dir: "leave",
      line: "plugins.flutter.io/share",
      extra: {
        type: "method",
        dir: "native",
        channel: "plugins.flutter.io/share",
        method: "share",
        args: { text: "hello" },
      },
    });

    const r = await app.request(
      `/api/hooks/${device}/${identifier}?category=flutter.channel`,
    );
    assert.strictEqual(r.status, 200);

    const body = (await r.json()) as { hooks: any[]; total: number };
    assert.strictEqual(body.total, 1);
    assert.strictEqual(body.hooks.length, 1);
    assert.strictEqual(body.hooks[0].category, "flutter.channel");
    assert.strictEqual(body.hooks[0].extra.channel, "plugins.flutter.io/share");
    assert.strictEqual(body.hooks[0].extra.method, "share");
  });

  it("should paginate with limit and offset", async () => {
    const hookStore = new HookStore(device, identifier);
    for (let i = 0; i < 5; i++) {
      hookStore.append({
        category: "c",
        symbol: `s${i}`,
        dir: "out",
      });
    }

    const r = await app.request(
      `/api/hooks/${device}/${identifier}?limit=2&offset=1`,
    );
    const body = (await r.json()) as {
      hooks: any[];
      total: number;
      limit: number;
      offset: number;
    };
    assert.strictEqual(body.hooks.length, 2);
    assert.strictEqual(body.limit, 2);
    assert.strictEqual(body.offset, 1);
    assert.strictEqual(body.total, 5);
  });

  it("should clear hooks", async () => {
    const hookStore = new HookStore(device, identifier);
    hookStore.append({
      category: "c",
      symbol: "s",
      dir: "out",
    });

    const r = await app.request(`/api/hooks/${device}/${identifier}`, {
      method: "DELETE",
    });
    assert.strictEqual(r.status, 204);

    const r2 = await app.request(`/api/hooks/${device}/${identifier}`);
    const body = (await r2.json()) as { total: number };
    assert.strictEqual(body.total, 0);
  });

  it("should isolate hooks by device/identifier", async () => {
    const hookStore = new HookStore(device, identifier);
    hookStore.append({
      category: "c",
      symbol: "s",
      dir: "out",
    });

    const otherHooks = new HookStore(device, "com.other.app");
    otherHooks.append({
      category: "c",
      symbol: "s",
      dir: "out",
    });

    const r = await app.request(`/api/hooks/${device}/${identifier}`);
    const body = (await r.json()) as { total: number };
    assert.strictEqual(body.total, 1);

    // cleanup other
    otherHooks.rm();
  });
});
