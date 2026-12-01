import { describe, it, afterEach } from "node:test";
import assert from "node:assert";
import app from "../app.ts";
import { createPinStore } from "../lib/store/pins.ts";

const device = "test-pins-api";
const identifier = "com.test.app";

describe("Pins API", () => {
  afterEach(() => {
    createPinStore(device, identifier).clear();
  });

  it("should return null for empty pins", async () => {
    const r = await app.request(`/api/pins/${device}/${identifier}`);
    assert.strictEqual(r.status, 200);
    const body = await r.json();
    assert.strictEqual(body, null);
  });

  it("should return saved pins", async () => {
    const store = createPinStore(device, identifier);
    const rules = [
      { type: "builtin" as const, id: "crypto" },
      {
        type: "objc" as const,
        cls: "NSURLSession",
        sel: "dataTaskWithRequest:",
      },
    ];
    store.save(rules);

    const r = await app.request(`/api/pins/${device}/${identifier}`);
    assert.strictEqual(r.status, 200);
    const body = await r.json();
    assert.strictEqual(body.length, 2);
    assert.strictEqual(body[0].type, "builtin");
    assert.strictEqual(body[0].id, "crypto");
    assert.strictEqual(body[1].type, "objc");
    assert.strictEqual(body[1].cls, "NSURLSession");
  });

  it("should clear pins", async () => {
    const store = createPinStore(device, identifier);
    store.save([{ type: "builtin" as const, id: "crypto" }]);

    const r = await app.request(`/api/pins/${device}/${identifier}`, {
      method: "DELETE",
    });
    assert.strictEqual(r.status, 204);

    const r2 = await app.request(`/api/pins/${device}/${identifier}`);
    const body = await r2.json();
    assert.strictEqual(body, null);
  });
});
