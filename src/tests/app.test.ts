import { describe, it } from "node:test";
import assert from "node:assert";
import app from "../app.ts";
import { Hono } from "hono";
import { deviceId as udid, live } from "./helpers/device.ts";

describe("API tests", () => {
  it("keeps removed API endpoints absent with an SPA fallback", async () => {
    const production = new Hono().route("/", app).all("*", (c) => c.text("frontend"));
    for (const path of ["/api/llm", "/api/llm/stream"]) {
      const response = await production.request(path, { method: "POST", body: "test" });
      assert.strictEqual(response.status, 404);
    }
    for (const [method, action] of [["GET", "status"], ["PUT", "config"], ["POST", "start"], ["POST", "stop"]]) {
      assert.equal((await production.request(`/api/mcp/${action}`, { method })).status, 404);
    }
    assert.strictEqual((await production.request("/api/assessment")).status, 404);
    assert.strictEqual((await production.request("/api/r2/sessions")).status, 404);
  });

  it("should start http server", async () => {
    const r0 = await app.request("/api/version");
    const version = await r0.json();
    assert("frida" in version);
    assert("igf" in version);

    const r1 = await app.request("/api/devices");
    const devices = await r1.json();
    assert(Array.isArray(devices), "Devices should be an array");

  });

  it("lists the selected device and its apps and processes", live, async () => {
    const r2 = await app.request(`/api/device/${udid}/info`);
    const deviceInfo = (await r2.json()) as object;
    assert("name" in deviceInfo);
    assert("platform" in deviceInfo);
    assert("arch" in deviceInfo);

    const r3 = await app.request(`/api/device/${udid}/apps`);
    const apps = await r3.json();
    assert(Array.isArray(apps), "Apps should be an array");

    const r4 = await app.request(`/api/device/${udid}/processes`);
    const processes = (await r4.json()) as { name: string; pid: number }[];
    assert(Array.isArray(processes), "Processes should be an array");
    if (processes.length > 0) {
      assert("name" in processes[0], "Process should have name");
      assert("pid" in processes[0], "Process should have pid");
    }
  });

  it("should return error for non-existent device", async () => {
    const r = await app.request("/api/device/nonexistent-device/apps");
    // Note: device middleware throws when device is not found, resulting in 500
    assert(
      r.status === 404 || r.status === 500,
      "Should return 404 or 500 for non-existent device",
    );
  });

  it("should return 404 for missing device param", async () => {
    const r = await app.request("/api/device//apps");
    assert.strictEqual(r.status, 404);
  });

  it("returns 404 when removing an unknown remote device", async () => {
    const response = await app.request("/api/devices/remote/nonexistent", { method: "DELETE" });
    assert.strictEqual(response.status, 404);
  });

  it("should return 404 for non-existent app icon", live, async () => {
    const r = await app.request(
      `/api/device/${udid}/icon/com.nonexistent.bundle`,
    );
    assert.strictEqual(r.status, 404, "Should return 404 for non-existent app");
  });

  it("should handle download request validation", live, async () => {
    // Test missing path parameter
    const r1 = await app.request(`/api/download/${udid}/1234`);
    assert.strictEqual(r1.status, 400, "Should return 400 for missing path");

    const r2 = await app.request(`/api/download/${udid}/invalid?path=/test`, {
      headers: { Range: "bytes=0-100" },
    });
    assert.strictEqual(r2.status, 400, "Should validate the PID before reading a range");
  });

  it("should handle upload request validation", live, async () => {
    // Test missing path parameter
    const r1 = await app.request(`/api/upload/${udid}/1234`, {
      method: "POST",
    });
    assert.strictEqual(r1.status, 400, "Should return 400 for missing path");
  });
});
