import { describe, it, afterEach } from "node:test";
import assert from "node:assert";
import fs from "node:fs/promises";
import nodePath from "node:path";
import app from "../app.ts";
import env from "../lib/env.ts";

const device = "test-logs-api";
const identifier = "com.test.app";

describe("Logs API", () => {
  const logsDir = nodePath.join(nodePath.join(env.workdir, "data"), "logs", device, identifier);

  afterEach(async () => {
    await fs.rm(logsDir, { recursive: true, force: true });
  });

  it("should reject invalid log type", async () => {
    const r = await app.request(`/api/logs/${device}/${identifier}/invalid`);
    assert.strictEqual(r.status, 400);
    assert.strictEqual(await r.text(), "invalid log type");
  });

  it("should return empty string for missing log file", async () => {
    const r = await app.request(`/api/logs/${device}/${identifier}/syslog`);
    assert.strictEqual(r.status, 200);
    assert.strictEqual(await r.text(), "");
  });

  it("should return syslog content", async () => {
    await fs.mkdir(logsDir, { recursive: true });
    await fs.writeFile(
      nodePath.join(logsDir, "syslog.log"),
      "line1\nline2\nline3\n",
    );

    const r = await app.request(`/api/logs/${device}/${identifier}/syslog`);
    assert.strictEqual(r.status, 200);
    const text = await r.text();
    assert(text.includes("line1"));
    assert(text.includes("line3"));
  });

  it("should return agent log content", async () => {
    await fs.mkdir(logsDir, { recursive: true });
    await fs.writeFile(nodePath.join(logsDir, "agent.log"), "[info] hello\n");

    const r = await app.request(`/api/logs/${device}/${identifier}/agent`);
    assert.strictEqual(r.status, 200);
    assert(await r.text(), "[info] hello");
  });

  it("should return full content for small files", async () => {
    await fs.mkdir(logsDir, { recursive: true });
    const lines =
      Array.from({ length: 10 }, (_, i) => `line${i}`).join("\n") + "\n";
    await fs.writeFile(nodePath.join(logsDir, "syslog.log"), lines);

    const r = await app.request(`/api/logs/${device}/${identifier}/syslog`);
    const text = await r.text();
    const returned = text.split("\n").filter(Boolean);
    assert.strictEqual(returned.length, 10);
    assert.strictEqual(returned[0], "line0");
  });

  it("should delete logs directory", async () => {
    await fs.mkdir(logsDir, { recursive: true });
    await fs.writeFile(nodePath.join(logsDir, "syslog.log"), "data\n");

    const r = await app.request(`/api/logs/${device}/${identifier}`, {
      method: "DELETE",
    });
    assert.strictEqual(r.status, 204);

    const exists = await fs.access(logsDir).then(
      () => true,
      () => false,
    );
    assert.strictEqual(exists, false);
  });
});
