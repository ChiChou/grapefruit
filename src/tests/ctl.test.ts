import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { describe, it, mock } from "node:test";
import { Sessions } from "../daemon/sessions.ts";
import { handle } from "../daemon/server.ts";

const exec = promisify(execFile);

describe("agent CLI", () => {
  it("shows help by default and rejects obsolete commands without attaching", async () => {
    const { stdout } = await exec(process.execPath, ["src/bin.ts"]);
    assert.match(stdout, /igf capture start/);
    for (const args of [["rpc", "fs.ls", "/"], ["agent", "app", "info"], ["capture", "start", "crypto"], ["session", "open", "--device", "phone", "--platform", "android", "--pid", "12abc"]]) {
      await assert.rejects(exec(process.execPath, ["src/bin.ts", ...args]), (error: Error & { stderr?: string }) => {
        assert.equal(typeof JSON.parse(error.stderr ?? "").error, "string");
        return true;
      });
    }
    await assert.rejects(handle({ id: 1, method: "rpc", params: {} } as never), /Unknown daemon method/);
  });

  it("only invokes named capture presets and releases leases on errors", async () => {
    const sessions = new Sessions();
    let active = false;
    const calls: unknown[][] = [];
    const live = { id: "session", captures: [] as string[], script: { exports: {
      list: async () => { calls.push(["list"]); return [{ id: "crypto", available: true, active }, { id: "http", available: false, active: false }]; },
      start: async (name: string) => { calls.push(["start", name]); active = true; },
      stop: async (name: string) => { calls.push(["stop", name]); active = false; },
    } } };
    const acquire = mock.method(sessions, "acquire", async () => live);
    const release = mock.method(sessions, "release", () => {});
    const info = mock.method(sessions, "info", () => ({ id: live.id, captures: [...live.captures] }));
    try {
      await assert.rejects(sessions.capture({ session: "session", action: "invoke", name: "script" }), /Invalid capture action/);
      assert.equal(acquire.mock.callCount(), 0);
      const started = await sessions.capture({ session: "session", action: "start", name: "crypto" });
      assert.deepEqual(started.session.captures, ["crypto"]);
      await assert.rejects(sessions.capture({ session: "session", action: "start", name: "http" }), /unavailable/);
      await assert.rejects(sessions.capture({ session: "session", action: "start", name: "script.evaluate" }), /Unknown capture/);
      await Promise.all([
        sessions.capture({ session: "session", action: "stop", name: "crypto" }),
        sessions.capture({ session: "session", action: "start", name: "crypto" }),
      ]);
      assert.deepEqual(live.captures, ["crypto"]);
      const stopped = await sessions.capture({ session: "session", action: "stop", name: "crypto" });
      assert.deepEqual(stopped.session.captures, []);
      assert(calls.every(([action]) => ["list", "start", "stop"].includes(String(action))));
      assert.equal(release.mock.callCount(), acquire.mock.callCount());
    } finally {
      acquire.mock.restore(); release.mock.restore(); info.mock.restore();
      await sessions.shutdown();
    }
  });
});

it("starts a daemon for sessions, enforces its project, and reads evidence independently", async () => {
  const { mkdtemp, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { randomUUID } = await import("node:crypto");
  const project = await mkdtemp(join(tmpdir(), "igf-cli-"));
  const label = `test-${randomUUID()}`;
  const args = ["--project", project, "-L", label];
  try {
    const { stdout } = await exec(process.execPath, ["src/bin.ts", "session", "list", ...args]);
    assert.deepEqual(JSON.parse(stdout), []);
    const { readManifest } = await import("../daemon/run.ts");
    assert.equal(await readManifest(label), null);
    await assert.rejects(exec(process.execPath, ["src/bin.ts", "session", "open", "--platform", "android", "--device", "missing-test-device", "--pid", "1", ...args]));
    assert.ok(await readManifest(label));
    await assert.rejects(exec(process.execPath, ["src/bin.ts", "session", "list", "--project", join(project, "other"), "-L", label]), /Daemon uses project/);
    const evidence = await exec(process.execPath, ["src/bin.ts", "evidence", "list", "--project", project]);
    assert.deepEqual(JSON.parse(evidence.stdout).datasets, []);
    await assert.rejects(exec(process.execPath, ["src/bin.ts", "capture", "start", "crypto", "--session", "missing", ...args]), /not found/);
  } finally {
    await exec(process.execPath, ["src/bin.ts", "daemon", "stop", ...args]).catch(() => {});
    await rm(project, { recursive: true, force: true });
  }
});

it("keeps captures alive through idle GC and starts reopened sessions without old hooks", async () => {
  const { Writer } = await import("../lib/log.ts");
  let active = false;
  let unloaded = 0;
  let resumed = 0;
  const signal = { connect() {} };
  const script = {
    exports: {
      list: async () => [{ id: "crypto", available: true, active }],
      start: async () => { active = true; },
      stop: async () => { active = false; },
    },
    load: async () => { active = false; },
    unload: async () => { active = false; unloaded++; },
    destroyed: signal, message: signal,
  };
  const device = {
    enumerateApplications: async () => [{ pid: 123 }],
    getFrontmostApplication: async () => ({ pid: 123 }),
    attach: async () => ({ createScript: async () => script, detach: async () => {}, detached: signal }),
    resume: async () => { resumed++; },
  };
  const logger = mock.method(Writer, "open", async () => ({ close: async () => {} }));
  const sessions = new Sessions({ getDeviceById: async () => device } as never);
  try {
    const opened = await sessions.open({ deviceId: "test-device", platform: "fruity", mode: "app", bundle: "test.example" });
    assert.equal(resumed, 0, "a foreground target must not be resumed or respawned");
    assert.equal(opened.identifier, "test.example");
    await sessions.capture({ session: opened.id, action: "start", name: "crypto" });
    const clock = mock.method(Date, "now", () => opened.createdAt + 24 * 60 * 60 * 1000);
    try { assert.equal(await sessions.gc(), 0); } finally { clock.mock.restore(); }
    await sessions.close(opened.id);
    assert.equal(unloaded, 1);
    const reopened = await sessions.open({ deviceId: "test-device", platform: "fruity", mode: "app", bundle: "test.example" });
    assert.deepEqual(reopened.captures, []);
    assert.equal(active, false);
    const later = mock.method(Date, "now", () => reopened.createdAt + 24 * 60 * 60 * 1000);
    try { assert.equal(await sessions.gc(), 1); } finally { later.mock.restore(); }
  } finally {
    await sessions.shutdown();
    logger.mock.restore();
  }
});
