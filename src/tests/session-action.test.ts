import { it } from "node:test";
import assert from "node:assert/strict";
import type { Device } from "frida";
import { parse, resolveAppPid } from "../session.ts";

function device(pid: number, frontmost?: number) {
  const calls: string[] = [];
  return { calls, device: {
    enumerateApplications: async () => [{ pid }],
    getFrontmostApplication: async () => frontmost ? { pid: frontmost } : null,
    kill: async (id: number) => { calls.push(`kill:${id}`); },
    querySystemParameters: async () => ({ access: "full", os: { id: "ios" } }),
    spawn: async () => { calls.push("spawn"); return 42; },
  } as unknown as Device };
}
it("explicit attach preserves background apps without spawning or killing", async () => {
  const mock = device(12);
  assert.equal(await resolveAppPid(mock.device, "app", "fruity", "attach"), 12);
  assert.deepEqual(mock.calls, []);
});
it("explicit attach fails when the app stopped", async () => {
  const mock = device(0);
  await assert.rejects(resolveAppPid(mock.device, "app", "fruity", "attach"), /no longer running/);
  assert.deepEqual(mock.calls, []);
});
it("relaunch stops the current process before spawning", async () => {
  const mock = device(12);
  assert.equal(await resolveAppPid(mock.device, "app", "fruity", "launch"), 42);
  assert.deepEqual(mock.calls, ["kill:12", "spawn"]);
});
it("launches stopped apps and rejects invalid actions", async () => {
  const mock = device(0);
  assert.equal(await resolveAppPid(mock.device, "app", "fruity"), 42);
  assert.deepEqual(mock.calls, ["spawn"]);
  assert.equal(parse({ device: "test", platform: "fruity", mode: "app", bundle: "app", action: "invalid" }), null);
});

it("default iOS launch attaches only to the foreground app", async () => {
  const mock = device(12, 12);
  assert.equal(await resolveAppPid(mock.device, "app", "fruity"), 12);
  assert.deepEqual(mock.calls, []);
});
it("default iOS launch respawns a background or frozen app", async () => {
  for (const frontmost of [undefined, 99]) {
    const mock = device(12, frontmost);
    assert.equal(await resolveAppPid(mock.device, "app", "fruity"), 42);
    assert.deepEqual(mock.calls, ["kill:12", "spawn"]);
  }
});
it("Android retains default attach to a running app", async () => {
  const mock = device(12);
  assert.equal(await resolveAppPid(mock.device, "app", "droid"), 12);
  assert.deepEqual(mock.calls, []);
});
