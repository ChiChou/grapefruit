import { test } from "node:test";
import assert from "node:assert/strict";
import { Router, type Message, type Result } from "../src/lib/commands.ts";
const message = (id = "request"): Message<"scratchpad.append"> => ({ id, type: "scratchpad.append", source: { workspace: "fixture", view: "symbols", capturedAt: 1, pid: 42 }, payload: { code: "console.log(1)", language: "javascript" } });

test("retries share pending and completed delivery without duplicating edits", async () => {
  const router = new Router("fixture");
  let calls = 0;
  let finish!: (value: Result) => void;
  router.register("scratchpad.append", () => { calls++; return new Promise((resolve) => { finish = resolve; }); });
  const first = router.send(message()), retry = router.send(message());
  await Promise.resolve();
  assert.equal(calls, 1);
  finish({ status: "staged", destination: "scratchpad" });
  assert.deepEqual(await first, await retry);
  assert.deepEqual(await router.send(message()), await first);
  assert.equal(calls, 1);
  assert.equal((await router.send({ ...message(), payload: { code: "different()", language: "javascript" } })).status, "rejected");
});

test("inactive and foreign workspaces cannot deliver code; missing handlers and invalid input reject", async () => {
  const router = new Router("fixture");
  assert.equal((await router.send(message())).status, "rejected");
  let calls = 0;
  const remove = router.register("scratchpad.append", () => { calls++; return { status: "staged", destination: "scratchpad" }; });
  assert.equal((await router.send({ ...message(), source: { ...message().source, workspace: "other" } })).status, "rejected");
  assert.equal((await router.send({ ...message(), payload: { code: "", language: "javascript" } })).status, "rejected");
  const pending = router.send(message());
  router.stop();
  assert.equal((await pending).status, "rejected");
  assert.equal(calls, 0);
  router.start();
  assert.equal((await router.send(message("new"))).status, "staged");
  remove();
  assert.equal((await router.send(message("missing"))).status, "rejected");
});

test("delivery failures are explicit and bounded receipts never evict pending work", async () => {
  const router = new Router("fixture");
  const remove = router.register("scratchpad.append", () => { throw new Error("Destination unavailable"); });
  assert.deepEqual(await router.send(message()), { status: "rejected", reason: "Destination unavailable" });
  remove();
  router.register("scratchpad.append", () => new Promise(() => {}));
  for (let i = 0; i < 256; i++) void router.send(message(String(i)));
  assert.equal((await router.send(message("overflow"))).status, "rejected");
});
