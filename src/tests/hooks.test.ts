import { test } from "node:test";
import assert from "node:assert/strict";
import { catalog, listeners, type Entry } from "../../agent/src/common/hooks/catalog.ts";

function entry(available = true): Entry {
  let active = false;
  return { available: () => available, status: () => active, start: () => { active = true; }, stop: () => { active = false; } };
}

test("hook groups derive mixed state, skip unavailable leaves and snapshot only active leaves", () => {
  const a = entry(), b = entry(), absent = entry(false);
  const hooks = catalog([{ id: "privacy", children: [{ id: "camera", entry: a }, { id: "audio", entry: b }, { id: "absent", entry: absent }] }]);
  hooks.start("camera");
  assert.equal(hooks.tree()[0].state, "mixed");
  assert.equal(hooks.active("privacy"), true);
  assert.deepEqual(hooks.snapshot(), [{ type: "builtin", id: "camera" }]);
  assert.deepEqual(hooks.set("privacy", true), { changed: ["audio"], skipped: ["absent"], errors: [] });
  assert.equal(hooks.tree()[0].state, "on");
  assert.equal(hooks.tree()[0].count, 2);
  assert.equal(hooks.tree()[0].activeCount, 2);
  hooks.stop("privacy");
  assert.equal(hooks.tree()[0].state, "off");
  assert.deepEqual(hooks.snapshot(), []);
  assert.throws(() => hooks.start("absent"), /unavailable/);
  assert.throws(() => hooks.start("unknown"), /Unknown hook/);
});

test("group failures preserve successful siblings and report actual state", () => {
  const broken = { ...entry(), start: () => { throw new Error("missing export"); } };
  const hooks = catalog([{ id: "group/test", children: [{ id: "broken", entry: broken }, { id: "ok", entry: entry() }] }]);
  const result = hooks.set("group/test", true);
  assert.deepEqual(result.changed, ["ok"]);
  assert.match(result.errors[0].message, /missing export/);
  assert.equal(hooks.tree()[0].state, "mixed");
  assert.equal(hooks.list().length, 2);
  assert.throws(() => catalog([{ id: "a", entry: entry() }, { id: "a", entry: entry() }]), /Duplicate/);
});

test("listener groups install once and retain failed detachments for retry", () => {
  let installed = 0, detached = 0, fail = true;
  const value = listeners(() => { installed++; return [{ detach: () => { if (fail) throw new Error("busy"); detached++; } }]; }, () => true);
  value.start(); value.start();
  assert.equal(installed, 1);
  assert.throws(() => value.stop(), /detach/);
  assert.equal(value.status(), true);
  fail = false; value.stop();
  assert.equal(value.status(), false);
  assert.equal(detached, 1);
  assert.throws(() => listeners(() => [], () => true).start(), /No supported methods/);
});
