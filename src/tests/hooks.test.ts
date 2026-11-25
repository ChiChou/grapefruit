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

test("method discovery never installs hooks and individual selections survive refresh and snapshots", async () => {
  const { methods } = await import("../../agent/src/common/hooks/targets.ts");
  const installed: string[] = [], detached: string[] = [];
  let names = ["sqlite3_open", "sqlite3_open_v2"];
  const describe = () => names.map((name) => ({ id: name, label: name, install: () => { installed.push(name); return [{ detach: () => { detached.push(name); } }]; } }));
  const hooks = catalog([methods("sqlite", describe)]);
  assert.equal(hooks.tree()[0].loaded, false);
  assert.equal(hooks.branch("sqlite").children?.length, 2);
  assert.deepEqual(installed, []);
  hooks.start("sqlite/sqlite3_open_v2");
  assert.deepEqual(installed, ["sqlite3_open_v2"]);
  assert.equal(hooks.tree()[0].state, "mixed");
  const rules = hooks.snapshot();
  assert.deepEqual(rules, [{ type: "builtin", id: "sqlite/sqlite3_open_v2" }]);
  names = ["sqlite3_open_v2", "sqlite3_prepare_v2"];
  hooks.refresh();
  assert.equal(hooks.active("sqlite/sqlite3_open_v2"), true);
  assert.equal(hooks.available("sqlite/sqlite3_open"), false);
  assert.deepEqual(installed, ["sqlite3_open_v2"]);
  hooks.start("sqlite");
  assert.deepEqual(installed, ["sqlite3_open_v2", "sqlite3_prepare_v2"]);
  hooks.stop("sqlite/sqlite3_open_v2");
  assert.deepEqual(detached, ["sqlite3_open_v2"]);
  assert.equal(hooks.active("sqlite/sqlite3_prepare_v2"), true);
  const next = catalog([methods("sqlite", describe)]);
  rules.forEach((rule) => next.start(rule.id));
  assert.deepEqual(next.snapshot(), rules);
});

test("overlapping method hooks can be removed independently without disabling siblings", async () => {
  const { chain } = await import("../../agent/src/common/hooks/chain.ts");
  const events: string[] = [];
  const value = chain<[number], number>((input) => { events.push("original"); return input * 2; });
  const removeA = value.add((next) => (input) => { events.push("a"); return next(input); });
  const removeB = value.add((next) => (input) => { events.push("b"); return next(input + 1); });
  assert.equal(value.call(2), 6);
  assert.deepEqual(events, ["a", "b", "original"]);
  events.length = 0;
  removeA();
  assert.equal(value.call(2), 6);
  assert.deepEqual(events, ["b", "original"]);
  removeB(); removeB();
  assert.equal(value.call(2), 4);
});


test("hook drafts resolve group overrides before installation and pause retains a re-enable target", () => {
  const hooks = catalog([{ id: "sqlite", children: [{ id: "sqlite/open", entry: entry() }, { id: "sqlite/exec", entry: entry() }] }]);
  assert.throws(() => hooks.apply([{ id: "sqlite", enabled: true }, { id: "missing", enabled: true }]), /Unknown hook/);
  assert.deepEqual(hooks.snapshot(), []);
  assert.deepEqual(hooks.apply([{ id: "sqlite", enabled: true }, { id: "sqlite/exec", enabled: false }]).changed, ["sqlite/open"]);
  hooks.enable("sqlite/open", false);
  assert.equal(hooks.tree()[0].children?.[0].paused, true);
  assert.deepEqual(hooks.snapshot(), []);
  hooks.enable("sqlite/open", true);
  assert.equal(hooks.active("sqlite/open"), true);
  hooks.set("sqlite/open", false);
  assert.equal(hooks.tree()[0].children?.[0].paused, false);
  assert.throws(() => hooks.enable("sqlite/open", true), /not been added/);
});
