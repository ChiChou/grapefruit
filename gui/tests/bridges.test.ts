import { test } from "node:test";
import assert from "node:assert/strict";
import { bridges } from "../src/lib/webview-debug.mjs";
import { parse, read } from "../src/lib/bridge-report.ts";

const snapshot = () => globalThis.__igfBridgeReport();

test("debug adapters preserve receiver, arguments and results on both transports", () => {
  const calls = [];
  const promise = Promise.resolve("private");
  const receiver = {
    submit(...args) {
      assert.equal(this, receiver);
      calls.push(args);
      return promise;
    },
  };
  receiver.postMessage = receiver.callHandler = receiver.call = receiver.submit;
  const methods = [
    bridges.capacitor("Example", receiver, "submit"),
    bridges.reactNative(receiver),
    bridges.flutter(receiver, "flutterDemo"),
    bridges.wvjb(receiver, "iosDemo"),
    bridges.dsBridge(receiver, "dsDemo"),
    bridges.cordova(receiver.submit.bind(receiver), "Example", "load"),
  ];
  const initial = parse(snapshot(), false);
  assert.equal(initial.interfaces.length, 6);
  assert.equal(initial.sequence, 0);
  const cb = () => {};
  for (const method of methods.slice(0, 5)) assert.equal(method("private"), promise);
  assert.equal(methods[5](cb, null, ["private"]), promise);
  assert.deepEqual(calls, [["private"], ["private"], ["flutterDemo", "private"],
    ["iosDemo", "private"], ["dsDemo", "private"], [cb, null, "Example", "load", ["private"]]]);
  const raw = Function("return " + read)();
  assert.doesNotMatch(raw, /private/);
  const report = parse(raw, false);
  assert.deepEqual(report, parse(JSON.stringify(raw), true));
  assert.deepEqual(report.events.map(row => row.seq), [6, 5, 4, 3, 2, 1]);
});

test("inbound failures, ring buffer, duplicate registration and reset", () => {
  bridges.reset();
  const error = Error("private");
  const handler = bridges.handler("DSBridge", "notify", () => { throw error; });
  const notify = bridges.handler("DSBridge", "notify", function () { return this.value; });
  for (let i = 0; i < 204; i++) assert.equal(notify.call({ value: i }), i);
  assert.throws(handler, e => e === error);
  const report = parse(snapshot(), false);
  assert.equal(report.interfaces.filter(item => item.name === "notify").length, 1);
  assert.equal(report.interfaces.at(-1).direction, "in");
  assert.equal(report.interfaces.at(-1).calls, 205);
  assert.equal(report.events.length, 200);
  assert.equal(report.events[0].threw, true);
  assert.equal(report.events.at(-1).seq, 6);
  assert.doesNotMatch(snapshot(), /private/);
  bridges.reset();
  assert.equal(parse(snapshot(), false).sequence, 0);
});

test("distinguishes missing helpers from malformed and oversized snapshots", () => {
  assert.equal(parse("", false), null);
  assert.equal(parse('""', true), null);
  for (const raw of ["null", "{}", "x".repeat(512001), JSON.stringify({
    version: 1, interfaces: [], events: [{ id: 2 }], sequence: 1,
  })]) assert.throws(() => parse(raw, false));
});
