import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { runInNewContext } from "node:vm";
import { it } from "node:test";

const source = stripTypeScriptTypes(readFileSync(new URL("../../agent/src/fruity/observers/lifecycle.ts", import.meta.url), "utf8")
  .replace('import ObjC from "frida-objc-bridge";', "")
  .replace("export function init", "function init"));

function fixture(available = true) {
  const messages: unknown[] = [];
  let hooks = 0;
  let enter: (args: unknown[]) => void = () => {};
  const context = {
    ObjC: {
      available,
      classes: { NSNotificationCenter: { "- postNotificationName:object:userInfo:": { implementation: "post" } } },
      Object: class {
        value: { name: string; invalid?: boolean };
        constructor(value: { name: string; invalid?: boolean }) { this.value = value; }
        toString() { if (this.value.invalid) throw new Error("unreadable"); return this.value.name; }
      },
    },
    Interceptor: { attach(address: string, callbacks: { onEnter: typeof enter }) {
      assert.equal(address, "post");
      hooks++;
      enter = callbacks.onEnter;
      return {};
    } },
    send: (message: unknown) => messages.push(JSON.parse(JSON.stringify(message))),
  };
  runInNewContext(`${source}\ninit(); init();`, context);
  return { messages, hooks, post(name: string | null, invalid = false) { enter([null, null, { name, invalid, isNull: () => name === null }]); } };
}

it("lifecycle hooks posting once without registering Objective-C observers", () => {
  const f = fixture();
  assert.equal(f.hooks, 1);
  for (const [name, event] of [
    ["WillResignActive", "inactive"], ["DidEnterBackground", "background"],
    ["DidBecomeActive", "active"], ["WillEnterForeground", "foreground"],
  ]) {
    f.post(`UIApplication${name}Notification`);
    assert.deepEqual(f.messages.at(-1), { subject: "lifecycle", event });
  }
  assert.equal(f.messages.length, 4);
});

it("unrelated or unreadable notifications do not interrupt delivery", () => {
  const f = fixture();
  f.post("OtherNotification");
  f.post(null);
  f.post("UIApplicationWillEnterForegroundNotification", true);
  assert.deepEqual(f.messages, []);
  f.post("UIApplicationWillEnterForegroundNotification");
  assert.equal(f.messages.length, 1);
});

it("lifecycle initialization tolerates an unavailable Objective-C runtime", () => {
  assert.equal(fixture(false).hooks, 0);
});
