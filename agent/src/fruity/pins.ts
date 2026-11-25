import { catalog } from "@/common/hooks/catalog.js";
import ObjC from "frida-objc-bridge";
import type { PinRule } from "@/common/pins.js";

import * as hookGroup from "./hooks/index.js";
import * as crypto from "./hooks/crypto/index.js";
import * as nsurl from "./hooks/url/index.js";
import * as flutter from "./hooks/flutter.js";
import * as xpc from "./hooks/xpc/index.js";
import * as privacy from "./hooks/privacy/index.js";
import * as objc from "./hooks/objc.js";
import * as native from "@/common/hooks/native.js";

const builtin = (id: string, available: () => boolean) => ({ id, entry: {
  start: () => hookGroup.start(id), stop: () => hookGroup.stop(id),
  status: () => hookGroup.status()[id] ?? false, available,
} });
const registry = catalog([
  { id: "group/storage", children: [builtin("sqlite", () => !!Process.findModuleByName("libsqlite3.dylib")), builtin("fileops", () => true), builtin("pasteboard", () => ObjC.available && !!ObjC.classes.UIPasteboard)] },
  { id: "group/network", children: [{ id: "nsurl", entry: nsurl }, { id: "xpc", entry: xpc }] },
  { id: "group/runtime", children: [{ id: "flutter", entry: flutter }] },
  { id: "group/security", children: [{ id: "crypto", entry: crypto }] },
  { id: "privacy", children: privacy.entries },
  { id: "group/overrides", children: [builtin("deviceid", () => ObjC.available && !!ObjC.classes.UIDevice), builtin("biometric", () => ObjC.available && !!ObjC.classes.LAContext)] },
]);
export const { tree, list, set, active, available, start, stop } = registry;

export function snapshot(): PinRule[] {
  const rules: PinRule[] = registry.snapshot();

  // Collect active user-defined ObjC hooks
  for (const { cls, sel } of objc.list()) {
    rules.push({ type: "objc", cls, sel });
  }

  // Collect active user-defined native hooks
  for (const { module, name, sig } of native.list()) {
    rules.push({ type: "native", module, name, sig });
  }

  return rules;
}

export function restore(rules: PinRule[]): void {
  for (const rule of rules) {
    try {
      switch (rule.type) {
        case "builtin":
          start(rule.id);
          break;
        case "objc":
          objc.swizzle(rule.cls, rule.sel);
          break;
        case "native":
          native.hook(rule.module, rule.name, rule.sig);
          break;
      }
    } catch (e) {
      console.warn(`pins: failed to restore rule ${JSON.stringify(rule)}:`, e);
    }
  }
}
