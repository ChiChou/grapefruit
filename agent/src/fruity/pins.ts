import { catalog } from "@/common/hooks/catalog.js";
import type { PinRule } from "@/common/pins.js";

import * as hookGroup from "./hooks/index.js";
import * as crypto from "./hooks/crypto/index.js";
import * as nsurl from "./hooks/url/index.js";
import * as flutter from "./hooks/flutter.js";
import * as xpc from "./hooks/xpc/index.js";
import * as privacy from "./hooks/privacy/index.js";
import * as expression from "./hooks/expression.js";
import * as objc from "./hooks/objc.js";
import * as native from "@/common/hooks/native.js";

const registry = catalog([
  ...hookGroup.templates,
  { id: "privacy", children: privacy.entries, capture: true },
  { id: "expression", children: expression.entries, capture: true },
  { id: "crypto", entry: crypto, capture: true },
  { id: "nsurl", entry: nsurl, capture: true },
  { id: "flutter", entry: flutter, capture: true },
  { id: "xpc", entry: xpc, capture: true },
]);
export const { tree, branch, refresh, list, set, apply, enable, active, available, start, stop } = registry;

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
