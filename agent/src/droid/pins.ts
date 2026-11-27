import { catalog } from "@/common/hooks/catalog.js";
import type { PinRule } from "@/common/pins.js";

import * as hookGroup from "./hooks/index.js";
import * as crypto from "./hooks/crypto/index.js";
import * as flutter from "./hooks/flutter.js";
import * as jni from "./hooks/jni.js";
import * as privacy from "./hooks/privacy/index.js";
import * as http from "./hooks/http/common.js";

const registry = catalog([
  ...hookGroup.templates,
  { id: "privacy", children: privacy.entries, capture: true },
  { id: "crypto", entry: crypto, capture: true },
  { id: "http", entry: http, capture: true },
  { id: "flutter", entry: flutter, capture: true },
  { id: "jni", entry: jni, capture: true },
]);
export const { tree, branch, refresh, list, set, apply, enable, active, available, start, stop } = registry;

export function snapshot(): PinRule[] {
  const rules: PinRule[] = registry.snapshot();

  return rules;
}

export function restore(rules: PinRule[]): void {
  for (const rule of rules) {
    try {
      switch (rule.type) {
        case "builtin":
          start(rule.id);
          break;
      }
    } catch (e) {
      console.warn(`pins: failed to restore rule ${JSON.stringify(rule)}:`, e);
    }
  }
}
