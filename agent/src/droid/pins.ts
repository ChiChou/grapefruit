import { catalog } from "@/common/hooks/catalog.js";
import type { PinRule } from "@/common/pins.js";

import * as clipboard from "./hooks/clipboard.js";
import * as sharedpref from "./hooks/sharedpref.js";
import * as intent from "./hooks/intent.js";
import * as broadcast from "./hooks/broadcast.js";
import * as pendingintent from "./hooks/pendingintent.js";
import * as classloader from "./hooks/classloader.js";
import * as webview from "./hooks/webview.js";
import * as sslpinning from "./hooks/sslpinning.js";
import * as crypto from "./hooks/crypto/index.js";
import * as flutter from "./hooks/flutter.js";
import * as jni from "./hooks/jni.js";
import * as privacy from "./hooks/privacy/index.js";
import * as http from "./hooks/http/common.js";

const registry = catalog([
  { id: "group/storage", children: [{ id: "clipboard", entry: clipboard }, { id: "sharedpref", entry: sharedpref }] },
  { id: "group/network", children: [{ id: "http", entry: http }] },
  { id: "group/ipc", children: [{ id: "intent", entry: intent }, { id: "broadcast", entry: broadcast }, { id: "pendingintent", entry: pendingintent }] },
  { id: "group/runtime", children: [{ id: "classloader", entry: classloader }, { id: "webview", entry: webview }, { id: "jni", entry: jni }, { id: "flutter", entry: flutter }] },
  { id: "group/security", children: [{ id: "crypto", entry: crypto }] },
  { id: "privacy", children: privacy.entries },
  { id: "group/overrides", children: [{ id: "sslpinning", entry: sslpinning }] },
]);
export const { tree, list, set, active, available, start, stop } = registry;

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
