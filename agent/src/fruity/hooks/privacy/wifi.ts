import type { Target } from "@/common/hooks/targets.js";
import { target } from "../target.js";
import ObjC from "frida-objc-bridge";
import { bt } from "@/common/hooks/context.js";
import { privacyMsg } from "./types.js";

export default function (): Target[] {
  const hooks: Target[] = [];

  // CNCopyCurrentNetworkInfo (C function)
  try {
    const mod = Process.findModuleByName("SystemConfiguration");
    const addr = mod?.findExportByName("CNCopyCurrentNetworkInfo");
    if (addr) {
      hooks.push(
        target("CNCopyCurrentNetworkInfo", addr, {
          onEnter() {
            send(privacyMsg("wifi", "CNCopyCurrentNetworkInfo", "enter",
              "CNCopyCurrentNetworkInfo()", bt(this.context)));
          },
        }),
      );
    }
  } catch { /* symbol unavailable */ }

  // NEHotspotNetwork fetchCurrentWithCompletionHandler:
  if (ObjC.available) {
    try {
      const cls = ObjC.classes.NEHotspotNetwork;
      if (cls) {
        const m = cls["+ fetchCurrentWithCompletionHandler:"];
        if (m) {
          hooks.push(
            target(`+[${cls.$className} fetchCurrentWithCompletionHandler:]`, m.implementation, {
              onEnter() {
                send(privacyMsg("wifi",
                  "+[NEHotspotNetwork fetchCurrentWithCompletionHandler:]",
                  "enter",
                  "NEHotspotNetwork.fetchCurrent()", bt(this.context)));
              },
            }),
          );
        }
      }
    } catch { /* class unavailable */ }
  }

  return hooks;
}
