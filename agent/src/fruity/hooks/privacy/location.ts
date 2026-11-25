import type { Target } from "@/common/hooks/targets.js";
import { target } from "../target.js";
import ObjC from "frida-objc-bridge";
import { bt } from "@/common/hooks/context.js";
import { privacyMsg } from "./types.js";

const METHODS = [
  "startUpdatingLocation",
  "requestLocation",
  "startMonitoringSignificantLocationChanges",
  "startUpdatingHeading",
  "requestWhenInUseAuthorization",
  "requestAlwaysAuthorization",
] as const;

export default function (): Target[] {
  const hooks: Target[] = [];

  if (!ObjC.available) return hooks;

  const cls = ObjC.classes.CLLocationManager;
  if (!cls) return hooks;

  for (const name of METHODS) {
    try {
      const m = cls[`- ${name}`];
      if (m) {
        const symbol = `-[CLLocationManager ${name}]`;
        hooks.push(
          target(`-[${cls.$className} ${name}]`, m.implementation, {
            onEnter() {
              send(privacyMsg("location", symbol, "enter",
                `CLLocationManager.${name}()`, bt(this.context)));
            },
          }),
        );
      }
    } catch { /* method unavailable */ }
  }

  return hooks;
}
