import ObjC from "frida-objc-bridge";
import {
  libraries,
  type FlutterDetails,
  type FlutterEngine,
} from "@/common/runtime.js";

export function inspect(): FlutterDetails {
  const result: FlutterDetails = {
    engines: [],
    channels: [],
    libraries: libraries(/^(Flutter|App)$|flutter/i),
    issues: [],
  };
  if (!ObjC.available || !ObjC.classes.FlutterEngine) return result;
  for (const instance of ObjC.chooseSync(ObjC.classes.FlutterEngine)) {
    const engine: FlutterEngine = {
      id: instance.handle.toString(),
      className: instance.$className,
      isolate: null,
      running: null,
      view: null,
      plugins: [],
    };
    try {
      if ("- isolateId" in instance)
        engine.isolate = instance.isolateId()?.toString() ?? null;
      engine.running = engine.isolate !== null;
      if ("- viewController" in instance)
        engine.view = instance.viewController()?.$className ?? null;
      const plugins =
        "- pluginPublications" in instance
          ? instance.pluginPublications()
          : instance.$ivars._pluginPublications;
      if (plugins) {
        const keys = plugins.allKeys();
        for (let i = 0; i < Math.min(Number(keys.count()), 4096); i++) {
          const key = keys.objectAtIndex_(i);
          const value = plugins.objectForKey_(key);
          engine.plugins.push({
            name: key.toString(),
            className:
              value && value.$className !== "NSNull" ? value.$className : null,
          });
        }
      }
    } catch (error) {
      result.issues.push(`Engine ${engine.id}: ${error}`);
    }
    result.engines.push(engine);
  }
  for (const [className, type] of [
    ["FlutterMethodChannel", "method"],
    ["FlutterBasicMessageChannel", "message"],
    ["FlutterEventChannel", "event"],
  ] as const) {
    const cls = ObjC.classes[className];
    if (!cls) continue;
    try {
      for (const instance of ObjC.chooseSync(cls)) {
        const ivars = instance.$ivars;
        const name = ivars._name?.toString();
        if (!name) continue;
        const messenger = ivars._messenger ?? ivars._binaryMessenger;
        result.channels.push({
          id: instance.handle.toString(),
          name,
          type,
          codec: ivars._codec?.$className ?? null,
          messenger: messenger?.handle?.toString() ?? null,
        });
      }
    } catch (error) {
      result.issues.push(`${className}: ${error}`);
    }
  }
  result.channels.sort((a, b) => a.name.localeCompare(b.name));
  return result;
}
