import { script as trafficScript, type Traffic, type TrafficAction } from "@/common/rn-traffic.js";
import Java from "frida-java-bridge";
import { perform } from "@/common/hooks/java.js";
import {
  type RNArch,
  type RNInstance,
  sendHermesByteCode,
  createCallbackContext,
} from "@/common/hermes.js";
import { readFile, unlink } from "@/lib/file.js";
import { getTracker } from "@/droid/lib/weak.js";
import { libraries, type Method, type ReactDetails } from "@/common/runtime.js";
import { field, items } from "@/droid/lib/inspect.js";

const CLASS_NAMES: Record<RNArch, string> = {
  legacy: "com.facebook.react.bridge.CatalystInstanceImpl",
  bridgeless: "com.facebook.react.runtime.ReactInstance",
};

let injecting = false;
const cb = createCallbackContext();
let callbackHooked = false;
function hookBundleLoader() {
  try {
    const CatalystInstanceImpl = Java.use(CLASS_NAMES.legacy);
    CatalystInstanceImpl.loadScriptFromFile.implementation = function (
      fileName: string,
      sourceURL: string,
      loadSynchronously: boolean,
    ) {
      if (!injecting && fileName) {
        const bytes = readFile(fileName);
        if (bytes) sendHermesByteCode(fileName, bytes);
      }
      return this.loadScriptFromFile(fileName, sourceURL, loadSynchronously);
    };
  } catch {}
}

function ensureCallbackHook() {
  if (callbackHooked) return;
  callbackHooked = true;

  const DialogModule = Java.use(
    "com.facebook.react.modules.dialog.DialogModule",
  );
  DialogModule.showAlert.implementation = function (
    opt: Java.Wrapper,
    errorCallback: Java.Wrapper,
    actionCallback: Java.Wrapper,
  ) {
    const msg = opt.getString("message");
    if (msg && cb.parseCallback(msg.toString())) return;
    return this.showAlert(opt, errorCallback, actionCallback);
  };
}

function hashcode(instance: Java.Wrapper): string {
  return String(Java.use("java.lang.System").identityHashCode(instance));
}

export function arch() {
  return perform(() => {
    const result = { legacy: false, bridgeless: false };
    try {
      Java.use(CLASS_NAMES.legacy);
      result.legacy = true;
    } catch {}
    try {
      Java.use(CLASS_NAMES.bridgeless);
      result.bridgeless = true;
    } catch {}
    return result;
  });
}

export function list() {
  return perform(() => {
    const results: RNInstance[] = [];
    for (const [arch, className] of Object.entries(CLASS_NAMES) as [
      RNArch,
      string,
    ][]) {
      try {
        Java.choose(className, {
          onMatch(instance) {
            const handle = hashcode(instance);
            getTracker().put(handle, instance);
            results.push({ className, arch, handle });
          },
          onComplete() {},
        });
      } catch {}
    }
    return results;
  });
}

export function inspect(handle: string, architecture: RNArch): ReactDetails {
  return perform(() => {
    const instance = getTracker().get(handle);
    const result: ReactDetails = {
      bundle: null,
      engine:
        libraries(/hermes|jsc/i)
          .map((m) => m.name)
          .join(", ") || null,
      modules: [],
      issues: [],
    };
    try {
      const context =
        architecture === "legacy"
          ? instance
          : field(instance, "mContext", "context");
      result.bundle = context?.getSourceURL()?.toString() ?? null;
    } catch {
      result.issues.push("Bundle URL unavailable in this runtime");
    }
    try {
      if (architecture === "legacy") {
        const registry = field(instance, "mNativeModuleRegistry");
        const modules = registry && field(registry, "mModules", "modules");
        if (!modules) throw new Error("Native module registry unavailable");
        for (const holder of items(modules.values())) {
          const module = field(holder, "mModule", "internalModule");
          const initialized =
            typeof holder.hasInstance === "function"
              ? !!holder.hasInstance()
              : !!module;
          result.modules.push({
            name: holder.getName().toString(),
            className: module?.$className ?? holder.getClassName().toString(),
            initialized,
          });
        }
      } else {
        for (const module of items(instance.getNativeModules()))
          result.modules.push({
            name: module.getName().toString(),
            className: module.$className,
            initialized: true,
          });
      }
    } catch (error) {
      result.issues.push(`Module inventory: ${error}`);
    }
    result.modules.sort((a, b) => a.name.localeCompare(b.name));
    return result;
  });
}

export function methods(className: string): Method[] {
  return perform(() => {
    const cls = Java.use(className);
    const result: Method[] = [];
    for (
      let type = cls.class;
      type && type.getName().toString() !== "java.lang.Object";
      type = type.getSuperclass()
    ) {
      for (const method of type.getDeclaredMethods()) {
        if (
          method
            .getDeclaredAnnotations()
            .some(
              (annotation: Java.Wrapper) =>
                annotation.annotationType().getName().toString() ===
                "com.facebook.react.bridge.ReactMethod",
            )
        ) {
          result.push({
            name: method.getName().toString(),
            signature: method.toGenericString().toString(),
          });
        }
      }
    }
    return result.sort((a, b) => a.name.localeCompare(b.name));
  });
}

export function inject(
  handle: string,
  arch: RNArch,
  script: string,
): Promise<string> {
  return perform(() => {
    const instance = getTracker().get(handle);
    const { id, path } = cb.prepare(script);

    ensureCallbackHook();
    const promise = new Promise<string>((resolve) => cb.register(id, resolve));

    injecting = true;
    try {
      const url = "file://" + path;
      if (arch === "bridgeless") {
        instance.loadJSBundleFromFile(path, url);
      } else {
        instance.loadScriptFromFile(path, url, false);
      }
    } finally {
      injecting = false;
    }

    unlink(path);
    return promise;
  });
}

if (Java.available) perform(() => {
  hookBundleLoader();
});

export async function traffic(handle: string, arch: RNArch, action: TrafficAction = "read"): Promise<Traffic> {
  if (arch !== "legacy") return { available: false, active: false, expires: 0, dropped: 0, items: [], reason: "Bridgeless/JSI capture is not supported by the legacy bridge observer." };
  const result = JSON.parse(await inject(handle, arch, trafficScript(action)));
  if (result?.error) throw new Error(result.error);
  if (!result || !Array.isArray(result.items)) throw new Error("Unexpected bridge capture response");
  return result;
}
