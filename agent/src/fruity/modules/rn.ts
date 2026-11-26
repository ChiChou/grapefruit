import { script as trafficScript, type Traffic, type TrafficAction } from "@/common/rn-traffic.js";
import ObjC from "frida-objc-bridge";
import {
  type RNArch,
  type RNInstance,
  sendHermesByteCode,
  createCallbackContext,
} from "@/common/hermes.js";
import { unlink } from "@/lib/file.js";
import { NSData, NSURL } from "../typings.js";
import { getTracker } from "@/fruity/lib/weak.js";
import { libraries, type Method, type ReactDetails } from "@/common/runtime.js";

const CLASS_NAMES: Record<RNArch, string> = {
  legacy: "RCTCxxBridge",
  bridgeless: "RCTInstance",
};

const interceptors: InvocationListener[] = [];
const cb = createCallbackContext();
let injecting = false;

function attachBundle(
  method: ObjC.ObjectMethod | undefined,
  callbacks: InvocationListenerCallbacks,
) {
  if (!method) return;
  interceptors.push(Interceptor.attach(method.implementation, callbacks));
}

function hookBundleLoader() {
  const { RCTJavaScriptLoader } = ObjC.classes;
  if (!RCTJavaScriptLoader) return;

  attachBundle(
    RCTJavaScriptLoader[
      "+ attemptSynchronousLoadOfBundleAtURL:sourceLength:error:"
    ],
    {
      onEnter(args) {
        if (args[2].isNull()) return;
        this.url = new ObjC.Object(args[2]).toString();
      },
      onLeave(retval) {
        if (retval.isNull() || injecting) return;
        const data = new ObjC.Object(retval) as NSData;
        const len = data.length();
        if (len)
          sendHermesByteCode(this.url, ArrayBuffer.wrap(data.bytes(), len));
      },
    },
  );
}

function hookLegacyBundleExec() {
  const { RCTCxxBridge } = ObjC.classes;
  if (!RCTCxxBridge) return;

  attachBundle(RCTCxxBridge["- executeSourceCode:withSourceURL:sync:"], {
    onEnter(args) {
      if (args[2].isNull() || args[3].isNull() || injecting) return;
      const data = new ObjC.Object(args[2]) as NSData;
      const url = new ObjC.Object(args[3]) as NSURL;
      const len = data.length();
      if (len)
        sendHermesByteCode(url.toString(), ArrayBuffer.wrap(data.bytes(), len));
    },
  });

  attachBundle(RCTCxxBridge["- executeApplicationScript:url:async:"], {
    onEnter(args) {
      if (injecting) return;
      const nsData = new ObjC.Object(args[2]);
      const url = new ObjC.Object(args[3]);
      const len = nsData.length() as number;
      if (len > 0) {
        sendHermesByteCode(
          url.toString(),
          ArrayBuffer.wrap(nsData.bytes(), len),
        );
      }
    },
  });
}

function ensureCallbackHook() {
  const { RCTAlertManager } = ObjC.classes;
  const method = RCTAlertManager["- alertWithArgs:callback:"];
  const original = method.implementation;
  method.implementation = ObjC.implement(
    method,
    function (
      handle: NativePointer,
      selector: NativePointer,
      args: NativePointer,
      callback: NativePointer,
    ) {
      const message = new ObjC.Object(args.readPointer())
        .objectForKey_("message")
        .toString();
      console.debug(`React Native alert(${message})`);
      if (cb.parseCallback(message)) return;
      return original(handle, selector, args, callback);
    },
  );
  console.log('replaced RCTAlertManager["- alertWithArgs:callback:"]');
}

export function arch() {
  return {
    legacy: CLASS_NAMES.legacy in ObjC.classes,
    bridgeless: CLASS_NAMES.bridgeless in ObjC.classes,
  };
}

export function list(): RNInstance[] {
  const results: RNInstance[] = [];
  for (const [arch, className] of Object.entries(CLASS_NAMES) as [
    RNArch,
    string,
  ][]) {
    const cls = ObjC.classes[className];
    if (!cls) continue;
    ObjC.choose(cls, {
      onMatch(instance) {
        const handle = instance.handle.toString();
        getTracker().put(handle, instance);
        results.push({ className, arch, handle });
      },
      onComplete() {},
    });
  }
  return results;
}

export function inspect(handle: string, architecture: RNArch): ReactDetails {
  const instance = getTracker().get(handle);
  if (
    instance.$className !== CLASS_NAMES[architecture] &&
    !instance.isKindOfClass_(ObjC.classes[CLASS_NAMES[architecture]])
  )
    throw new Error("React Native instance changed");
  const result: ReactDetails = {
    bundle: null,
    engine:
      libraries(/hermes|JavaScriptCore/i)
        .map((m) => m.name)
        .join(", ") || null,
    modules: [],
    issues: [],
  };
  try {
    const manager =
      architecture === "legacy"
        ? instance
        : instance.$ivars._bridgeModuleDecorator?.bundleManager();
    result.bundle = manager?.bundleURL()?.toString() ?? null;
  } catch {
    result.issues.push("Bundle URL unavailable in this runtime");
  }
  let classes: ObjC.Object[] = [];
  try {
    const address = Module.findGlobalExportByName("RCTGetModuleClasses");
    const array =
      architecture === "legacy" && "- moduleClasses" in instance
        ? instance.moduleClasses()
        : address
          ? new ObjC.Object(new NativeFunction(address, "pointer", [])())
          : null;
    if (array) {
      for (let i = 0; i < Math.min(Number(array.count()), 4096); i++)
        classes.push(array.objectAtIndex_(i));
    } else {
      const appPath = ObjC.classes.NSBundle.mainBundle()
        .bundlePath()
        .toString();
      const names = Object.values(
        ObjC.enumerateLoadedClassesSync({
          ownedBy: new ModuleMap((m) => m.path.startsWith(appPath)),
        }),
      ).flat();
      const protocols = [
        ObjC.protocols.RCTBridgeModule,
        ObjC.protocols.RCTTurboModule,
      ].filter(Boolean);
      classes = names
        .map((name) => ObjC.classes[name])
        .filter((cls) =>
          protocols.some((protocol) =>
            cls.conformsToProtocol_(protocol.handle),
          ),
        );
    }
    const manager =
      architecture === "legacy"
        ? instance
        : instance.$ivars._turboModuleManager;
    for (const cls of classes) {
      const className = cls.$className;
      const name = (
        ("+ moduleName" in cls ? cls.moduleName()?.toString() : null) ||
        className
      ).replace(/^(RCT|RK)/, "");
      let initialized: boolean | null = null;
      try {
        if (manager && "- moduleIsInitialized:" in manager)
          initialized = !!manager.moduleIsInitialized_(
            architecture === "legacy" ? cls : Memory.allocUtf8String(name),
          );
      } catch {}
      result.modules.push({ name, className, initialized });
    }
  } catch (error) {
    result.issues.push(`Module inventory: ${error}`);
  }
  result.modules.sort((a, b) => a.name.localeCompare(b.name));
  return result;
}

export function methods(className: string): Method[] {
  const cls = ObjC.classes[className];
  if (!cls) throw new Error("Class no longer available");
  return cls.$ownMethods
    .filter((name) => name.startsWith("- "))
    .map((name) => ({ name, signature: cls[name].types }))
    .sort((a, b) => a.name.localeCompare(b.name));
}

export function inject(
  handle: string,
  arch: RNArch,
  script: string,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const className = CLASS_NAMES[arch];
    const cls = ObjC.classes[className];
    if (!cls) {
      reject(new Error("Class not found: " + className));
      return;
    }

    const instance = getTracker().get(handle);
    const { id, path } = cb.prepare(script);
    console.log(`[rn.inject] ${arch} id=${id} path=${path}`);

    ensureCallbackHook();
    cb.register(id, (result) => {
      unlink(path);
      resolve(result);
    });

    injecting = true;
    try {
      if (arch === "legacy") {
        const nsData = ObjC.classes.NSData.dataWithContentsOfFile_(path);
        const nsURL = ObjC.classes.NSURL.fileURLWithPath_(path);
        instance["- enqueueApplicationScript:url:onComplete:"](
          nsData,
          nsURL,
          NULL,
        );
      } else {
        const sel = ["- _loadJSBundle:", "- loadJSBundle:"].find(
          (s) => s in cls,
        );
        if (!sel) {
          cb.cleanup(id, path);
          reject(new Error("No loadJSBundle method found on " + className));
          return;
        }
        instance[sel](ObjC.classes.NSURL.fileURLWithPath_(path));
      }
    } finally {
      injecting = false;
    }
  });
}

setImmediate(() => {
  hookBundleLoader();
  hookLegacyBundleExec();
});

export async function traffic(handle: string, arch: RNArch, action: TrafficAction = "read"): Promise<Traffic> {
  if (arch !== "legacy") return { available: false, active: false, expires: 0, dropped: 0, items: [], reason: "Bridgeless/JSI capture is not supported by the legacy bridge observer." };
  const result = JSON.parse(await inject(handle, arch, trafficScript(action)));
  if (result?.error) throw new Error(result.error);
  if (!result || !Array.isArray(result.items)) throw new Error("Unexpected bridge capture response");
  return result;
}
