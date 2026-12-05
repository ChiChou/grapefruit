import type { SpawnOptions, Device } from "frida";

import frida from "./lib/xvii.ts";
import env from "./lib/env.ts";
import { agent } from "./lib/assets.ts";
import { check as isRestrictedBundle } from "./lib/regulation.ts";
import { Writer } from "./lib/log.ts";
import { fnv1a } from "./lib/hash.ts";
import { NSURLStore } from "./lib/store/nsurl.ts";
import { HttpStore } from "./lib/store/http.ts";
import { HookStore } from "./lib/store/hooks.ts";
import { CryptoStore } from "./lib/store/crypto.ts";
import { FlutterStore } from "./lib/store/flutter.ts";
import { JNIStore } from "./lib/store/jni.ts";
import { XPCStore } from "./lib/store/xpc.ts";
import { HermesStore } from "./lib/store/hermes.ts";
import { PrivacyStore } from "./lib/store/privacy.ts";
import { setup as setupRelay } from "./relay.ts";
import type {
  Platform,
  SessionParams,
  SessionSocket,
  SessionStores,
} from "./types.ts";

const manager = frida.getDeviceManager();

export { manager };

export async function resolveAppPid(
  device: Device,
  bundleId: string,
  platform: Platform,
  action?: SessionParams["action"],
): Promise<number> {
  const match = await device.enumerateApplications({
    identifiers: [bundleId],
    scope: frida.Scope.Full,
  });

  const app = match.at(0);
  if (!app) throw new Error(`Application ${bundleId} not found on device`);

  if (action === "attach") {
    if (!app.pid) throw new Error(`Application ${bundleId} is no longer running`);
    return app.pid;
  }
  if (action !== "launch" && app.pid > 0) {
    if (platform !== "fruity") return app.pid;
    const frontmost = await device.getFrontmostApplication();
    if (frontmost?.pid === app.pid) return app.pid;
  }
  if (action === "launch" && app.pid > 0) await device.kill(app.pid);

  const devParams = await device.querySystemParameters();
  const opt: SpawnOptions = {};

  if (platform === "fruity") {
    if (devParams.access === "full" && devParams.os.id === "ios") {
      opt.env = {
        DISABLE_TWEAKS: "1", // workaround for ellekit crash
      };
    }
  }

  return device.spawn(bundleId, opt);
}

function rpcErrorMessage(ns: string, method: string, err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err);
  return `RPC method ${ns}.${method} failed: ${msg}`;
}

function setupSocketHandlers(
  socket: SessionSocket,
  script: Awaited<
    ReturnType<typeof import("frida").Session.prototype.createScript>
  >,
  session: Awaited<ReturnType<typeof import("frida").Device.prototype.attach>>,
  logger: Writer,
) {
  session.detached.connect((reason, crash) => {
    console.error("session detached:", reason, crash);
    switch (reason) {
      case frida.SessionDetachReason.ApplicationRequested:
        break;
      case frida.SessionDetachReason.DeviceLost:
        console.error("device lost");
        break;
      case frida.SessionDetachReason.ProcessTerminated:
      case frida.SessionDetachReason.ProcessReplaced:
        console.error("process was terminated or replaced");
    }
    socket.emit("detached", reason as string);
    socket.disconnect(true);
  });

  socket
    .on("rpc", (ns, method, args, ack) => {
      if (
        typeof ns !== "string" ||
        typeof method !== "string" ||
        !Array.isArray(args)
      ) {
        console.warn(`invalid RPC call ${ns}.${method}, dropping`, args);
        return;
      }

      console.info(`RPC method: ${ns}.${method}`, ...args);
      script.exports
        .invoke(ns, method, args)
        .then(
          (result) => ack(null, result),
          (err: Error) => {
            console.error(`RPC method ${method} failed:`, err);
            ack(rpcErrorMessage(ns, method, err), null);
          },
        )
        .catch((err: Error) => {
          console.error(`RPC method ${method} failed:`, err);
          ack(rpcErrorMessage(ns, method, err), null);
        });
    })
    .on("eval", (source, name, ack) => {
      console.info(`evaluating script: ${name}`);
      script.exports
        .invoke("script", "evaluate", [source, name])
        .then((result: unknown) => ack(null, result))
        .catch((err: Error) =>
          ack(rpcErrorMessage("script", "evaluate", err), null),
        );
    })
    .on("clearLog", (type, ack) => {
      logger
        .empty(type)
        .then(() => ack(null, true))
        .catch((err) => ack(rpcErrorMessage("log", "clearLog", err), null));
    })
    .on("disconnect", () => {
      console.info("socket disconnected");
      script
        .unload()
        .finally(() => session.detach())
        .finally(() => logger.close());
    });
}

export function parse(query: Record<string, unknown>): SessionParams | null {
  const { device, platform, mode, bundle, pid, name, action } = query;
  if (action !== undefined && action !== "attach" && action !== "launch") return null;

  if (typeof device !== "string") return null;
  if (platform !== "fruity" && platform !== "droid") return null;
  if (mode !== "app" && mode !== "daemon") return null;

  if (mode === "app" && typeof bundle !== "string") return null;
  if (mode === "daemon" && typeof pid !== "string") return null;

  return {
    action,
    deviceId: device,
    platform: platform as Platform,
    mode: mode as "app" | "daemon",
    bundle: mode === "app" ? (bundle as string) : undefined,
    pid: mode === "daemon" ? parseInt(pid as string, 10) : undefined,
    name: typeof name === "string" ? name : undefined,
  };
}

export async function connect(socket: SessionSocket, params: SessionParams) {
  const {
    platform,
    mode,
    deviceId,
    bundle,
    pid: targetPid,
    name: processName,
  } = params;
  const device = await manager.getDeviceById(deviceId, env.timeout);

  let pid: number;
  if (mode === "app") {
    if (!bundle) throw new Error("bundle is required for app mode");

    if (isRestrictedBundle(bundle)) {
      socket.emit("denied");
      setTimeout(() => socket.disconnect(true), 100);
      return;
    }

    pid = await resolveAppPid(device, bundle, platform, params.action);
  } else {
    if (!targetPid) throw new Error("pid is required for daemon mode");
    pid = targetPid;
  }

  const session = await device.attach(pid);

  if (mode === "app") {
    await device.resume(pid).catch(() => {});
  }

  // Compute project identifier
  let identifier: string;
  if (mode === "app") {
    identifier = bundle!;
  } else {
    const pname = processName || `pid`;
    identifier = `${pname}-${fnv1a(pname + pid)}`;
  }

  // Create store instances
  const stores: SessionStores = {
    nsurl: new NSURLStore(deviceId, identifier),
    http: new HttpStore(deviceId, identifier),
    hooks: new HookStore(deviceId, identifier),
    crypto: new CryptoStore(deviceId, identifier),
    flutter: new FlutterStore(deviceId, identifier),
    jni: new JNIStore(deviceId, identifier),
    xpc: new XPCStore(deviceId, identifier),
    hermes: new HermesStore(deviceId, identifier),
    privacy: new PrivacyStore(deviceId, identifier),
  };

  const logHandles = await Writer.open(deviceId, identifier);
  const script = await session.createScript(await agent(platform));

  setupRelay(socket, script, logHandles, stores);
  setupSocketHandlers(socket, script, session, logHandles);

  await script.load();

  socket.emit("ready", session.pid);
}
