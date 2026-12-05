import type { SpawnOptions, Device } from "frida";
import frida from "./xvii.ts";
import type { Platform, SessionParams } from "../types.ts";

export async function resolve(
  device: Device,
  bundleId: string,
  platform: Platform,
  action?: SessionParams["action"],
): Promise<{ pid: number; spawned: boolean }> {
  const match = await device.enumerateApplications({
    identifiers: [bundleId],
    scope: frida.Scope.Full,
  });

  const app = match.at(0);
  if (!app) throw new Error(`Application ${bundleId} not found on device`);

  if (action === "attach") {
    if (!app.pid) throw new Error(`Application ${bundleId} is no longer running`);
    return { pid: app.pid, spawned: false };
  }
  if (action !== "launch" && app.pid > 0) {
    if (platform !== "fruity") return { pid: app.pid, spawned: false };
    const frontmost = await device.getFrontmostApplication();
    if (frontmost?.pid === app.pid) return { pid: app.pid, spawned: false };
  }
  if (app.pid > 0) await device.kill(app.pid);

  const devParams = await device.querySystemParameters();
  const opt: SpawnOptions = {};

  if (platform === "fruity") {
    if (devParams.access === "full" && devParams.os.id === "ios") {
      opt.env = {
        DISABLE_TWEAKS: "1", // workaround for ellekit crash
      };
    }
  }

  return { pid: await device.spawn(bundleId, opt), spawned: true };
}

