import assert from "node:assert/strict";
import frida from "../../lib/xvii.ts";

export const deviceId = process.env.UDID;
export const live = { skip: deviceId ? false : "Set UDID to run against a connected iOS device" };

export async function target() {
  assert(deviceId, "UDID is required");
  const device = await frida.getDevice(deviceId);
  const bundle = process.env.TEST_BUNDLE ?? "dev.igf.fixture";
  const apps = await device.enumerateApplications({ identifiers: [bundle] });
  const app = apps.find((entry) => entry.identifier === bundle);
  assert(app?.pid, `Start ${bundle} on ${deviceId}, or set TEST_BUNDLE to a running test app`);
  return { device, pid: app.pid };
}
