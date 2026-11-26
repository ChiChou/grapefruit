import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { inspect } from "./unity-inspection.ts";

const { values } = parseArgs({
  options: {
    device: { type: "string" },
    help: { type: "boolean" },
    snapshots: { type: "string", default: "0" },
  },
});
if (values.help) {
  console.log(`Usage: npm run test:unity:android -- --device ADB_SERIAL [--snapshots COUNT]
Installs pinned Decantra and checks launch and metadata inspection.
Optional heap experiments accept 1–20 captures. Leaves the app installed.
Requires adb and a matching Frida server on the device.`);
  process.exit(0);
}
if (!values.device) throw new Error("--device is required");
const snapshots = Number(values.snapshots);
if (!Number.isInteger(snapshots) || snapshots < 0 || snapshots > 20)
  throw new Error("--snapshots must be 0–20");

const version = "1.5.3";
const hash = "2dc9d004162c01873bcb103d91d069387b910d8886b7d76572cf3950be8a9aa7";
const dir = fileURLToPath(new URL("../.cache/decantra/android/", import.meta.url));
const report = `${dir}run-${Date.now()}/`;
await mkdir(report, { recursive: true });
const apk = `${dir}decantra-${version}.apk`;

function run(command: string, args: string[]) {
  const result = spawnSync(command, args, {
    encoding: "utf8", timeout: 240000, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error || result.status !== 0)
    throw new Error(`${command}: ${result.error ?? (result.stderr || result.stdout)}`);
  return result.stdout.trim();
}
const adb = (...args: string[]) => run("adb", ["-s", values.device!, ...args]);
async function valid() {
  try {
    return createHash("sha256").update(await readFile(apk)).digest("hex") === hash;
  } catch { return false; }
}
if (!await valid()) {
  run("curl", ["-fL", "--max-time", "180", "-o", apk,
    `https://github.com/chrisgleissner/decantra/releases/download/${version}/decantra-${version}-android.apk`]);
}
if (!await valid()) throw new Error("APK checksum mismatch");
console.log(adb("install", "-r", apk));
const bundle = "uk.gleissner.decantra";
adb("shell", "monkey", "-p", bundle, "-c", "android.intent.category.LAUNCHER", "1");
await new Promise((resolve) => setTimeout(resolve, 10000));
const pid = Number(adb("shell", "pidof", bundle));
if (!Number.isInteger(pid) || pid <= 0)
  throw new Error("Unity app did not remain running with a single PID");
await writeFile(`${report}memory-before.txt`, adb("shell", "dumpsys", "meminfo", bundle));
try {
  // Version read from this pinned APK's assets/bin/Data/globalgamemanagers.
  const result = await inspect(pid, values.device, {
    version: "6000.3.5f2", snapshots,
    sample: async (index) => {
      if (Number(adb("shell", "pidof", bundle)) !== pid)
        throw new Error(`Unity process changed after capture ${index + 1}`);
      await writeFile(`${report}memory-capture-${index + 1}.txt`, adb("shell", "dumpsys", "meminfo", bundle));
    },
  });
  if (Number(adb("shell", "pidof", bundle)) !== pid)
    throw new Error("Unity process changed during inspection");
  await new Promise((resolve) => setTimeout(resolve, 5000));
  if (Number(adb("shell", "pidof", bundle)) !== pid)
    throw new Error("Unity process changed after inspection");
  await writeFile(`${report}memory-after.txt`, adb("shell", "dumpsys", "meminfo", bundle));
  await writeFile(`${report}inspection.json`, JSON.stringify({
    device: values.device, version, hash, pid, ...result,
  }, null, 2));
  console.log(`PASS: ${result.assemblies.length} assemblies, ${result.gameClasses.length} game classes. Evidence: ${report}`);
} catch (error) {
  await writeFile(`${report}failure.txt`, String(error));
  throw error;
}
