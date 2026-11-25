import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rename, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { parseArgs } from "node:util";

const version = "1.5.3";
const bundle = "uk.gleissner.decantra";
const sha256 = "74517803ffc03d8266dffd0f7709b93828300aa9e86365bed4ba25cd7d43ab09";
const url = `https://github.com/chrisgleissner/decantra/releases/download/${version}/decantra-${version}-ios.ipa`;
const cache = join(import.meta.dirname, "..", ".cache", "decantra");
let output: string | undefined;

function run(command: string, args: string[], timeout = 120_000) {
  const result = spawnSync(command, args, {
    encoding: "utf8",
    timeout,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (output) {
    appendFileSync(join(output, "commands.log"),
      `${JSON.stringify([command, ...args])}\n${result.stdout ?? ""}${result.stderr ?? ""}\n`);
  }
  if (result.error) throw new Error(`${command} ${args.join(" ")}: ${result.error.message}`);
  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(" ")}: ${result.stderr || result.stdout || result.signal || result.status}`);
  }
  return result.stdout.trim();
}

function sim(...args: string[]) {
  return run("xcrun", ["simctl", ...args]);
}

function valid(path: string) {
  return existsSync(path) && createHash("sha256").update(readFileSync(path)).digest("hex") === sha256;
}

async function main() {
  const { values } = parseArgs({ options: {
    device: { type: "string" },
    seconds: { type: "string", default: "15" },
    help: { type: "boolean", short: "h" },
    inspect: { type: "boolean", default: false },
  } });
  if (values.help) {
    console.log("Usage: npm run test:unity -- [--device SIMULATOR_UDID] [--seconds 15] [--inspect]\nDownloads pinned Decantra, patches and signs it for Simulator, then tests launch and relaunch.\nRequires Apple Silicon macOS and Xcode with an installed iOS Simulator runtime.\nDefaults to the single booted iOS Simulator. Artifacts: .cache/decantra/run-*\nLeaves the app installed and running; existing Decantra data is retained.");
    return;
  }
  const seconds = Number(values.seconds);
  if (!Number.isInteger(seconds) || seconds < 1 || seconds > 300) {
    throw new Error("--seconds must be an integer between 1 and 300");
  }
  if (process.platform !== "darwin" || process.arch !== "arm64") {
    throw new Error("This test requires Apple Silicon macOS and an ARM64 Node.js runtime");
  }
  const devices = JSON.parse(sim("list", "devices", "available", "--json")) as {
    devices: Record<string, { udid: string; name: string; state: string }[]>;
  };
  const candidates = Object.entries(devices.devices)
    .filter(([runtime]) => runtime.includes(".iOS-"))
    .flatMap(([, list]) => list)
    .filter((device) => values.device ? device.udid === values.device : device.state === "Booted");
  if (candidates.length !== 1) {
    throw new Error("Select an available iOS Simulator with --device UDID, or boot exactly one (xcrun simctl list devices available)");
  }
  const device = candidates[0];
  await mkdir(cache, { recursive: true });
  output = await mkdtemp(join(cache, "run-"));
  console.log(`Artifacts: ${output}`);
  if (device.state !== "Booted") sim("boot", device.udid);
  sim("bootstatus", device.udid, "-b");

  const ipa = join(cache, `decantra-${version}.ipa`);
  if (!valid(ipa)) {
    console.log(`Downloading Decantra ${version}…`);
    const pending = join(output, "download.ipa");
    run("curl", ["--fail", "--location", "--retry", "2", "--connect-timeout", "20", "--max-time", "180", "--output", pending, url], 240_000);
    if (!valid(pending)) throw new Error("Downloaded IPA SHA-256 does not match the pinned release");
    await rename(pending, ipa);
  }
  run("unzip", ["-q", ipa, "-d", output]);
  const app = join(output, "Payload", "Decantra.app");
  const framework = join(app, "Frameworks", "UnityFramework.framework");
  const id = run("/usr/libexec/PlistBuddy", ["-c", "Print :CFBundleIdentifier", join(app, "Info.plist")]);
  if (id !== bundle) throw new Error(`Unexpected bundle identifier: ${id}`);

  console.log("Patching iPhoneOS platform metadata and ad-hoc signing…");
  for (const binary of [join(app, "Decantra"), join(framework, "UnityFramework")]) {
    run("xcrun", ["vtool", "-set-build-version", "7", "15.0", "26.5", "-replace", "-output", binary, binary]);
  }
  for (const dir of [framework, app]) {
    const plist = join(dir, "Info.plist");
    run("plutil", ["-replace", "CFBundleSupportedPlatforms", "-json", '["iPhoneSimulator"]', plist]);
    run("plutil", ["-replace", "DTPlatformName", "-string", "iphonesimulator", plist]);
    run("codesign", ["--force", "--sign", "-", "--timestamp=none", dir]);
  }
  run("codesign", ["--verify", "--deep", "--strict", "--verbose=2", app]);
  sim("install", device.udid, app);
  const installed = sim("get_app_container", device.udid, bundle, "app");
  const phases: { phase: string; pid: number; seconds: number }[] = [];

  for (const phase of ["launch", "relaunch"]) {
    console.log(`Testing ${phase} on ${device.name} for ${seconds}s…`);
    const result = sim("launch", "--terminate-running-process", device.udid, bundle);
    const pid = Number(result.match(/: (\d+)$/)?.[1]);
    if (!Number.isInteger(pid) || pid <= 0) throw new Error(`No PID returned: ${result}`);
    try {
      const end = Date.now() + seconds * 1000;
      do {
        const process = run("ps", ["-p", String(pid), "-o", "comm="]);
        if (process !== join(installed, "Decantra")) throw new Error(`Unexpected process at PID ${pid}: ${process}`);
        await delay(Math.min(1000, Math.max(0, end - Date.now())));
      } while (Date.now() < end);
      run("ps", ["-p", String(pid), "-o", "pid="]);
      sim("io", device.udid, "screenshot", join(output, `${phase}.png`));
    } finally {
      const log = sim("spawn", device.udid, "log", "show", "--last", "10m", "--style", "compact", "--predicate", `process == "Decantra" AND processIdentifier == ${pid}`);
      await writeFile(join(output, `${phase}.log`), log);
    }
    const log = await readFile(join(output, `${phase}.log`), "utf8");
    for (const marker of ["Initialize engine version:", "SceneBootstrap: building runtime UI"]) {
      if (!log.includes(marker)) throw new Error(`${phase}: missing Unity startup marker: ${marker}`);
    }
    phases.push({ phase, pid, seconds });
  }
  if (values.inspect) {
    const { inspect } = await import("./unity-inspection.ts");
    console.log("Testing IL2CPP runtime inspection…");
    const report = await inspect(phases[phases.length - 1].pid);
    await writeFile(join(output, "inspection.json"), JSON.stringify(report, null, 2) + "\n");
  }
  await writeFile(join(output, "result.json"), JSON.stringify({
    status: "passed", version, bundle, url, sha256, device, phases, inspection: values.inspect,
    scope: "Launch, Unity initialization, runtime UI startup, process survival, screenshots, cold relaunch. Gameplay interaction is not tested.",
  }, null, 2) + "\n");
  console.log(`PASS: launch and relaunch. App left running. Evidence: ${output}`);
}

main().catch(async (error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  if (output) await writeFile(join(output, "result.json"), JSON.stringify({ status: "failed", error: message }, null, 2) + "\n");
  console.error(`FAIL: ${message}`);
  process.exitCode = 1;
});
