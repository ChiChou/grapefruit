import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import { spawn, execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import frida from "frida";

const [deviceId, pidArg] = process.argv.slice(2);
if ((deviceId && !pidArg) || (pidArg && (!/^\d+$/.test(pidArg) || Number(pidArg) <= 0))) {
  throw new Error("Usage: node scripts/test-jsc.ts [DEVICE PID]");
}
const dir = await mkdtemp(`${tmpdir()}/igf-jsc-`);
let child: ReturnType<typeof spawn> | undefined;
let session: frida.Session | undefined;
let script: frida.Script | undefined;
let device: frida.Device | undefined;
let initialized = false;
const deadline = setTimeout(() => { child?.kill(); console.error("JavaScriptCore bridge test timed out"); process.exit(2); }, 30000);
try {
  if (!deviceId) {
    await writeFile(`${dir}/main.m`, '#import <Foundation/Foundation.h>\n#include <unistd.h>\nint main() { @autoreleasepool { [NSObject new]; while (1) sleep(60); } return 0; }\n');
    execFileSync("clang", ["-framework", "Foundation", `${dir}/main.m`, "-o", `${dir}/fixture`]);
    child = spawn(`${dir}/fixture`, [], { stdio: "inherit" });
    await new Promise<void>((resolve, reject) => { child!.once("spawn", resolve); child!.once("error", reject); });
    session = await frida.attach(child.pid!);
  } else {
    device = await frida.getDevice(deviceId);
    console.log(`Attaching to test fixture PID ${pidArg}`);
    session = await device.attach(Number(pidArg));
  }
  session.detached.connect((reason, crash) => { console.error("Detached:", reason, crash?.summary ?? ""); });
  script = await session.createScript(await readFile(new URL("../agent/dist/test-jsc.js", import.meta.url), "utf8"));
  script.message.connect((message) => { if (message.type === "error") console.error(message); });
  console.log("Loading JSContext probe");
  await script.load();
  const api = script.exports;
  console.log("Creating isolated JSContext");
  const handle = await api.initialize();
  initialized = true;
  console.log("Testing live values and lazy properties");
  const root = await api.evaluate(handle, 'var reads = 0; var item = { count: 1, get secret() { reads++; return 42; } }; item.self = item; item');
  assert.equal(root.exception, false);
  await api.evaluate(handle, "item.count = 2");
  const page = await api.properties(handle, root.value.id, 0);
  assert.equal(page.items.find((p: any) => p.name === "count").value.description, "2");
  assert.equal(page.items.find((p: any) => p.name === "self").value.id, root.value.id);
  assert.equal((await api.evaluate(handle, "reads")).value.description, "0");
  assert.equal((await api.getter(handle, root.value.id, JSON.stringify("secret"), false)).value.description, "42");
  assert.equal((await api.evaluate(handle, "reads")).value.description, "1");
  assert.equal((await api.evaluate(handle, 'throw new Error("expected")')).exception, true);
  assert.equal((await api.evaluate(handle, "2 + 2")).value.description, "4");
  console.log("Testing full Unicode values");
  const long = await api.evaluate(handle, '"α😀".repeat(500)');
  assert.equal(long.value.description, "α😀".repeat(66) + "α");
  console.log("Reading full paired Unicode value");
  assert.equal(JSON.parse((await api.valueText(handle, long.value.id)).text), "α😀".repeat(500));
  console.log("Evaluating lone surrogate");
  const lone = await api.evaluate(handle, '"\\ud800"');
  console.log("Reading full lone surrogate value");
  assert.equal(JSON.parse((await api.valueText(handle, lone.value.id)).text), "\ud800");
  console.log("Releasing retained values");
  await api.clearValues(handle);
  await assert.rejects(api.properties(handle, root.value.id, 0), /expired/);
  await api.dispose();
  initialized = false;

} finally {
  clearTimeout(deadline);
  if (initialized) await script?.exports.dispose().catch(() => {});
  await script?.unload().catch(() => {});
  await session?.detach();
  child?.kill();
  await rm(dir, { recursive: true, force: true });
}

if (device) {
  await new Promise((resolve) => setTimeout(resolve, 500));
  assert.ok((await device.enumerateProcesses()).some((process) => process.pid === Number(pidArg)), "Fixture exited after probe cleanup");
}
console.log("Native JavaScriptCore bridge passed: evaluation, live mutation, getters, cycles, exceptions, full strings, released references and cleanup.");
