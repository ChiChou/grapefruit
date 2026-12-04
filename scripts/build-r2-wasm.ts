import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import {
  copyFile,
  mkdir,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { need } from "./lib.ts";

const root = join(import.meta.dirname, "..");
const build = join(root, ".r2-wasm");
const source = join(build, "radare2");
const output = join(root, "radare2.wasm");
const marker = join(root, ".r2-wasm-id");
const revision = 3;

const r2 = {
  version: "6.1.2",
  commit: "fe5b09706cf30e4593821b1b2dc1bfe1b8c00735",
};

const id = `${r2.version}-r${revision}-dex`;

function run(argv: string[], cwd = root, env = process.env) {
  const [command, ...args] = argv;
  const result = spawnSync(command, args, {
    cwd,
    env,
    stdio: "inherit",
    shell: false,
  });

  if (result.error) throw result.error;
  if (result.status) {
    throw new Error(`${argv.join(" ")} exited with code ${result.status}`);
  }
}

function read(argv: string[], cwd = root) {
  const [command, ...args] = argv;
  const result = spawnSync(command, args, {
    cwd,
    encoding: "utf8",
    shell: false,
  });

  if (result.error) throw result.error;
  if (result.status) {
    throw new Error(result.stderr.trim() || `${argv.join(" ")} failed`);
  }
  return result.stdout.trim();
}

async function prepareSource() {
  await rm(source, { recursive: true, force: true });
  await mkdir(build, { recursive: true });
  run([need("git"), "init", source]);
  run(
    [need("git"), "remote", "add", "origin", "https://github.com/radareorg/radare2.git"],
    source,
  );
  run([need("git"), "fetch", "--depth", "1", "origin", r2.commit], source);
  run([need("git"), "checkout", "--detach", "FETCH_HEAD"], source);

  const actual = read([need("git"), "rev-parse", "HEAD"], source);
  if (actual !== r2.commit) {
    throw new Error(`radare2 ${r2.version} resolved to ${actual}; expected ${r2.commit}`);
  }

  await copyFile(join(root, "scripts", "r2-plugins.cfg"), join(source, "dist", "plugins-cfg", "plugins.wasi.cfg"));

  const wasiScript = join(source, "sys", "wasi-api.sh");
  const wasiSource = await readFile(wasiScript, "utf8");
  const allTools = "make -s -j${MAKE_JOBS} || exit 1";
  const radare2Only = [
    "make -s plugins.cfg libr/include/r_version.h || exit 1",
    "make -s -j${MAKE_JOBS} -C shlr sdbs || exit 1",
    "make -s -j${MAKE_JOBS} -C shlr/zip || exit 1",
    "make -s -j${MAKE_JOBS} -C libr/util || exit 1",
    "make -s -j${MAKE_JOBS} -C libr/socket || exit 1",
    "make -s -j${MAKE_JOBS} -C shlr || exit 1",
    "make -s -j${MAKE_JOBS} -C libr || exit 1",
    "make -s -C binr/radare2 || exit 1",
  ].join("\n");
  if (!wasiSource.includes(allTools)) {
    throw new Error("Unable to limit the radare2 WASI build targets");
  }
  await writeFile(wasiScript, wasiSource.replace(allTools, radare2Only));


}

async function main() {
  if (process.platform === "win32") {
    throw new Error("The custom radare2 WASI build currently requires a Unix shell");
  }

  if (
    existsSync(output) &&
    existsSync(marker) &&
    (await readFile(marker, "utf8")).trim() === id
  ) {
    console.log(`[r2-wasm] ${id} already built`);
    return;
  }

  need("sh");
  need("make");
  need("zip");
  await prepareSource();

  console.log(`[r2-wasm] building ${id}`);
  const wasiRoot = join(root, "wasi");
  const machine = read([need("uname"), "-m"]);
  const os = process.platform === "darwin" ? "macos" : "linux";
  const wasiSdk = join(wasiRoot, `wasi-sdk-29.0-${machine}-${os}`);
  const wasiSysroot = join(wasiRoot, "wasi-sysroot-29.0");
  run([need("sh"), "sys/wasi-api.sh"], source, {
    ...process.env,
    CAPSTONE_ARCHS: "arm aarch64 x86",
    WASI_ROOT: wasiRoot,
    WASI_SDK: wasiSdk,
    WASI_SYSROOT: wasiSysroot,
    CC: `${join(wasiSdk, "bin", "clang")} --sysroot=${wasiSysroot} -DHAVE_PTHREAD=0 -D_WASI_EMULATED_SIGNAL -D_WASI_EMULATED_MMAN -DHAVE_PTY=0 -DR2_NO_LONG_DOUBLE=1`,
  });

  const wasm = join(source, `radare2-${r2.version}-wasi-api`, "radare2.wasm");
  if (!existsSync(wasm)) throw new Error(`radare2 build did not produce ${wasm}`);
  await copyFile(wasm, output);
  await writeFile(marker, id + "\n");
  console.log(`[r2-wasm] wrote ${output}`);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
