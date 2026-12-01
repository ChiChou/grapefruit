import { execFileSync } from "node:child_process";
import { copyFile, mkdir } from "node:fs/promises";
import { join } from "node:path";

const root = join(import.meta.dirname, "..");
const source = join(root, "externals", "disasm");
execFileSync("cargo", ["build", "--locked", "--release", "--target", "wasm32-wasip1"], {
  cwd: source, stdio: "inherit",
  env: { ...process.env, RUSTC: execFileSync("rustup", ["which", "--toolchain", "stable", "rustc"], { encoding: "utf8" }).trim() },
});
const output = join(root, "gui", "public", "disasm");
await mkdir(output, { recursive: true });
await copyFile(join(source, "target", "wasm32-wasip1", "release", "igf-disasm.wasm"), join(output, "disasm.wasm"));

await copyFile(join(source, "LICENSE-exarmo"), join(output, "LICENSE-exarmo"));
