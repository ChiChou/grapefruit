import { execFileSync } from "node:child_process";
import { copyFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { need } from "./lib.ts";

const root = join(import.meta.dirname, "..");
const source = join(root, "externals", "hermes");
execFileSync(need("cargo"), ["build", "--locked", "--release", "--target", "wasm32-wasip1"], {
  cwd: source, stdio: "inherit",
  env: { ...process.env, RUSTC: execFileSync(need("rustup"), ["which", "--toolchain", "stable", "rustc"], { encoding: "utf8" }).trim(), RUSTFLAGS: "-C link-arg=-zstack-size=16777216" },
});
const output = join(root, "gui", "public", "hermes");
await mkdir(output, { recursive: true });
await copyFile(join(source, "target", "wasm32-wasip1", "release", "igf-hermes.wasm"), join(output, "hermes.wasm"));
await copyFile(join(source, "LICENSE"), join(output, "LICENSE"));
