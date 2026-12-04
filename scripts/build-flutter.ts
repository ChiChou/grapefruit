import { execFileSync } from "node:child_process";
import { cp, copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { need } from "./lib.ts";

const root = join(import.meta.dirname, "..");
const cache = join(root, ".flutter");
const upstream = join(cache, "upstream");
const source = join(cache, "source");
const revision = "c60c5f40669f6794509c47938cdf3079772cdb39";
await mkdir(cache, { recursive: true });
if (!existsSync(join(upstream, ".git"))) {
  execFileSync(need("git"), ["clone", "https://github.com/ejfkdev/dae", upstream], { stdio: "inherit" });
}
execFileSync(need("git"), ["checkout", "--detach", revision], { cwd: upstream, stdio: "inherit" });
await mkdir(source, { recursive: true });
for (const name of ["src", "profiles", "templates", "Cargo.toml", "build.rs", "LICENSE"]) {
  await cp(join(upstream, name), join(source, name), { recursive: true });
}
const analyzer = join(source, "src", "analyzer.rs");
const original = await readFile(analyzer, "utf8");
if (original.split("std::thread::scope(").length !== 4) throw new Error("Dart parser threading patch needs review");
await writeFile(analyzer, original.replaceAll("std::thread::scope(", "serial_scope(") + "\n" + await readFile(join(root, "externals/flutter/serial.rs"), "utf8"));
const crate = join(root, "externals/flutter");
const sdk = process.env.WASI_SDK || join(root, "wasi", `wasi-sdk-29.0-${process.arch === "arm64" ? "arm64" : "x86_64"}-${process.platform === "darwin" ? "macos" : "linux"}`);
execFileSync(need("cargo"), ["build", "--locked", "--release", "--target", "wasm32-wasip1"], {
  cwd: crate, stdio: "inherit",
  env: { ...process.env, WASI_SDK_PATH: sdk, RUSTC: execFileSync(need("rustup"), ["which", "--toolchain", "stable", "rustc"], { encoding: "utf8" }).trim(), RUSTFLAGS: "-C link-arg=-zstack-size=16777216" },
});
const output = join(root, "gui/public/flutter");
await mkdir(output, { recursive: true });
await copyFile(join(crate, "target/wasm32-wasip1/release/igf-flutter.wasm"), join(output, "flutter.wasm"));
await copyFile(join(source, "LICENSE"), join(output, "LICENSE"));
