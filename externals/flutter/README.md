# Flutter snapshot engine

Browser WASI wrapper around MIT-licensed `dae-rs`, pinned to
`c60c5f40669f6794509c47938cdf3079772cdb39`.

Run `node scripts/build-flutter.ts` to fetch the source and build the module.
Requires Rust's `wasm32-wasip1` target and WASI SDK 29 (or `WASI_SDK`).
No Dart VM, Flutter SDK, or native analysis helper is needed at runtime.

The build replaces the analyzer's three scoped thread loops with synchronous
closures, retaining their iteration and merge order. The surrounding browser
worker provides isolation. Upstream assembly support is disabled; native ARM64
code views use the shared disassembler.

The initial wrapper exposes recovered function file offsets, libraries, classes,
profile match confidence, and parser warnings. File offsets must be mapped through
LIEF's sections before displaying virtual addresses. Unsupported snapshots return
an error instead of silently selecting a default profile.

The Flutter workspace maps recovered offsets through LIEF and opens methods in
the shared ARM64 disassembly and graph views.
