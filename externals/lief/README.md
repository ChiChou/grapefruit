# LIEF WASI adapter

This adapter uses standard LIEF 1.0.0 (Apache-2.0) to inspect Mach-O and ELF
containers inside a browser worker. It does not use LIEF Extended or a native
runtime helper. Addresses are hexadecimal strings; file offsets and sizes are
numbers. For universal Mach-O files it selects ARM64 when available and reports
absolute file offsets including the slice offset.

Build from the repository root with `npm run build:lief`. The source commit and
WASI build settings are pinned in `scripts/build-lief.ts`. Run
`npm run check:lief` and the GUI `lief.spec.ts` browser test to validate it.

The adapter intentionally exposes container metadata, not disassembly. ARM64
instruction decoding is supplied by the existing Rust/Exarmo worker. Dart AOT
snapshot interpretation belongs to the Flutter engine above this layer.
