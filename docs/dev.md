# Development Setup & Workflow

## Prerequisites

- Node.js >= 22.18.0 with npm
- Rust stable (1.91.1 or later), managed by rustup, with `rustup target add wasm32-wasip1 --toolchain stable`
- A Unix shell, `make`, `patch`, and `zip` for building the radare2 WASM runtime from source
- A device running [frida-server](https://frida.re/docs/installation/) connected via USB or network
- iOS or Android target device/emulator

## Installation

```bash
# Clone the repository
git clone --recurse-submodules https://github.com/chichou/grapefruit.git
cd grapefruit

# Install all dependencies, initialize submodules, fetch/build WASM assets
npm run setup
```

Each workspace has its own `package.json`. The root `setup` script installs dependencies for the root, `agent/`, and `gui/`, builds the pinned radare2 WASM runtime for the remaining DEX workflow. Native executable, Hermes, and Flutter inspectors use separate browser WASM engines. The radare2 build downloads and caches its pinned wasi-sdk when necessary. Setup also builds the pinned Kuna and DDC WASI adapters and downloads the checksum-pinned native signature SQLite database before building the GUI.

To rebuild the offline decompilers separately:

```sh
npm run build:kuna
npm run build:ddc
npm run check:decompilers
```

Their generated assets live in `gui/public/kuna` and `gui/public/ddc`; Vite copies them into `gui/dist`, including npm and SEA distributions.

The server uses Frida 17.22.2. The agent build pins `frida-compile` 19.0.5 and
its build-time Frida dependency to 17.9.10: the compiler bundled with Frida
17.22.2 fails to resolve this project's `@/` path aliases. Keep the existing
compiler patch until a newer compiler passes all three agent builds. This
build-time pin does not affect the server's device discovery or sessions.

Uploaded native binaries use standard LIEF for container metadata and the shared
ARM64 disassembler/Kuna for code views. Hermes uses the pinned Rust
`hermes-decomp` engine. Metro bundles expose module factories, dependency links,
and recovered function exports. Flutter uses `dae-rs` snapshot parsing, LIEF address
mapping, and shared native code views. Flutter class and library catalogs link
to recovered methods; snapshot profile confidence is exposed in the overview.
Native and Flutter linear views share the live inspector renderer: bounded
instruction pages, line scrolling, branch connectors, and a section minimap.
Class metadata includes recovered field offsets, and the object-pool catalog
shows decoded values. Space toggles graph/linear views and D opens decompilation.
Uploaded ARM64/ARM64e binaries build incoming references in a background worker, with a content-hashed compact IndexedDB cache. Hermes and DEX retain their own reference indexes.
The server stores/downloads captured Hermes bundles; analysis runs in the browser.
The former server Hermes analysis/decompilation endpoints have been removed.

```sh
npm run build:lief
npm run build:hermes
npm run build:flutter
npm run check:hermes
npm run check:flutter -- path/to/libapp.so path/to/App.framework/App
```

## Live ARM64 analysis

Live disassembly and control-flow graphs use the Rust engine in
`externals/disasm`, compiled to WASI and run in a browser worker. The decoder
is pinned to Exarmo; Intel live disassembly is unsupported. Live hex, loaded
modules, memory maps, and binary overview use the agent APIs.
Overview hashes and entropy cover the explicitly labeled memory sample, not the
entire on-disk binary. The live radare2 backend and its Search/Type Editor tools have been removed.
Only the remaining DEX workflow uses the browser radare2 worker.

```sh
npm run build:disasm
cargo test --manifest-path externals/disasm/Cargo.toml --locked
node --test gui/tests/disasm.test.ts
cd gui && npm exec playwright -- test disasm.spec.ts
```

Setup builds the engine automatically. Its assets and Exarmo license are copied
from `gui/public/disasm` into distributions. The in-memory parsers accept ARM64
Mach-O, ELF, and PE files, plus loaded image headers that do not contain on-disk
symbol or section tables.

The linear view lazily reads 4 KiB pages within the selected segment, retains a bounded
instruction window, and scrolls in whole instruction lines. A right-hand minimap
navigates the segment. Register tracing resolves separated address-building
instructions and follows readable, read-only pointer slots. Inline references show
symbols and strings; code links navigate disassembly and data links open Hex View.
Live processes do not build a whole-image incoming-reference index.

Each binary has independent Linear View, Hex View, and Sections tabs. Space opens
the selected instruction's function graph; D opens its decompiler. Function tabs
have back/forward history and clickable callees. Space in the graph returns to
the selected instruction in Linear View. Graphs include every block inside a
known function boundary, including those behind unresolved indirect branches.
Press / in the live decompiler to open the centered multiline comment editor.
Enter inserts a newline; Ctrl/Cmd+Enter saves. Notes appear as separate // lines
above the source line. Existing inline or consecutive // comments open for
editing and are replaced on save. Comments persist
locally per module and function; saving an empty comment removes it. Comments
are only restored when the original source line still matches.
Function boundaries use Mach-O
function starts or runtime function symbols. The cached module symbol index also
replaces synthetic names in decompiler output. Address annotations remain stored
independently, without an annotation form in the live view.

Analysis caches are keyed by engine version, snapshot bytes, and load address.
Names and comments are separate IndexedDB records keyed by module identity and
relative address, so refreshing analysis preserves user edits and module
annotations survive ASLR. Mach-O uses its UUID when present; other images use
a header fingerprint. Anonymous memory annotations are session-scoped. Browser
storage is local to the current origin and profile; clearing site data removes it.

## Available Scripts

### Root

| Script                       | Description                                   |
| ---------------------------- | --------------------------------------------- |
| `npm run setup`              | Install deps, initialize submodules, fetch/build WASM assets |
| `npm run dev:both`           | Start backend + frontend dev servers together |
| `npm run dev:all`            | Start agent watchers + backend + frontend     |
| `npm run dev`                | Backend only with file watching (`--watch`)   |
| `npm run start`              | Start backend without watch                   |
| `npm test`                   | Run tests with the Node.js test runner        |
| `npm run test:unity`         | Download, sign, and smoke-test Decantra in iOS Simulator |
| `npm run test:coverage`      | Run tests with LCOV coverage output           |
| `npm run test:coverage:text` | Run tests with text coverage summary          |
| `npm run build:disasm`      | Build the Rust ARM64 WASI analysis engine     |
| `npm run build:r2-wasm`      | Build pinned radare2 WASM for DEX |
| `npm run check:r2-wasm`      | Smoke-test the retained DEX decoder      |
| `npm run build:cli`          | Build a single executable for the current platform |
| `npm run build:npm`          | Build npm distribution package                |

### Agent (`agent/`)

| Script                    | Description                                  |
| ------------------------- | -------------------------------------------- |
| `npm run build`           | Build all agents + types                     |
| `npm run build:fruity`    | Build iOS agent only                         |
| `npm run build:droid`     | Build Android agent only                     |
| `npm run build:transport` | Build transport layer                        |
| `npm run watch:fruity`    | Build iOS agent in watch mode                |
| `npm run watch:droid`     | Build Android agent in watch mode            |
| `npm run type`            | Generate TypeScript definitions for frontend |
| `npm run lint`            | Lint agent source                            |

### GUI (`gui/`)

| Script            | Description                         |
| ----------------- | ----------------------------------- |
| `npm run dev`     | Vite dev server                     |
| `npm run build`   | Production build (typecheck + Vite) |
| `npm run lint`    | Lint frontend source                |
| `npm run preview` | Preview production build locally    |

## Environment Variables

| Variable        | Default                             | Description                                       |
| --------------- | ----------------------------------- | ------------------------------------------------- |
| `FRIDA_VERSION` | `17`                                | Frida version to use (`16` or `17`)               |
| `HOST`          | `127.0.0.1`                         | Server bind address                               |
| `PORT`          | `31337`                             | Server port                                       |
| `BACKEND_PORT`  | `31337`                             | Backend port when `NODE_ENV=development`          |
| `FRIDA_TIMEOUT` | `1000`                              | Device discovery timeout (ms)                     |
| `NODE_ENV`      | —                                   | `development` or `production`                     |
| `PROJECT_DIR`   | `.igf` in current working directory | Data directory (database, cache, logs)             |
| `NO_OPEN`       | —                                   | Set to `1` to avoid opening a browser on startup   |

CLI arguments (`--frida`, `--host`, `--port`, `--project`) take precedence over their matching environment variables. `BACKEND_PORT` is a development-mode override.

## Build Targets

### CLI Binary (Node.js SEA)

Build a [Node.js single executable application](https://nodejs.org/api/single-executable-applications.html) for the current platform:

```bash
# Current platform
npm run build:cli
```

This requires an SEA-enabled Node.js 26 build, such as an official standalone Node.js binary.

Outputs to `build/Release/`:

- `igf-linux-x64`
- `igf-windows-x64.exe`
- `igf-darwin-arm64`

Release CI runs this command with Node.js 26 on native Linux, Windows, and Apple Silicon macOS runners. The local build process:

1. Builds or reuses the pinned radare2 WASM asset retained for DEX
2. Bundles the server and JavaScript dependencies into a single CommonJS entry with `tsdown`
3. Embeds the GUI (including LIEF, Hermes, Flutter, and code-analysis WASM assets), agent, Drizzle migrations, skills, radare2 WASM, and native addons as SEA assets
4. Builds the executable directly with `node --build-sea`
5. Signs the result on macOS

### npm Package

```bash
npm run build:npm
# or
npm pack
```

Bundles with `tsdown` and exposes the `igf` binary from `dist/bin.mjs`.

Native hook templates come from the separate [igf-signatures](https://github.com/ChiChou/igf-signatures) repository. `npm run fetch:signatures` installs the release pinned in `signatures.lock.json`; `npm run check:signatures` verifies it. Database generation is not part of this repository. See [signatures](./signatures.md).

## Testing

Tests use Node.js's built-in test runner. Coverage is collected with `c8`.

```bash
# Run all tests
npm test

# With text coverage summary
npm run test:coverage:text

# With LCOV output (for CI)
npm run test:coverage
```

Test files live in `src/tests/`:

- `app.test.ts` — HTTP API tests
- `agent.test.ts` — Agent integration tests
- `ws.test.ts` — Socket.IO session tests

Coverage output goes to `coverage/lcov.info`.

### Unity Simulator smoke test

On Apple Silicon macOS with full Xcode selected via `xcode-select`, an ARM64
Node.js runtime, and an installed iOS Simulator runtime:

```sh
# Use the single booted iOS Simulator
npm run test:unity

# Or choose an available Simulator (boots it if necessary)
xcrun simctl list devices available
npm run test:unity -- --device SIMULATOR_UDID --seconds 30
```

The script downloads [Decantra 1.5.3](https://github.com/chrisgleissner/decantra/releases/tag/1.5.3),
checks its pinned SHA-256, and caches the IPA in `.cache/decantra/`. Each run
extracts a fresh copy, changes the app and Unity framework's Mach-O platform to
`IOSSIMULATOR`, updates their plists, and ad-hoc signs both with the system
`codesign`. This compatibility patch was smoke-tested on iOS 27.0 Simulator;
it is not a Unity rebuild for Simulator and may fail on other runtimes.

Launch and cold relaunch must each survive the observation period (15 seconds
by default) and emit Unity engine and runtime UI startup markers. A failure
returns a nonzero exit code. Screenshots, logs, the signed `.app`, and
`result.json` are saved in a unique `.cache/decantra/run-*` directory. Screenshots
are evidence for manual inspection; the script does not assert visual correctness
or exercise gameplay. It leaves the app installed and running and preserves
existing app data. This opt-in test is separate from `npm test` and needs no
Frida server or Apple signing identity.

## Development Tips

- `npm run dev:both` starts the backend on port 31337 and the Vite frontend on Vite's printed local URL. The frontend proxies `/api`, `/socket.io/`, and `/radare2.wasm` to the backend.
- When working on the agent only, use `npm run watch:fruity` or `npm run watch:droid` for live rebuilds.
- Agent RPC can be tested directly with Frida CLI:
  ```bash
  cd agent
  npm run build:fruity
  frida -U -F -l dist/fruity.js \
    -e 'rpc.exports.invoke("info", "processInfo", [])' -q
  ```
- Data (logs, database, cache) is stored in `.igf/` under the current working directory by default. Use `--project <path>` or the `PROJECT_DIR` environment variable to override.

## Executable metadata in WASM

`npm run build:lief` builds standard Apache-2.0 LIEF 1.0.0, pinned to
`d05b3499b6934137e917c009a4df0a9dc8cb11c5`, with WASI SDK 29, CMake, and Ninja.
Set `WASI_SDK` to an SDK directory or use the SDK cached under `wasi/` by setup.
The resulting `gui/public/lief/lief.wasm` executes in a browser worker; users
need no native executable, C++ library, or package installation at runtime.
The build disables unused mbedTLS networking/timers and platform entropy code.
Mach-O and ELF metadata use standard LIEF only, without Extended features.

`npm run check:lief` checks address mapping and executable permissions for
ARM64 Mach-O and ELF fixtures with the same WASI shim used in the browser.
Additional executable paths may be supplied for real-file checks.
