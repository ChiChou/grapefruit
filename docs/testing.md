# Tests

Run server tests with an isolated data directory:

```sh
PROJECT_DIR="$(mktemp -d /tmp/igf-tests.XXXXXX)" npm test
```

The API suites are separated by feature. Their device identifiers are distinct so
concurrent test files cannot clear each other's records.

The live r2 memory tests run the real `radare2.wasm` against controlled ARM64
memory pages; they need no connected device. Build the asset with
`npm run build:r2-wasm` before running them. The suite is explicitly skipped when
the asset is absent, including in the lightweight coverage job.

## Connected iOS device

Build the agent first (`npm --prefix agent run build`). Set `UDID` to an exact
Frida device ID and `TEST_BUNDLE` to an already-running test app:

```sh
PROJECT_DIR="$(mktemp -d /tmp/igf-live-tests.XXXXXX)" \
UDID=YOUR_DEVICE_ID TEST_BUNDLE=dev.igf.fixture \
node --test --test-concurrency=1 --test-force-exit src/tests/*.test.ts
```

Without `UDID`, six device checks are explicitly skipped. `TEST_BUNDLE` defaults
to `dev.igf.fixture`. The live agent and WebSocket tests attach to the existing
process and detach afterward; they never spawn, resume, or kill the app. A
missing process or failed attachment fails the test. The socket test exercises
filesystem listing, resource discovery, REPL evaluation, and RPC error delivery.
Stop the dedicated test app after the complete live-device run, not between
tests, so a later workspace attachment can launch a fresh process.
Use a foreground, responsive test app if iOS has suspended background apps.
`FRIDA_VERSION=16` selects the same compatibility client as the server.

## Browser and frontend

```sh
npm --prefix gui run test:workspaces
cd gui
node --test --test-force-exit tests/*.test.ts
```

Playwright runs Chrome and starts Vite on port 5174. Feature specs share
`gui/tests/fixtures/workspace.ts`, which owns a fresh Socket.IO mock, RPC call
history, and configurable responses for each test. Teardown closes the mock
server even when setup or an assertion fails. These browser tests use simulated
agents; they do not establish device compatibility.

Tests can request the `backend` fixture to change responses or inspect calls.
Keep mock payloads aligned with the agent's RPC contracts, and use observable
UI state or RPC acknowledgements instead of fixed sleeps. To run a subset:

```sh
npm --prefix gui run test:workspaces -- tests/repl.spec.ts
```

Failure traces and screenshots are written to `gui/test-results/`. Test counts
and skip reasons distinguish offline coverage from tests actually run on a
device.
