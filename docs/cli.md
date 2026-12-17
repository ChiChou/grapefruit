# Agent CLI

IGF manages reusable mobile captures and their evidence. Coding agents use Frida
for device discovery, custom scripts, and runtime inspection. The CLI has four
main command groups: `session`, `capture`, `evidence`, and `mcp`.

Bare `igf` prints help. `igf serve` opens the browser interface. Commands return
JSON on stdout; failures return a JSON error on stderr and a nonzero exit code.
`--json` is accepted for older callers but is no longer necessary.

## Capture workflow

Use an explicit project directory so subsequent commands read the same evidence:

```sh
export PROJECT_DIR="$PWD/.igf"
igf session open --device DEVICE --platform android --bundle com.example.app
```

The response includes the session `id`, target `pid`, `deviceId`, and evidence
`identifier`. Use the returned identifier for process targets; it is not always
the process name. For app targets it is the bundle/package ID.

```sh
igf capture list --session SESSION
igf capture start crypto --session SESSION
# Exercise the app or run a separate Frida script against the returned PID.
igf capture stop crypto --session SESSION
igf evidence query crypto --device DEVICE --identifier com.example.app --limit 20
igf session close SESSION
```

`capture list` reports available presets and their active state. Starting and
stopping accepts a preset name, never an agent namespace or method. Generic
`igf rpc` and the daemon RPC dispatcher have been removed. Use Frida directly
for filesystem/keychain inspection, class and module enumeration, memory
operations, and custom hooks.

The daemon loads capture-only Frida bundles exposing list/start/stop. Sessions
start with no captures and never restore saved browser hooks. Opening an app
reuses its running process or spawns it if necessary. Capture commands require
an existing session and never attach implicitly.

## Saved evidence

Evidence commands read the project's SQLite database directly in read-only mode.
They need no server, daemon, SDK, or connected device, and do not create or
migrate databases. A project without evidence returns an empty result.

```sh
igf evidence list
igf evidence query http --device DEVICE --bundle com.example.app --limit 50
igf evidence query http --device DEVICE --bundle com.example.app --before 123
igf evidence export http --device DEVICE --bundle com.example.app --format har --output traffic.har
igf evidence attachment http --device DEVICE --bundle com.example.app --id 123 --output response.bin
```

Kinds: `hooks`, `crypto`, `http`, `nsurl`, `jni`, `flutter`, `xpc`, `privacy`, and
`hermes`. General presets such as clipboard and file operations write to `hooks`;
use the record's `category` to distinguish them. `--bundle` aliases `--identifier`.

Queries return previews with a 256 KiB content budget. Large fields and arrays
are shortened; binary payloads are represented by their byte lengths. Use
`export` for full text/JSON and `attachment` for binary data. Attachment IDs are
the numeric evidence row IDs, not HTTP request IDs. Binary exports support HTTP,
NSURL, crypto, and Hermes records. Files must not already exist.

Queries and exports default to 50 records and accept `--limit` up to 1000.
Records are ordered by descending ID. Pass `nextBefore` back as `--before` to
continue; null means the selected range has ended. `--after` restricts results
to newer IDs and can be combined with `--before`. HTTP/NSURL records update in
place, so re-query after stopping capture to obtain completed requests. A cursor
is for pagination, not a stream of every update.

`export` defaults to JSON and supports HAR for `http` and `nsurl`. Its response
includes the artifact path, record count, and `nextBefore`; exports are bounded
pages too. `evidence list` lists datasets with counts and reports `truncated`
if its limit is exceeded.

### Inspect Protobuf files

Run `igf evidence protobuf response.bin` on an exported attachment or another
raw message. Add `--grpc` for a sequence of uncompressed gRPC frames. The
command works without a database. JSON preserves field order, repeated tags
and absolute byte offsets. Integer values are unsigned decimal strings so
64-bit values retain precision. Length-delimited fields show up to 128 bytes
in hex and, when valid, UTF-8. These are previews of potentially sensitive
data. Without a schema, nested messages, packed arrays, signed numbers and
floating-point values remain uninterpreted.

Limits are 8 MiB, 10,000 fields total and 1,000 frames. Malformed input,
legacy groups and compressed frames fail with a byte position.

## Session lifecycle

```sh
igf session list
igf session open --device DEVICE --platform ios --pid 123 --name example
igf session close SESSION
igf session gc
igf daemon stop
```

An active capture keeps its session alive until stopped, explicitly closed, or
the target exits. Close the session when finished to unload its instrumentation.
Inactive sessions expire after 10 minutes for apps and 30 minutes for process
targets. The idle limits can be overridden with `IGF_APP_SESSION_TTL_MS` and
`IGF_DAEMON_SESSION_TTL_MS`.

On iOS, opening another app closes an idle app session on that device. A session
with active captures or an in-flight command requires `--replace` to be replaced.

`-L NAME` selects an isolated daemon. `--project PATH` overrides `PROJECT_DIR`.
Commands reject a running daemon bound to another project instead of silently
writing evidence elsewhere. After upgrading from the generic RPC CLI, run
`igf daemon stop` once to stop the old daemon; new commands check the protocol
version. Session open starts the selected daemon automatically. Session list returns an empty array when it is offline. Other
session and capture operations require it to be running.

The daemon's rendezvous remains under `$TMPDIR/igf-<uid>/<label>` on Unix or
`%TEMP%/igf-<user-hash>/<label>` on Windows. Evidence remains in the project.

## Browser interface

```sh
igf serve --no-open --port 31337
```

The browser interface and REST endpoints remain available for interactive work.
Its inspector RPC is independent of the smaller capture daemon protocol. The
browser's saved hook configuration is not restored or overwritten by CLI sessions.

### Web access and CSRF

**Warning** — `--host` and `HOST` are supported. A non-loopback bind
exposes unauthenticated device and project access. Keep the listener
private even when a proxy handles login.

Use `--origin https://igf.example.com` behind a reverse proxy. Include a
non-default port if needed. Omit paths and trailing slashes. Preserve
the browser's Host and Origin headers. IGF ignores forwarded host headers.
For direct TCP access, use the configured hostname or the destination IP
and port. Loopback also accepts localhost. Set `WEB_PORT` on both dev
servers if Vite uses a port other than 5173.

State-changing HTTP requests and WebSocket upgrades require an exact
matching Origin. Non-browser API clients must supply that header too.
IGF checks polling requests as well as upgrades and rejects cross-origin
Fetch Metadata, including same-site requests from another port or subdomain.

On Unix, `--socket /run/igf/web.sock --origin https://igf.example.com`
uses a filesystem socket instead of TCP, disables browser launch and
requires an existing private parent directory. Do not combine `--socket`
with `--host` or `--port`. See [Docker and Caddy](../docker/README.md).

### Wireless device security

In **Add device**, enter a reachable host and optional port. Match these
optional fields to frida-server on the device.

| Device option | GUI field | Value |
|---|---|---|
| `--certificate` | Public TLS certificate | One PEM-encoded public certificate. Never upload the server's private key. |
| `--origin` | Frida origin | The exact string expected by frida-server, independent of the browser origin configured on `igf serve`. |
| `--token` | Access token | The device's secret token. Use TLS to protect it in transit. |

The REST route `PUT /api/devices/remote/:hostname` accepts an optional
JSON body containing `certificate` (PEM text), `origin` and `token`.
An empty body keeps the original connection defaults. Credentials are
passed to the device manager in memory. IGF does not save them to the
project or include them in the URL. Disconnect and add the device again
to change its connection settings.

## Runtime capture over MCP

`igf mcp --project /absolute/path/to/.igf` exposes Grapefruit's bounded runtime
capture controls to stdio-capable MCP clients. Runtime tools connect to the capture
daemon when invoked. Stdout is reserved for MCP messages, and startup errors go to
stderr.

```json
{
  "mcpServers": {
    "igf-runtime": {
      "command": "igf",
      "args": ["mcp", "--project", "/absolute/path/to/project/.igf"]
    }
  }
}
```

MCP manages live sessions and starts or stops privacy and cryptography captures.
The daemon owns the sessions across client disconnects and persists captured records.
Use `igf evidence list` and `igf evidence query` for one-shot JSON output, or open
`<project>/data/data.db` with a read-only SQLite client. Agent and system logs
are plain text under `<project>/data/logs/<device>/<identifier>/`.

For an HTTP client, set `IGF_MCP_TOKEN` to a random bearer token (24–512
characters) in the launching environment, then run `igf mcp --http` as a
separate foreground process. Connect to `http://127.0.0.1:31339/mcp` with
that bearer token. Select the port with `--port` or `IGF_MCP_PORT`. Both
transports accept `--project` (or `PROJECT_DIR`) and `-L LABEL`.
Stop the listener with Ctrl-C. The WebUI has no MCP management endpoints.
Existing WebUI-created `data/mcp.json` files are ignored.
