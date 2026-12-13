---
name: igf
description: >-
  Manage live IGF mobile capture sessions and inspect or export saved evidence.
  Use for reusable HTTP, crypto, JNI, and privacy captures on iOS or Android.
---

# IGF captures and evidence

Use IGF for managed captures and persisted evidence. Use Frida directly for
custom scripts, device discovery, filesystem/keychain inspection, memory,
classes, modules, and symbols. Use `igf mcp` for live session management and
privacy or crypto capture control from an MCP client. Read saved results with
the evidence CLI or a read-only SQLite connection to `<project>/data/data.db`.
For plain text output, use `tail -f` on `agent.log` or `syslog.log` under
`<project>/data/logs/<device>/<identifier>/`.

Choose one project directory (`--project PATH` or `PROJECT_DIR`) for the task.
Commands return JSON; failures return JSON on stderr with a nonzero exit code.
Bare `igf` shows help. A web server is unnecessary for the CLI.

## Session and capture

```sh
igf session open --device DEVICE --platform android --bundle com.example.app
igf session open --device DEVICE --platform ios --pid 123 --name example
igf session list
igf capture list --session SESSION
igf capture start crypto --session SESSION
igf capture stop crypto --session SESSION
igf session close SESSION
```

Use the session response's `id` for capture commands, `pid` for a separate Frida
script, and `deviceId` plus `identifier` for evidence queries. Capture commands
require an existing session. List presets on the actual target to learn what is
available; do not assume every preset works on every platform.

Sessions start without restoring old hooks. Active captures keep the session
alive. Stop the captures and close sessions you opened when finished. On iOS,
`--replace` closes an existing active app session; use it only when the task
calls for that replacement. `-L NAME` isolates daemon instances. If an old
daemon protocol is reported, stop it with `igf daemon stop` before retrying.

## Saved evidence

```sh
igf evidence list
igf evidence query crypto --device DEVICE --identifier IDENTIFIER --limit 20
igf evidence query crypto --device DEVICE --identifier IDENTIFIER --before ROW_ID
igf evidence export http --device DEVICE --identifier IDENTIFIER --format har --output traffic.har
igf evidence attachment crypto --device DEVICE --identifier IDENTIFIER --id ROW_ID --output bytes.bin
```

Evidence reads local storage without attaching to a device or starting a server.
Kinds are hooks, crypto, http, nsurl, jni, flutter, xpc, privacy, and hermes.
General capture presets write to hooks; inspect each record's category.

Query results are previews. For full text or JSON, use export; for binary data,
use attachment. Exports refuse to overwrite existing files. Query/export return
up to 50 records by default, maximum 1000. Follow `nextBefore` to page backward;
`--after` limits to newer IDs. HTTP/NSURL rows update in place: query again after
stopping capture to read completed requests. A result with no records means no
stored evidence, not proof that the target did not perform the behavior.

Keep large results in artifacts and cite record IDs and artifact paths in findings.
Use `igf evidence --help` for the full query/export syntax.
