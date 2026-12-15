<p align="center">
    <img src="gui/src/assets/logo.svg" alt="logo" width="320">
</p>

# Grapefruit: Open-source mobile security testing suite

[![John Discord](https://discord.com/api/guilds/591601634266578944/embed.png)](https://discord.com/invite/pwutZNx)
[![npm version](https://img.shields.io/npm/v/igf?color=blue)](https://www.npmjs.com/package/igf)
[![Commits](https://img.shields.io/github/commit-activity/w/chichou/grapefruit?label=Commits)](https://github.com/ChiChou/Grapefruit/commits/master)
[![contributors](https://img.shields.io/github/contributors/chichou/grapefruit)](https://github.com/ChiChou/Grapefruit/graphs/contributors)
[![License](https://img.shields.io/github/license/chichou/grapefruit)](https://github.com/ChiChou/Grapefruit/blob/master/LICENSE)

Runtime mobile application instrumentation toolkit powered by [Frida](https://frida.re).
Manage captures and saved evidence through an agent-focused CLI, with a web interface for interactive inspection.

Now it supports both iOS and Android!

## Quick Start

Requires [Frida](https://frida.re) server running on your device. Follow the [official setup guides](https://frida.re/docs/ios/)([Android](https://frida.re/docs/android/)) first.

**npm (recommended, requires Node.js 22.18+)**

```sh
npm install -g igf
igf --help
```

**Or run without installing (requires Node.js 22.18+)**

```sh
npx igf --help
```

**Prebuilt binaries** for macOS, Linux, and Windows are available on [GitHub Releases](https://github.com/chichou/grapefruit/releases).
Both source development and prebuilt executables use Node.js; see the [development guide](docs/dev.md) for the npm workflow.

## Agent skills

The npm package and standalone binary carry the skill folders for their release.
From the project where the agent runs, choose the skills to install.

```sh
igf setup --list
igf setup igf --agent codex
igf setup igf --agent claude --global
```

`igf` covers live sessions, offline records, and logs. The separate skill `mastg` covers mobile audit reporting. Bare `igf setup` installs the
full set for Claude Code. Codex uses `.agents/skills` and Claude Code uses
`.claude/skills`. Add `--global` to install under your home directory.
After upgrading IGF, rerun the same command to refresh the bundled files.

## Usage

```
igf session open ...   Open a managed capture session
igf capture ...        List, start, and stop capture presets
igf evidence ...       Query and export saved evidence offline
igf serve [options]    Start the web interface
igf --help             Show command help

Options:
  --frida <16 | 17>      Frida version to use (default: 17)
  --host <host>          Host to bind (default: 127.0.0.1)
  --port <port>          Port to bind (default: 31337)
  --socket <path>        Unix socket instead of TCP (requires --origin)
  --origin <url>         Exact browser origin behind a reverse proxy
  --project <path>       Project directory for data/cache/logs (default: .igf in cwd)
  --no-open              Do not open browser on startup
  --help, -h             Show help message
```

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `HOST` | Server bind address | `127.0.0.1` |
| `IGF_SOCKET` | Absolute Unix socket path | Unset |
| `IGF_ORIGIN` | Exact public browser origin | Derived from TCP listener |
| `PORT` | Server port | `31337` |
| `FRIDA_VERSION` | Frida major version (`16` or `17`) | `17` |
| `FRIDA_TIMEOUT` | Frida operation timeout (ms) | `1000` |
| `PROJECT_DIR` | Project directory for data/cache/logs | `.igf` in cwd |

Command-line flags take precedence over environment variables when both are set.

For the coding-agent workflow, see [CLI and Daemon](docs/cli.md). Agents use
Frida directly for custom scripts; IGF manages reusable captures and their saved
evidence. Bare `igf` shows help. Browser workflows start with `igf serve`; see
[Browser workspaces](docs/workspaces.md).

## Features

- **Runtime Method Hooking** - Intercept native and managed functions with structured logging
- **Cryptographic API Interception** - Monitor encryption/decryption operations with data capture
- **Filesystem Browser** - Navigate, upload, download, and inspect files with hex/text preview
- **SQLite Database Inspection** - Browse tables, run queries, and view results
- **Syslog Streaming** - Real-time system and agent log monitoring
- **Process Crash Reporting** - Exception handler with register dump and backtrace
- **Flutter Support** - Monitor platform method channels and explore Dart AOT snapshots, functions, classes, strings, references, and recovered components
- **React Native Support** - Bridge inspector and JavaScript injection REPL
- **Memory Scanner** - Search and inspect process memory
- **Privacy Monitor** - Track sensitive API access (camera, microphone, location, sensors, etc.)
- **Thread Inspector** - View and manage process threads
- **Module/Symbol Browser** - Inspect loaded modules and exported symbols
- **Analysis & Decompilation** - DEX, Flutter AOT, Hermes bytecode, and native code. offline native hook signature templates

### iOS

<img src="docs/img/fruity.png" alt="iOS Screenshot">

- Keychain access and modification
- NSURL session traffic capture (HTTP/HTTPS/WebSocket)
- WebView and JSContext inspection with JavaScript execution
- UI hierarchy dump and element highlighting
- Info.plist, entitlements, and binary cookie viewers
- Biometric (Touch ID / Face ID) bypass
- UserDefaults browser
- Pasteboard and file operation monitoring
- Geolocation spoofing
- Device ID spoofing
- Objective-C class and method inspection
- Open file handles and network connections (lsof)
- Security analysis (PIE, ARC, stack canaries, encryption)
- Asset catalog viewer (Assets.car)
- XPC/NSXPC message inspection

### Android

<img src="docs/img/droid.png" alt="Android Screenshot">

- AndroidManifest.xml decoder and component browser (activities, services, receivers, providers)
- Android Keystore inspection with key attributes
- Content provider query, insert, update, and delete
- JNI call tracing with arguments, return values, and backtraces
- Java class inspection (methods, fields, interfaces)
- Intent building and launching
- Open file handles and network connections (lsof)
- HTTP traffic capture (OkHttp, Volley, URLConnection)
- Resources browser
- Clipboard and SharedPreferences monitoring
- Broadcast receiver monitoring

## Documentation

- [CLI and Daemon](docs/cli.md)
- [Development](docs/dev.md)
- [Architecture](docs/arch.md)
- [RPC](docs/rpc.md)
- [Acknowledgements](docs/oss.md)

## Scope and Non-Goals

This project does not include built-in bypasses for anti-tampering protections:

- Frida detection bypass
- SSL/TLS certificate pinning bypass
- Jailbreak or root detection bypass

**Rationale:** RASP (Runtime Application Self-Protection) solutions evolve continuously to detect instrumentation frameworks. Maintaining effective bypasses requires ongoing effort to keep pace with new detection methods, introducing significant maintenance burden and potential stability issues. These bypasses are also highly application-specific, making general-purpose solutions fragile.

Rather than shipping brittle built-in bypasses, Grapefruit focuses on instrumentation and inspection capabilities that compose well with dedicated bypass tooling.

**Recommended approaches** for authorized assessments where RASP bypass is required:

1. **Frida Syscall Tracer** — Use `frida-strace` (Frida 17.8.0+) to trace system calls in the target process. This helps identify detection artifacts and determine what patches are needed before attaching Grapefruit:

   ```sh
   frida-strace -U -f com.example.app
   ```

   See the [Frida 17.8.0 release notes](https://frida.re/news/2026/03/09/frida-17-8-0-released/) for details.

2. **Multi-session Architecture** — Frida supports multiple sessions attached to the same process. Spawn a separate session with your RASP bypass scripts first, then launch Grapefruit. When Grapefruit detects that the target app is already running, it attaches to the existing process rather than respawning it, preserving any bypasses already in effect.

## Security

**Warning** — Grapefruit has no built-in authentication. Keep the default
`127.0.0.1` binding for local use. Anyone who can reach the listener can
control connected devices and access project data. This includes local
processes. `--host 0.0.0.0`, `--host ::` and other non-loopback bindings
expose the service to the network. IGF prints a startup warning for these
bindings.

IGF checks the HTTP host and browser origin on the web interface and
Socket.IO. CSRF protection cannot authenticate users or stop a direct
client from sending its own headers. For remote use, put an authenticated
TLS proxy in front of IGF and prevent direct access to the backend.
See the [Docker Compose and Unix socket example](docker/README.md) and
[wireless device security settings](docs/cli.md#wireless-device-security).

## License

[MIT](LICENSE)
