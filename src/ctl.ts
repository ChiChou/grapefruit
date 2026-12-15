import { parseArgs } from "node:util";

import type { Target } from "./daemon/protocol.ts";

const opts = {
  label: { type: "string", short: "L", default: "default" },
  project: { type: "string" },
  frida: { type: "string" },
  session: { type: "string", short: "s" },
  device: { type: "string", short: "d" },
  platform: { type: "string" },
  bundle: { type: "string", short: "b" },
  pid: { type: "string" },
  name: { type: "string", short: "n" },
  replace: { type: "boolean" },
  json: { type: "boolean" },
  help: { type: "boolean", short: "h" },
} as const;

type Values = Record<string, unknown>;

function required(value: unknown, name: string): string {
  if (typeof value !== "string" || !value) throw new Error(`${name} is required`);
  return value;
}

function target(values: Values): Target {
  const deviceId = required(values.device, "--device");
  const platform = values.platform === "ios" || values.platform === "fruity" ? "fruity"
    : values.platform === "android" || values.platform === "droid" ? "droid" : undefined;
  if (!platform) throw new Error("--platform must be ios or android");
  if (Boolean(values.bundle) === Boolean(values.pid)) throw new Error("Specify exactly one of --bundle or --pid");
  if (values.bundle) return { deviceId, platform, mode: "app", bundle: String(values.bundle) };
  const pid = Number(values.pid);
  if (!Number.isSafeInteger(pid) || pid <= 0) throw new Error("--pid must be a positive integer");
  return { deviceId, platform, mode: "daemon", pid, name: values.name as string | undefined };
}

export function help() {
  console.log(`IGF — managed mobile captures and saved evidence

Usage:
  igf session open --device ID --platform ios|android --bundle ID
  igf session open --device ID --platform ios|android --pid PID [--name NAME]
  igf session list
  igf session close ID
  igf session gc
  igf capture list --session ID
  igf capture start NAME --session ID
  igf capture stop NAME --session ID
  igf mcp [--project PATH] [-L LABEL] [--http [--port PORT]]
  igf evidence --help
  igf daemon stop
  igf setup [SKILL ...] [--agent claude|codex] [--global] [--list]
  igf serve [--host HOST] [--port PORT] [--socket PATH] [--origin URL] [--no-open]

Options:
  -L, --label NAME     Daemon label (default: default)
  --project PATH      Evidence directory (default: .igf in cwd)
  --frida 16|17       Frida version (default: 17)
  --replace           Replace an active iOS session when opening another app

Commands return JSON. Errors go to stderr with a nonzero exit code.
Use Frida directly for discovery, custom scripts, and runtime inspection.
Active captures stay alive until stopped, the session closes, or the target exits.
The generic rpc command has been removed.
`);
}

export async function run(argv: string[], command?: string) {
  if (command === "rpc") throw new Error("igf rpc has been removed. Use capture for managed presets, evidence for saved results, and Frida for inspection and scripts.");
  if (command === "evidence") {
    const { run } = await import("./evidence.ts");
    return run(argv);
  }
  if (command === "setup") {
    const { run } = await import("./setup.ts");
    return run(argv.slice(argv.indexOf("setup") + 1));
  }
  const { values, positionals } = parseArgs({ args: argv, options: opts, allowPositionals: true, strict: true });
  const [cmd, sub = "list", ...args] = positionals;
  if (values.help || !cmd) return help();
  const { call, callKnown, list } = await import("./daemon/client.ts");
  const client = { label: values.label, project: values.project, frida: values.frida };
  let result: unknown;
  if (cmd === "session") {
    if (args.length > (sub === "close" ? 1 : 0)) throw new Error("Unexpected session arguments");
    switch (sub) {
      case "ls":
      case "list":
        result = await list(client);
        break;
      case "open":
        result = await call({ method: "session.open", params: { target: target(values), replace: values.replace } }, client);
        break;
      case "close":
        result = await callKnown({ method: "session.close", params: { id: required(args[0] ?? values.session, "session ID") } }, client);
        break;
      case "gc":
        result = await callKnown({ method: "session.gc", params: {} }, client);
        break;
      default: throw new Error(`Unknown session action: ${sub}`);
    }
  } else if (cmd === "capture") {
    const action = sub === "ls" ? "list" : sub;
    if (action !== "list" && action !== "start" && action !== "stop") throw new Error(`Unknown capture action: ${action}`);
    if (args.length !== (action === "list" ? 0 : 1)) throw new Error(`capture ${action} ${action === "list" ? "takes no name" : "requires one name"}`);
    if (values.device || values.bundle || values.pid || values.platform || values.replace) throw new Error("Capture commands require an existing --session; open a session first");
    result = await callKnown({ method: "capture", params: {
      session: required(values.session, "--session"), action, name: args[0],
    } }, client);
  } else if (cmd === "daemon") {
    if (sub === "stop") result = await callKnown({ method: "shutdown", params: {} }, client);
    else if (sub === "run") {
      const { run } = await import("./daemon/server.ts");
      return run(values.label);
    } else throw new Error("Use daemon stop");
  } else throw new Error(`Unknown command: ${cmd}. Run igf --help`);
  console.log(JSON.stringify(result, null, 2));
}
