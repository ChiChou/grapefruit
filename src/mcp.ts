import { parseArgs } from "node:util";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/server";
import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";
import * as z from "zod/v4";
import { call, callKnown, list, type ClientOpts } from "./daemon/client.ts";
import type { SessionInfo, Target } from "./daemon/protocol.ts";

interface Runtime extends ClientOpts {
  project: string;
}

function server(runtime: Runtime) {
  const mcp = new McpServer({ name: "igf-runtime", version: "1.0.0" }, {
    instructions: "Open a session, enable the requested privacy or crypto capture, then stop it when the observation is complete. Read persisted results with igf evidence query using the session deviceId and identifier. Crypto capture records metadata only.",
  });

  const readOnly = { readOnlyHint: true, destructiveHint: false, openWorldHint: false };
  const write = { readOnlyHint: false, destructiveHint: false, openWorldHint: false };
  const device = z.string().trim().min(1).max(500);
  const target = z.union([
    z.object({ device, platform: z.enum(["ios", "android"]), bundle: z.string().trim().min(1).max(500) }),
    z.object({ device, platform: z.enum(["ios", "android"]), pid: z.number().int().positive(), name: z.string().trim().min(1).max(300).optional() }),
  ]);
  const result = (value: unknown) => ({ content: [{ type: "text" as const, text: JSON.stringify(value) }], structuredContent: value as Record<string, unknown> });
  mcp.registerTool("runtime_session_list", { description: "List live managed mobile instrumentation sessions. Does not create a session or attach to a process.", inputSchema: z.object({}), annotations: readOnly }, async () => result({ sessions: await list(runtime) }));
  mcp.registerTool("runtime_session_open", { description: "Open or reuse a managed defensive-testing session for an app bundle or process. This attaches Frida to the selected target but starts no capture preset.", inputSchema: target, annotations: write }, async (input) => {
    const mapped: Target = "bundle" in input
      ? { deviceId: input.device, platform: input.platform === "ios" ? "fruity" : "droid", mode: "app", bundle: input.bundle }
      : { deviceId: input.device, platform: input.platform === "ios" ? "fruity" : "droid", mode: "daemon", pid: input.pid, name: input.name };
    return result(await call<SessionInfo>({ method: "session.open", params: { target: mapped } }, runtime));
  });
  mcp.registerTool("runtime_session_close", { description: "Close a managed instrumentation session and stop all capture presets attached through it.", inputSchema: z.object({ session: z.string().uuid() }), annotations: { ...write, destructiveHint: true } }, async ({ session }) => result({ closed: await callKnown<boolean>({ method: "session.close", params: { id: session } }, runtime) }));
  mcp.registerTool("runtime_capture_set", { description: "Start or stop a named defensive runtime capture. Privacy records sensitive-data access. Crypto records operation metadata only; sensitive byte capture is not available through MCP.", inputSchema: z.object({ session: z.string().uuid(), capture: z.enum(["privacy", "crypto"]), active: z.boolean() }), annotations: write }, async ({ session, capture, active }) => result(await callKnown({ method: "capture", params: { session, action: active ? "start" : "stop", name: capture } }, runtime)));
  return mcp;
}

export async function run(argv: string[]) {
  const { values } = parseArgs({ args: argv, options: {
    project: { type: "string" },
    label: { type: "string", short: "L" },
    http: { type: "boolean" },
    port: { type: "string" },
    help: { type: "boolean", short: "h" },
  } });
  if (values.help) {
    console.log("igf mcp [--project PATH] [-L LABEL] [--http [--port PORT]]\nDefault transport is stdio. HTTP requires IGF_MCP_TOKEN and defaults to loopback port 31339.");
    return;
  }
  const project = path.resolve(values.project ?? process.env.PROJECT_DIR ?? ".igf");
  const factory = () => server({ project, label: values.label });
  if (values.http) {
    const { listen } = await import("./lib/mcp-http.ts");
    listen(factory, Number(values.port ?? process.env.IGF_MCP_PORT ?? 31339), process.env.IGF_MCP_TOKEN);
  } else {
    if (values.port !== undefined) throw new Error("--port requires --http");
    await factory().connect(new StdioServerTransport());
  }
}
