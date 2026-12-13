import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer, type AddressInfo } from "node:net";
import { randomBytes } from "node:crypto";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";

test("MCP stdio exposes only bounded runtime capture tools", { timeout: 30000 }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "igf-mcp-"));
  const client = new Client({ name: "runtime-test", version: "1.0.0" });
  const transport = new StdioClientTransport({ command: process.execPath, args: ["--disable-warning=ExperimentalWarning", path.resolve(process.env.IGF_MCP_ENTRY ?? "src/bin.ts"), "mcp", "--project", dir], stderr: "pipe" });
  const errors: Error[] = [];
  client.onerror = (error) => errors.push(error);
  try {
    await client.connect(transport);
    const response = await client.listTools();
    const names = response.tools.map((tool) => tool.name).sort();
    assert.deepEqual(names, [
      "runtime_capture_set",
      "runtime_session_close",
      "runtime_session_list",
      "runtime_session_open",
    ]);
    assert.equal(response.tools.find((tool) => tool.name === "runtime_session_list")?.annotations?.readOnlyHint, true);
    assert.equal(response.tools.find((tool) => tool.name === "runtime_capture_set")?.annotations?.readOnlyHint, false);
    assert.deepEqual(errors, []);
  } finally {
    await client.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("standalone HTTP MCP requires a bearer token and keeps session discovery cheap", { timeout: 15000 }, async (t) => {
  const probe = createServer();
  probe.listen(0, "127.0.0.1");
  await once(probe, "listening");
  const { port } = probe.address() as AddressInfo;
  await new Promise<void>((resolve) => probe.close(() => resolve()));

  const token = randomBytes(32).toString("hex");
  const child = spawn(process.execPath, [
    path.resolve(process.env.IGF_MCP_ENTRY ?? "src/bin.ts"), "mcp", "--http",
    "--port", String(port), "-L", `mcp-test-${port}`,
  ], { env: { ...process.env, IGF_MCP_TOKEN: token }, stdio: ["ignore", "pipe", "pipe"] });
  const closed = once(child, "close");
  t.after(async () => { child.kill(); await closed; });
  let stdout = "";
  child.stdout.on("data", (chunk) => { stdout += chunk; });
  let startup = "";
  for await (const chunk of child.stderr) {
    startup += chunk;
    if (startup.includes("MCP listening at")) break;
  }
  assert.match(startup, /MCP listening at/);

  const url = new URL(`http://127.0.0.1:${port}/mcp`);
  assert.equal((await fetch(url)).status, 401);
  const headers = { Authorization: `Bearer ${token}` };
  assert.equal((await fetch(url, { headers: { ...headers, Origin: "https://example.org" } })).status, 403);
  const client = new Client({ name: "http-test", version: "1" });
  try {
    await client.connect(new StreamableHTTPClientTransport(url, { requestInit: { headers } }));
    const response = await client.callTool({ name: "runtime_session_list", arguments: {} });
    assert.deepEqual(response.structuredContent, { sessions: [] });
    assert.equal(stdout, "");
  } finally {
    await client.close();
  }
});
