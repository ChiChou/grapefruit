import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { Client } from "@modelcontextprotocol/client";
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
      "runtime_evidence_list",
      "runtime_evidence_query",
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
