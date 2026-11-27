import { Hono } from "hono";
import env from "../lib/env.ts";
import { McpHttp } from "../lib/mcp-http.ts";

export const mcp = new McpHttp(env.workdir);

const app = new Hono();

app.onError((error, c) => c.json({ error: error instanceof Error ? error.message : String(error) }, 400));
app.get("/mcp/status", async (c) => c.json(await mcp.status()));
app.put("/mcp/config", async (c) => {
  if (c.req.header("Sec-Fetch-Site") === "cross-site") return c.json({ error: "Cross-site MCP configuration is not allowed" }, 403);
  return c.json(await mcp.configure(await c.req.json()));
});
app.post("/mcp/start", async (c) => {
  if (c.req.header("Sec-Fetch-Site") === "cross-site") return c.json({ error: "Cross-site MCP control is not allowed" }, 403);
  return c.json(await mcp.start());
});
app.post("/mcp/stop", async (c) => {
  if (c.req.header("Sec-Fetch-Site") === "cross-site") return c.json({ error: "Cross-site MCP control is not allowed" }, 403);
  return c.json(await mcp.stop());
});

export default app;
