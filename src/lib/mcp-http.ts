import { createHash, timingSafeEqual } from "node:crypto";
import { serve } from "@hono/node-server";
import {
  type McpServer,
  createMcpHandler,
  hostHeaderValidationResponse,
  localhostAllowedHostnames,
  localhostAllowedOrigins,
  originValidationResponse,
} from "@modelcontextprotocol/server";

export function listen(factory: () => McpServer, port: number, token?: string) {
  if (!Number.isSafeInteger(port) || port < 1024 || port > 65535) {
    throw new Error("MCP port must be an integer from 1024 to 65535");
  }
  if (!token || token.length < 24 || token.length > 512) {
    throw new Error("Set IGF_MCP_TOKEN to a bearer token of 24 to 512 characters");
  }
  const digest = (value: string) => createHash("sha256").update(value).digest();
  const expected = digest(token);
  const handler = createMcpHandler(factory, { responseMode: "json" });
  const fetch = async (request: Request) => {
    if (new URL(request.url).pathname !== "/mcp") return new Response("Not found", { status: 404 });
    const rejected = hostHeaderValidationResponse(request, localhostAllowedHostnames())
      ?? originValidationResponse(request, localhostAllowedOrigins());
    if (rejected) return rejected;
    const authorization = request.headers.get("Authorization") ?? "";
    const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
    if (!token || !timingSafeEqual(digest(token), expected)) {
      return new Response(JSON.stringify({ error: "invalid_token" }), {
        status: 401,
        headers: { "Content-Type": "application/json", "WWW-Authenticate": "Bearer" },
      });
    }
    return handler.fetch(request);
  };

  const node = serve({ fetch, hostname: "127.0.0.1", port }, () => {
    console.error(`MCP listening at http://127.0.0.1:${port}/mcp`);
  });
  const close = () => {
    node.close();
    void handler.close();
  };
  process.once("SIGINT", close);
  process.once("SIGTERM", close);
}
