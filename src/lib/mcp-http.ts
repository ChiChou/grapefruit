import { createHash, timingSafeEqual } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { serve } from "@hono/node-server";
import {
  createMcpHandler,
  hostHeaderValidationResponse,
  localhostAllowedHostnames,
  localhostAllowedOrigins,
  originValidationResponse,
} from "@modelcontextprotocol/server";
import { server as tools } from "../mcp.ts";

interface Config {
  port: number;
  tokenHash?: string;
}

export interface McpStatus {
  running: boolean;
  port: number;
  tokenConfigured: boolean;
  url: string;
}

const hash = (value: string) => createHash("sha256").update(value).digest("hex");

export class McpHttp {
  #project: string;
  #config?: Config;
  #node?: ReturnType<typeof serve>;
  #handler?: ReturnType<typeof createMcpHandler>;

  constructor(project: string) {
    this.#project = path.resolve(project);
  }

  async #load(): Promise<Config> {
    if (this.#config) return this.#config;
    try {
      const value = JSON.parse(await readFile(path.join(this.#project, "data", "mcp.json"), "utf8"));
      this.#config = {
        port: this.#port(value.port),
        ...(typeof value.tokenHash === "string" && /^[a-f0-9]{64}$/.test(value.tokenHash) ? { tokenHash: value.tokenHash } : {}),
      };
    } catch {
      this.#config = { port: 31339 };
    }
    return this.#config;
  }

  #port(value: unknown): number {
    const port = Number(value);
    if (!Number.isSafeInteger(port) || port < 1024 || port > 65535) {
      throw new Error("MCP port must be an integer from 1024 to 65535");
    }
    return port;
  }

  async #save(config: Config) {
    await mkdir(path.join(this.#project, "data"), { recursive: true });
    await writeFile(path.join(this.#project, "data", "mcp.json"), JSON.stringify(config, null, 2) + "\n", { mode: 0o600 });
  }

  async status(): Promise<McpStatus> {
    const config = await this.#load();
    return {
      running: !!this.#node,
      port: config.port,
      tokenConfigured: !!config.tokenHash,
      url: `http://127.0.0.1:${config.port}/mcp`,
    };
  }

  async configure(input: { port?: unknown; token?: unknown }): Promise<McpStatus> {
    if (this.#node) throw new Error("Stop the MCP server before changing its configuration");
    const current = await this.#load();
    const next: Config = { ...current };
    if (input.port !== undefined) next.port = this.#port(input.port);
    if (input.token !== undefined) {
      if (typeof input.token !== "string" || input.token.length < 24 || input.token.length > 512) {
        throw new Error("Access token must contain 24 to 512 characters");
      }
      next.tokenHash = hash(input.token);
    }
    this.#config = next;
    await this.#save(next);
    return this.status();
  }

  async start(): Promise<McpStatus> {
    if (this.#node) return this.status();
    const config = await this.#load();
    if (!config.tokenHash) throw new Error("Set an access token before starting the MCP server");
    const handler = createMcpHandler(() => tools({ project: this.#project }), {
      responseMode: "json",
      onerror: (error) => console.error("MCP request failed", error),
    });
    const fetch = async (request: Request) => {
      if (new URL(request.url).pathname !== "/mcp") return new Response("Not found", { status: 404 });
      const rejected = hostHeaderValidationResponse(request, localhostAllowedHostnames())
        ?? originValidationResponse(request, localhostAllowedOrigins());
      if (rejected) return rejected;
      const authorization = request.headers.get("Authorization") ?? "";
      const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
      const actual = Buffer.from(hash(token));
      const expected = Buffer.from(config.tokenHash!);
      if (!token || actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
        return new Response(JSON.stringify({ error: "invalid_token" }), {
          status: 401,
          headers: { "Content-Type": "application/json", "WWW-Authenticate": "Bearer" },
        });
      }
      return handler.fetch(request);
    };

    try {
      const node = await new Promise<ReturnType<typeof serve>>((resolve, reject) => {
        const value = serve({ fetch, hostname: "127.0.0.1", port: config.port }, () => resolve(value));
        value.once("error", reject);
      });
      this.#handler = handler;
      this.#node = node;
      return this.status();
    } catch (error) {
      await handler.close().catch(() => {});
      throw error;
    }
  }

  async stop(): Promise<McpStatus> {
    const node = this.#node;
    const handler = this.#handler;
    this.#node = undefined;
    this.#handler = undefined;
    await handler?.close().catch(() => {});
    if (node) await new Promise<void>((resolve) => node.close(() => resolve()));
    return this.status();
  }
}
