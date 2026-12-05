import { serve } from "@hono/node-server";
import { serveStatic } from "@hono/node-server/serve-static";

import app from "./app.ts";
import attach from "./ws.ts";
import env from "./lib/env.ts";
import getVersion from "./lib/version.ts";
import open from "./lib/open.ts";
import { asset } from "./lib/assets.ts";
import { mcp } from "./routes/mcp.ts";

{
  if (!["16", "17"].includes(String(env.frida))) {
    console.error(
      "Invalid Frida version specified. Use --frida 16 or --frida 17.",
    );
    process.exit(1);
  }
}

{
  function serveWeb(root: string) {
    for (const path of ["/assets/*", "/licenses.json", "/disasm/*", "/image-codecs/*", "/kuna/*", "/ddc/*", "/hermes/*", "/flutter/*", "/lief/*"]) {
      app.use(path, serveStatic({ root }));
    }
    app.use("/*", serveStatic({ root, path: "index.html" }));
  }

  if (!env.dev) {
    serveWeb(asset("gui", "dist"));
  }
}

const server = serve(
  {
    fetch: app.fetch,
    port: env.port,
    hostname: env.host,
  },
  async (info) => {
    const {
      default: { version },
    } = await import("../package.json", { with: { type: "json" } });
    const fridaVer = await getVersion(env.frida === 16 ? "frida16" : "frida");
    const host = info.family === "IPv6" ? `[${info.address}]` : info.address;

    // prettier-ignore
    console.info(`
Grapefruit v${version} (Frida ${fridaVer})

  Web UI  http://${host}:${info.port}
  API     http://${host}:${info.port}/api${env.dev ? "\n  Mode    development" : ""}
`);

    const url = `http://${host}:${info.port}`;
    if (!env.noOpen) open(url);
    attach(server);
  },
);

for (const sig of ["SIGINT", "SIGTERM", "SIGBEAK"]) {
  process.on(sig, () => {
    console.log("received signal", sig);
    void mcp.stop();
    server.close();

    // force close
    process.exit();
  });
}

process
  .on("uncaughtException", (err) => {
    console.error("Uncaught Exception:", err);
  })
  .on("unhandledRejection", (reason, promise) => {
    console.error("Unhandled Rejection at:", promise, "reason:", reason);
  });
