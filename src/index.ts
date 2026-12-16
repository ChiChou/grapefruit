import { once } from "node:events";
import { address, http, listen, loopback, origin } from "./lib/web.ts";
import { serveStatic } from "@hono/node-server/serve-static";

import app from "./app.ts";
import attach from "./ws.ts";
import env from "./lib/env.ts";
import getVersion from "./lib/version.ts";
import open from "./lib/open.ts";
import { asset } from "./lib/assets.ts";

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

async function main() {
  const config = {
    host: env.host,
    port: env.port,
    socket: env.socket,
    devPort: env.devPort,
    origin: env.origin === undefined ? undefined : origin(env.origin),
  };
  const server = http(app.fetch, config);
  attach(server, config);
  listen(server, config);
  await once(server, "listening");
  const info = server.address()!;
  if (typeof info !== "string" && !loopback(info.address)) {
    console.warn(
      `WARNING: IGF is listening on ${info.address} without authentication. ` +
      "Anyone who can reach this port can control connected devices and access project data. " +
      "Restrict the port to a trusted network or use an authenticated reverse proxy.",
    );
  }

  const {
    default: { version },
  } = await import("../package.json", { with: { type: "json" } });
  const fridaVer = await getVersion(env.frida === 16 ? "frida16" : "frida");
  const url = config.origin ?? address(config.host, config.port);
  console.info(`
Grapefruit v${version} (Frida ${fridaVer})

  Web UI  ${url}
  API     ${url}/api${config.socket ? "\n  Socket  " + config.socket : ""}${env.dev ? "\n  Mode    development" : ""}
`);
  if (!env.noOpen && !config.socket) open(url);

  for (const sig of ["SIGINT", "SIGTERM", "SIGBEAK"]) {
    process.on(sig, () => {
      console.log("received signal", sig);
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
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
