import { readFile } from "node:fs/promises";

import { Hono } from "hono";
import { logger } from "hono/logger";
import { prettyJSON } from "hono/pretty-json";

import getVersion from "./lib/version.ts";
import env from "./lib/env.ts";
import { asset } from "./lib/assets.ts";

import apkRoutes from "./routes/apk.ts";
import deviceRoutes from "./routes/devices.ts";
import transferRoutes from "./routes/transfer.ts";
import dataRoutes from "./routes/data.ts";
import signatureRoutes from "./routes/signatures.ts";
import mcpRoutes from "./routes/mcp.ts";

const app = new Hono();

app.use(logger());
app.use("/api/*", prettyJSON());

const api = new Hono();

api.get("/version", async (c) => {
  const {
    default: { version },
  } = await import("../package.json", {
    with: { type: "json" },
  });

  return c.json({
    frida: await getVersion(env.frida === 16 ? "frida16" : "frida"),
    igf: version,
    node: process.version,
    platform: process.platform,
    arch: process.arch,
  });
});

api.get("/d.ts/pack", async (c) => {
  const p = await asset("agent", "dist", "types", `frida${env.frida}.json`);
  try {
    const data = await readFile(p, "utf8");
    return c.json(JSON.parse(data));
  } catch {
    return c.notFound();
  }
});

api.route("/", apkRoutes);
api.route("/", deviceRoutes);
api.route("/", transferRoutes);
api.route("/", dataRoutes);
api.route("/", signatureRoutes);
api.route("/", mcpRoutes);

app.route("/api", api);
app.all("/api/*", (c) => c.notFound());

export default app;
