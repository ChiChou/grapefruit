import path from "path";
import { licenses } from "./scripts/licenses.ts";
import pkg from "../package.json" with { type: "json" };

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const api = `http://127.0.0.1:${process.env.BACKEND_PORT || process.env.PORT || 31337}`;

// https://vite.dev/config/
export default defineConfig({
  server: {
    port: Number(process.env.WEB_PORT || 5173),
    proxy: {
      "/api": {
        target: api,
        secure: false,
      },
      "/socket.io/": {
        target: api,
        secure: false,
        ws: true,
      },
    },
  },
  define: { __APP_VERSION__: JSON.stringify(pkg.version) },
  plugins: [react(), tailwindcss(), {
    name: "dependency-licenses",
    configureServer(server) {
      let cached: ReturnType<typeof licenses> | undefined;
      server.middlewares.use("/licenses.json", async (_req, res) => {
        try {
          cached ??= licenses();
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify(await cached));
        } catch { cached = undefined; res.statusCode = 500; res.end("License collection failed"); }
      });
    },
    async generateBundle() {
      this.emitFile({ type: "asset", fileName: "licenses.json", source: JSON.stringify(await licenses()) });
    },
  }],
  optimizeDeps: { include: ["@bjorn3/browser_wasi_shim"] },
  assetsInclude: "**/*.wasm",
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "./src"),
      "@agent": path.resolve(import.meta.dirname, "..", "agent", "src", "contracts"),
    },
  },
});
