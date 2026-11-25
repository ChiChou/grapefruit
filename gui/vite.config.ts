import path from "path";

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const api = `http://localhost:${process.env.PORT || 31337}`;

// https://vite.dev/config/
export default defineConfig({
  server: {
    proxy: {
      "/api": {
        target: api,
        changeOrigin: true,
        secure: false,
      },
      "/socket.io/": {
        target: api,
        changeOrigin: true,
        secure: false,
        ws: true,
      },
      "/radare2.wasm": {
        target: api,
        changeOrigin: true,
        secure: false,
      },
    },
  },
  plugins: [react(), tailwindcss()],
  optimizeDeps: { include: ["@bjorn3/browser_wasi_shim"] },
  assetsInclude: "**/*.wasm",
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "./src"),
      "@agent": path.resolve(import.meta.dirname, "..", "agent", "types"),
    },
  },
});
