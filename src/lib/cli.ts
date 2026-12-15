import type { ParseArgsConfig } from "node:util";

export const schema: ParseArgsConfig = {
  args: process.argv.slice(2),
  options: {
    frida: { type: "string" },
    socket: { type: "string" },
    origin: { type: "string" },
    host: { type: "string" },
    port: { type: "string" },
    help: { type: "boolean", short: "h" },
    "no-open": { type: "boolean" },
    project: { type: "string" },
  },
  allowPositionals: true,
  strict: false,
};
