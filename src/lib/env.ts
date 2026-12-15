import path from "node:path";
import { parseArgs } from "node:util";

import { schema } from "./cli.ts";

const { values: argv } = parseArgs(schema);

const dev = process.env.NODE_ENV === "development";
const production = process.env.NODE_ENV === "production";

const mapping = {
  frida: "FRIDA_VERSION",
  host: "HOST",
  socket: "IGF_SOCKET",
  origin: "IGF_ORIGIN",
  port: "PORT",
  project: "PROJECT_DIR",
} as const;

for (const [argKey, envKey] of Object.entries(mapping)) {
  if (argv[argKey as keyof typeof mapping] && process.env[envKey]) {
    console.warn(
      `Warning: Both command-line argument '--${argKey}' and environment variable
      '${envKey}' are set. The command-line argument will take precedence.`,
    );
  }
}

const defaultHost = "127.0.0.1";
const host =
  (typeof argv.host === "string" ? argv.host : process.env.HOST) || defaultHost;
const socket = typeof argv.socket === "string" ? argv.socket : process.env.IGF_SOCKET;
const origin = typeof argv.origin === "string" ? argv.origin : process.env.IGF_ORIGIN;
if (socket && (argv.host !== undefined || argv.port !== undefined)) {
  throw new Error("--socket cannot be combined with --host or --port");
}
const envAsNumber = (name: string, defaultValue: number) =>
  parseInt(process.env[name.toUpperCase()] || "0") || defaultValue;

const workdir =
  (typeof argv.project === "string" ? argv.project : process.env.PROJECT_DIR) ||
  path.join(process.cwd(), ".igf");

const frida =
  parseInt(argv.frida as string, 10) || envAsNumber("FRIDA_VERSION", 17);

if (frida !== 16 && frida !== 17)
  throw new Error(`Invalid FRIDA_VERSION ${frida}, must be 16 or 17`);

const test = process.env.NODE_ENV === "test";
const noOpen =
  argv["no-open"] === true || process.env.NO_OPEN === "1" || test || dev;

export default {
  frida,
  dev,
  production,
  host,
  socket,
  origin,
  port: parseInt(argv.port as string, 10) || envAsNumber(dev ? "BACKEND_PORT" : "PORT", 31337),
  devPort: dev ? envAsNumber("WEB_PORT", 5173) : undefined,
  timeout: envAsNumber("FRIDA_TIMEOUT", 1000),
  noOpen,
  workdir,
};
