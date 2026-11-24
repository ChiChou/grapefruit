import { spawn } from "node:child_process";
import net from "node:net";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

import { paths, readManifest, stale } from "./run.ts";
import { stringify, type Request, type Response } from "./protocol.ts";

type WithoutId<T> = T extends { id: number } ? Omit<T, "id"> : never;
type Params = WithoutId<Request>;

let nextId = 1;

function entryArgs(args: string[]): string[] {
  const entry = process.argv[1];
  const commands = new Set(["daemon", "session", "capture", "evidence"]);
  if (entry && !entry.startsWith("-") && !commands.has(entry)) {
    return [entry, ...args];
  }
  return args;
}

function connect(endpoint: string): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(endpoint);
    socket.once("connect", () => resolve(socket));
    socket.once("error", reject);
  });
}

async function send<T>(endpoint: string, msg: Params): Promise<T> {
  const socket = await connect(endpoint);
  const id = nextId++;
  const req = { id, ...msg } as Request;

  return new Promise<T>((resolve, reject) => {
    let buf = "";

    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      buf += chunk;
      const idx = buf.indexOf("\n");
      if (idx === -1) return;

      const line = buf.slice(0, idx);
      socket.end();

      try {
        const res = JSON.parse(line) as Response;
        if (res.id !== id) {
          reject(new Error("daemon returned mismatched response id"));
        } else if (res.ok) {
          resolve(res.result as T);
        } else {
          reject(new Error(res.error));
        }
      } catch (e) {
        reject(e);
      }
    });
    socket.on("error", reject);
    socket.on("close", () => reject(new Error("Daemon disconnected before returning a result")));
    socket.setTimeout(30_000, () => socket.destroy(new Error("Daemon request timed out")));
    socket.write(stringify(req) + "\n");
  });
}

async function ping(endpoint: string): Promise<{ project: string; protocol?: number } | null> {
  try {
    return await send(endpoint, { method: "ping", params: {} });
  } catch {
    return null;
  }
}

function compatible(info: { project: string; protocol?: number }, project: string) {
  if (info.protocol !== 2) throw new Error("An older daemon is running. Run igf daemon stop, then retry");
  if (path.resolve(info.project) !== project) throw new Error(`Daemon uses project ${info.project}; select its --project or use a different --label`);
}

function spawnDaemon(label: string, extra: string[]) {
  const args = entryArgs(["daemon", "run", "--label", label, ...extra]);
  const child = spawn(process.execPath, args, {
    detached: true,
    stdio: "ignore",
    env: { ...process.env, IGF_DAEMON: "1" },
  });
  child.unref();
}

export interface ClientOpts {
  label?: string;
  project?: string;
  frida?: string;
}

export async function endpoint(opts: ClientOpts = {}): Promise<string> {
  const label = opts.label ?? "default";
  const extra: string[] = [];
  const project = path.resolve(opts.project ?? process.env.PROJECT_DIR ?? ".igf");
  extra.push("--project", project);
  if (opts.frida) extra.push("--frida", opts.frida);

  const known = await readManifest(label);
  const running = known && await ping(known.endpoint);
  if (running) { compatible(running, project); return known!.endpoint; }

  await stale(label);
  spawnDaemon(label, extra);

  for (let i = 0; i < 100; i++) {
    const manifest = await readManifest(label);
    const info = manifest && await ping(manifest.endpoint);
    if (info) { compatible(info, project); return manifest!.endpoint; }
    await sleep(50);
  }

  const p = paths(label);
  throw new Error(`daemon did not start at ${p.endpoint}`);
}

export async function call<T>(msg: Params, opts: ClientOpts = {}): Promise<T> {
  return send<T>(await endpoint(opts), msg);
}

export async function callKnown<T>(msg: Params, opts: ClientOpts = {}): Promise<T> {
  const label = opts.label ?? "default";
  const known = await readManifest(label);
  if (!known) throw new Error(`daemon ${label} is not running`);
  if (msg.method !== "shutdown") {
    const info = await ping(known.endpoint);
    if (!info) throw new Error(`daemon ${label} is not running`);
    compatible(info, path.resolve(opts.project ?? process.env.PROJECT_DIR ?? ".igf"));
  }
  return send<T>(known.endpoint, msg);
}
