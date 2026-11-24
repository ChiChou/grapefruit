import { randomUUID } from "node:crypto";

import type { Device, SpawnOptions } from "frida";

import frida from "../lib/xvii.ts";
import env from "../lib/env.ts";
import { agent } from "../lib/assets.ts";
import { check as restricted } from "../lib/regulation.ts";
import { Writer } from "../lib/log.ts";
import { fnv1a } from "../lib/hash.ts";
import { NSURLStore } from "../lib/store/nsurl.ts";
import { HttpStore } from "../lib/store/http.ts";
import { HookStore } from "../lib/store/hooks.ts";
import { CryptoStore } from "../lib/store/crypto.ts";
import { FlutterStore } from "../lib/store/flutter.ts";
import { JNIStore } from "../lib/store/jni.ts";
import { XPCStore } from "../lib/store/xpc.ts";
import { HermesStore } from "../lib/store/hermes.ts";
import { PrivacyStore } from "../lib/store/privacy.ts";
import { setup as relay } from "../relay.ts";
import type { SessionInfo, Target } from "./protocol.ts";
import type { SessionSocket, SessionStores } from "../types.ts";

type Manager = Pick<ReturnType<typeof frida.getDeviceManager>, "getDeviceById">;

const APP_TTL = parseInt(process.env.IGF_APP_SESSION_TTL_MS || "", 10) || 10 * 60 * 1000;
const INACTIVE_TTL =
  parseInt(process.env.IGF_INACTIVE_SESSION_TTL_MS || "", 10) || 2 * 60 * 1000;
const DAEMON_TTL =
  parseInt(process.env.IGF_DAEMON_SESSION_TTL_MS || "", 10) || 30 * 60 * 1000;

interface Live extends SessionInfo {
  script: Awaited<ReturnType<Awaited<ReturnType<Device["attach"]>>["createScript"]>>;
  session: Awaited<ReturnType<Device["attach"]>>;
  logger: Writer;
  pending?: Promise<void>;
  flush?: () => Promise<void>;
}

async function appPid(device: Device, bundleId: string, platform: Target["platform"]): Promise<{ pid: number; spawned: boolean }> {
  const match = await device.enumerateApplications({
    identifiers: [bundleId],
    scope: frida.Scope.Full,
  });

  const app = match.at(0);
  if (!app) throw new Error(`Application ${bundleId} not found on device`);

  if (app.pid > 0) return { pid: app.pid, spawned: false };

  const devParams = await device.querySystemParameters();
  const opt: SpawnOptions = {};

  if (
    platform === "fruity" &&
    devParams.access === "full" &&
    devParams.os.id === "ios"
  ) {
    opt.env = { DISABLE_TWEAKS: "1" };
  }

  return { pid: await device.spawn(bundleId, opt), spawned: true };
}

function key(target: Target): string {
  if (target.mode === "app") {
    return `app:${target.deviceId}:${target.platform}:${target.bundle}`;
  }
  return `daemon:${target.deviceId}:${target.platform}:${target.pid}`;
}

function stores(deviceId: string, identifier: string): SessionStores {
  return {
    nsurl: new NSURLStore(deviceId, identifier),
    http: new HttpStore(deviceId, identifier),
    hooks: new HookStore(deviceId, identifier),
    crypto: new CryptoStore(deviceId, identifier),
    flutter: new FlutterStore(deviceId, identifier),
    jni: new JNIStore(deviceId, identifier),
    xpc: new XPCStore(deviceId, identifier),
    hermes: new HermesStore(deviceId, identifier),
    privacy: new PrivacyStore(deviceId, identifier),
  };
}

function activeApp(s: Live): boolean {
  return s.mode === "app" && s.platform === "fruity" && s.state === "ready";
}

function ttl(s: Live): number {
  if (s.mode === "daemon") return DAEMON_TTL;
  if (s.lifecycle === "inactive" || s.lifecycle === "background") return INACTIVE_TTL;
  return APP_TTL;
}

export class Sessions {
  #sessions = new Map<string, Live>();
  #manager: Manager;

  constructor(manager: Manager = frida.getDeviceManager()) {
    this.#manager = manager;
    const timer = setInterval(() => this.gc(), 60 * 1000);
    timer.unref?.();
  }

  list(): SessionInfo[] {
    return [...this.#sessions.values()].map((s) => ({
      id: s.id,
      key: s.key,
      state: s.state,
      refs: s.refs,
      createdAt: s.createdAt,
      lastUsed: s.lastUsed,
      lifecycle: s.lifecycle,
      identifier: s.identifier,
      captures: [...s.captures],
      deviceId: s.deviceId,
      platform: s.platform,
      mode: s.mode,
      bundle: s.bundle,
      pid: s.pid,
      name: s.name,
    }));
  }

  async open(target: Target, replace = false): Promise<SessionInfo> {
    const s = await this.acquire({ target, replace });
    this.release(s);
    return this.info(s);
  }

  async capture(params: { session: string; action: string; name?: string }) {
    const { action, name } = params;
    if (!["list", "start", "stop"].includes(action)) throw new Error("Invalid capture action");
    if (typeof params.session !== "string" || !params.session) throw new Error("A session is required");
    if (action !== "list" && (typeof name !== "string" || !name)) throw new Error("A capture name is required");
    if (action === "list" && name !== undefined) throw new Error("capture list takes no name");
    const s = await this.acquire({ session: params.session });
    const operation = (s.pending ?? Promise.resolve()).then(async () => {
      const list = () => s.script.exports.list() as Promise<
        { id: string; active: boolean; available: boolean }[]
      >;
      let captures = await list();
      if (action !== "list") {
        const entry = captures.find((item) => item.id === name);
        if (!entry) throw new Error(`Unknown capture: ${name}`);
        if (action === "start" && !entry.available) throw new Error(`Capture unavailable: ${name}`);
        await s.script.exports[action](name);
        if (action === "stop") await s.flush?.();
        s.captures = action === "start" ? [...new Set([...s.captures, name!])] : s.captures.filter((id) => id !== name);
        captures = await list();
      }
      s.captures = captures.filter((item) => item.active).map((item) => item.id);
      return { session: this.info(s), captures };
    });
    s.pending = operation.then(() => {}, () => {});
    try {
      return await operation;
    } finally {
      this.release(s);
    }
  }

  async close(id: string): Promise<boolean> {
    const s = this.#sessions.get(id);
    if (!s || s.state === "closing") return false;
    s.state = "closing";

    await s.script.unload().catch(() => {});
    await s.flush?.();
    await s.session.detach().catch(() => {});
    await s.logger.close();
    this.#sessions.delete(id);
    return true;
  }

  async gc(): Promise<number> {
    const now = Date.now();
    let n = 0;

    for (const s of [...this.#sessions.values()]) {
      if (s.refs > 0 || s.captures.length > 0) continue;
      if (now - s.lastUsed <= ttl(s)) continue;
      console.info(`[igfd] closing idle session ${s.id}`);
      if (await this.close(s.id)) n++;
    }

    return n;
  }

  async shutdown() {
    await Promise.all([...this.#sessions.keys()].map((id) => this.close(id)));
  }

  async acquire(params: {
    target?: Target;
    session?: string;
    replace?: boolean;
  }): Promise<Live> {
    let s: Live | undefined;

    if (params.session) {
      s = this.#sessions.get(params.session);
      if (!s) throw new Error(`session ${params.session} not found`);
    } else {
      if (!params.target) throw new Error("target or session is required");
      const k = key(params.target);
      s = [...this.#sessions.values()].find((item) => item.key === k);
      if (!s) s = await this.create(params.target, params.replace ?? false);
    }

    if (s.state !== "ready") throw new Error(`session ${s.id} is ${s.state}`);
    s.refs++;
    s.lastUsed = Date.now();
    return s;
  }

  release(s: Live) {
    s.refs = Math.max(0, s.refs - 1);
    s.lastUsed = Date.now();
  }

  info(s: Live): SessionInfo {
    return this.list().find((item) => item.id === s.id)!;
  }

  async create(target: Target, replace: boolean): Promise<Live> {
    if (!target.deviceId || !["fruity", "droid"].includes(target.platform) || !["app", "daemon"].includes(target.mode)) {
      throw new Error("Invalid session target");
    }
    if (target.mode === "app") {
      if (!target.bundle) throw new Error("bundle is required for app sessions");
      if (restricted(target.bundle)) throw new Error("access denied");
    } else if (!Number.isSafeInteger(target.pid) || target.pid! <= 0) {
      throw new Error("pid is required for daemon sessions");
    }

    if (target.mode === "app" && target.platform === "fruity") {
      const other = [...this.#sessions.values()].find(
        (s) => activeApp(s) && s.deviceId === target.deviceId,
      );
      if (other && other.key !== key(target)) {
        if ((other.refs > 0 || other.captures.length > 0) && !replace) {
          throw new Error(
            `iOS app session ${other.id} is active; pass --replace to close it`,
          );
        }
        await this.close(other.id);
      }
    }

    const id = randomUUID();
    const k = key(target);
    const source = await agent(`capture-${target.platform}`);
    const device = await this.#manager.getDeviceById(target.deviceId, env.timeout);
    const { pid, spawned } =
      target.mode === "app"
        ? await appPid(device, target.bundle!, target.platform)
        : { pid: target.pid!, spawned: false };
    const fridaSession = await device.attach(pid).catch(async (error) => {
      if (spawned) await device.resume(pid).catch(() => {});
      throw error;
    });

    const identifier =
      target.mode === "app"
        ? target.bundle!
        : `${target.name || "pid"}-${fnv1a((target.name || "pid") + pid)}`;

    let logger: Writer | undefined;
    try {
      logger = await Writer.open(target.deviceId, identifier);
      const script = await fridaSession.createScript(source);

      const live: Live = {
        id,
        key: k,
        state: "opening",
        refs: 0,
        createdAt: Date.now(),
        lastUsed: Date.now(),
        deviceId: target.deviceId,
        platform: target.platform,
        mode: target.mode,
        bundle: target.bundle,
        pid,
        name: target.name,
        script,
        session: fridaSession,
        logger,
        identifier,
        captures: [],
      };

      const socket = {
        emit: (event: string, ...args: unknown[]) => {
          if (event === "lifecycle") live.lifecycle = String(args[0]);
          return true;
        },
        disconnect: () => {
          if (live.state !== "closing") {
            live.state = "detached";
            void this.close(live.id);
          }
          return undefined;
        },
      } as unknown as SessionSocket;

      fridaSession.detached.connect(() => {
        if (live.state !== "closing") {
          live.state = "detached";
          void this.close(live.id);
        }
      });

      this.#sessions.set(id, live);
      live.flush = relay(socket, script, logger, stores(target.deviceId, identifier));
      await script.load();
      if (spawned) await device.resume(pid);
      live.state = "ready";
      live.lastUsed = Date.now();
      return live;
    } catch (error) {
      if (!(await this.close(id))) {
        await fridaSession.detach().catch(() => {});
        await logger?.close();
      }
      if (spawned) await device.resume(pid).catch(() => {});
      throw error;
    }
  }
}
