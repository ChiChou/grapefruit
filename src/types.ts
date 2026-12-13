import type { Remote, ui } from "./rpc/contract.ts";
import type { Socket } from "socket.io";

import type { NSURLStore } from "./lib/store/nsurl.ts";
import type { HookStore } from "./lib/store/hooks.ts";
import type { CryptoStore } from "./lib/store/crypto.ts";
import type { FlutterStore } from "./lib/store/flutter.ts";
import type { JNIStore } from "./lib/store/jni.ts";
import type { XPCStore } from "./lib/store/xpc.ts";
import type { HermesStore } from "./lib/store/hermes.ts";
import type { PrivacyStore } from "./lib/store/privacy.ts";
import type { HttpStore } from "./lib/store/http.ts";

import type { ClientToServerEvents, ServerToClientEvents } from "./rpc/events.ts";
export type { ClientToServerEvents, ServerToClientEvents, FlutterEvent, MemoryScanEvent } from "./rpc/events.ts";

export type Platform = "fruity" | "droid";
export type Mode = "app" | "daemon";

export interface SessionParams {
  action?: "attach" | "launch";
  platform: Platform;
  mode: Mode;
  deviceId: string;
  bundle?: string;
  pid?: number;
  name?: string;
}

export interface SessionStores {
  nsurl: NSURLStore;
  http: HttpStore;
  hooks: HookStore;
  crypto: CryptoStore;
  flutter: FlutterStore;
  jni: JNIStore;
  xpc: XPCStore;
  hermes: HermesStore;
  privacy: PrivacyStore;
}

export interface SessionData {
  ui?: Remote<typeof ui>;
}

export type SessionSocket = Socket<ClientToServerEvents, ServerToClientEvents, {}, SessionData>;
