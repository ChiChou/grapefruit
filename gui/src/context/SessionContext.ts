import React from "react";
import {
  type Backend,
  type UI,
  type AsyncFruityRPC,
  type AsyncDroidRPC,
  type SessionClientEvents,
  type SessionServerEvents,
} from "@/lib/rpc";
import type { Socket } from "socket.io-client";

export const Status = {
  Connecting: "connecting",
  Ready: "ready",
  Disconnected: "disconnected",
} as const;

export type StatusType = (typeof Status)[keyof typeof Status];

export type Lifecycle = Parameters<SessionClientEvents["lifecycle"]>[0];

export function activity(status: StatusType, lifecycle?: Lifecycle) {
  if (status !== Status.Ready) return status;
  if (lifecycle === "background") return "suspended";
  if (lifecycle === "inactive" || lifecycle === "foreground") return "inactive";
  return status;
}

export const Platform = {
  Fruity: "fruity",
  Droid: "droid",
} as const;

export type PlatformType = (typeof Platform)[keyof typeof Platform];

export const Mode = {
  App: "app",
  Daemon: "daemon",
} as const;

export type ModeType = (typeof Mode)[keyof typeof Mode];

export type LoggerCallback = (level: string, message: string) => void;
export type SysLoggerCallback = (message: string) => void;

interface SessionContextType {
  platform: PlatformType | undefined;
  mode: ModeType | undefined;
  device: string | undefined;
  bundle: string | undefined;
  pid: number | undefined;
  /** Project identifier for data API calls (bundle ID for app, name-hash for daemon) */
  identifier: string | undefined;
  /** Typed iOS RPC API. Throws if connected to Android. */
  fruity: AsyncFruityRPC | null;
  backend: Backend | null;
  ui: UI | null;
  /** Typed Android RPC API. Throws if connected to iOS. */
  droid: AsyncDroidRPC | null;
  status: StatusType;
  lifecycle?: Lifecycle;
  socket: Socket<SessionClientEvents, SessionServerEvents> | null;
  /** Frida major version (16 or 17). Defaults to 17. */
  fridaMajor: number;
}

const defaultContext: SessionContextType = {
  platform: undefined,
  mode: undefined,
  device: undefined,
  bundle: undefined,
  pid: undefined,
  identifier: undefined,
  fruity: null,
  backend: null,
  ui: null,
  droid: null,
  status: Status.Disconnected,
  socket: null,
  fridaMajor: 17,
};

export const SessionContext = React.createContext(defaultContext);
export const useSession = () => React.useContext(SessionContext);
