import { type ReactNode, useMemo, useEffect, useState } from "react";
import { Navigate, useParams, useSearchParams } from "react-router";
import { io, Socket } from "socket.io-client";

import {
  Status,
  Mode,
  SessionContext,
  type StatusType,
  type Lifecycle,
  type PlatformType,
  type ModeType,
} from "@/context/SessionContext";

import {
  createAPI,
  version,
  type UI,
  type SessionClientEvents,
  type SessionServerEvents,
} from "@/lib/rpc";
import { fnv1a } from "@/lib/hash";

import { CrashDialog, type CrashDetail } from "@/components/shared/CrashDialog";
import { DeniedDialog } from "@/components/shared/DeniedDialog";

function SessionProvider({ children }: { children: ReactNode }) {
  const params = useParams();
  const [searchParams] = useSearchParams();

  // Extract platform, mode, device from route params
  const platform = params.platform as PlatformType | undefined;
  const mode = params.mode as ModeType | undefined;
  const device = params.device;

  // For app mode, use bundle; for daemon mode, use pid from URL
  const bundle = mode === Mode.App ? params.target : undefined;
  const targetPid = mode === Mode.Daemon ? parseInt(params.target || "0", 10) : undefined;
  const [processName] = useState(() => mode === Mode.Daemon ? (searchParams.get("name") ?? undefined) : undefined);

  const [action] = useState(() => searchParams.get("action"));
  const [status, setStatus] = useState<StatusType>(Status.Disconnected);
  const [lifecycle, setLifecycle] = useState<Lifecycle>();
  const [pid, setPid] = useState<number | undefined>(targetPid);
  const [fridaMajor, setFridaMajor] = useState(17);
  const [crashDetail, setCrashDetail] = useState<CrashDetail | null>(null);
  const [denied, setDenied] = useState(false);

  useEffect(() => {
    fetch("/api/version")
      .then((r) => r.json())
      .then((v: { frida: string }) => {
        const major = parseInt(v.frida, 10);
        if (major === 16 || major === 17) setFridaMajor(major);
      })
      .catch(() => {});
  }, []);

  // Compute project identifier matching server-side logic
  const identifier = useMemo(() => {
    if (mode === Mode.App && bundle) return bundle;
    if (mode === Mode.Daemon && targetPid) {
      const pname = processName || "pid";
      return `${pname}-${fnv1a(pname + targetPid)}`;
    }
    return undefined;
  }, [mode, bundle, targetPid, processName]);

  const { socket, fruity, droid, backend, ui, stop } = useMemo(() => {
    if (!device || !platform || !mode) {
      console.warn("Device, platform, or mode missing from URL.");
      return { socket: null, fruity: null, droid: null, backend: null, ui: null, stop: null };
    }

    // Build query params based on mode
    const query: Record<string, string> = { device, platform, mode };
    if (mode === Mode.App && bundle) {
      query.bundle = bundle;
      if (action === "attach" || action === "launch") query.action = action;
    } else if (mode === Mode.Daemon && targetPid) {
      query.pid = String(targetPid);
      if (processName) query.name = processName;
    }

    const socket: Socket<SessionClientEvents, SessionServerEvents> = io(
      "/session",
      { query, auth: { protocol: version }, autoConnect: false, forceNew: true },
    );

    socket
      .on("denied", () => {
        setDenied(true);
      })
      .on("invalid", () => {
        // bug workaround: first time connection
        // the server receives empty query
        location.reload();
      })
      .on("ready", (newPid: number) => {
        console.log("socket.io ready");
        setStatus(Status.Ready);
        setPid(newPid);
      })
      .on("lifecycle", (event) => {
        if (mode === Mode.App && ["inactive", "active", "foreground", "background"].includes(event)) setLifecycle(event);
      })
      .on("log", (level: string, message: string) => {
        console.log("agent log", level, message);
      })
      .on("syslog", (message: string) => {
        console.log("syslog", message);
      })
      .on("connect", () => {
        console.debug("socket.io connect");
        if (query.action) {
          query.action = "attach";
          const url = new URL(window.location.href);
          url.searchParams.delete("action");
          window.history.replaceState(window.history.state, "", url);
        }
        setStatus(Status.Connecting);
        setLifecycle(undefined);
      })
      .on("fatal", (detail) => {
        setCrashDetail(detail as CrashDetail);
      })
      .on("disconnect", () => {
        console.debug("socket.io disconnect");
        setStatus(Status.Disconnected);
        setLifecycle(undefined);
        if (mode === Mode.App) {
          setPid(undefined);
        }
      });

    const ui: UI = { workspace: { activePanel: () => null } };
    return { socket, ui, ...createAPI(socket, platform, ui) };
  }, [device, platform, mode, bundle, targetPid, processName, action]);

  useEffect(() => {
    setStatus(socket ? Status.Connecting : Status.Disconnected);
    setLifecycle(undefined);
    socket?.connect();
    return () => {
      stop?.();
      socket?.disconnect();
    };
  }, [socket, stop]);

  const contextValue = useMemo(
    () => ({
      platform,
      mode,
      device,
      bundle,
      pid,
      identifier,
      backend,
      ui,
      fruity,
      droid,
      status,
      lifecycle,
      socket,
      fridaMajor,
    }),
    [platform, mode, device, bundle, pid, identifier, backend, ui, fruity, droid, status, lifecycle, socket, fridaMajor],
  );

  // Validate required params
  if (!device || !platform || !mode) {
    return <Navigate to="/" replace />;
  }

  // For app mode, bundle is required
  if (mode === Mode.App && !bundle) {
    return <Navigate to="/" replace />;
  }

  // For daemon mode, pid is required
  if (mode === Mode.Daemon && !targetPid) {
    return <Navigate to="/" replace />;
  }

  return (
    <SessionContext.Provider value={contextValue}>
      {children}
      <DeniedDialog open={denied} />
      <CrashDialog detail={crashDetail} showRelaunch={mode === Mode.App} />
    </SessionContext.Provider>
  );
}

export default SessionProvider;
