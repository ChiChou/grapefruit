import { createContext, useContext, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Status, useSession } from "./SessionContext";

export type Runtime = "reactNative" | "flutter" | "il2cpp";
export type Runtimes = Record<Runtime, boolean>;
const absent: Runtimes = { reactNative: false, flutter: false, il2cpp: false };
const Context = createContext<Runtimes>(absent);
export const useRuntimes = () => useContext(Context);

export function RuntimeProvider({ children }: { children: ReactNode }) {
  const { fruity, droid, platform, device, pid, socket, status } = useSession();
  const api = platform === "droid" ? droid : fruity;
  const { data } = useQuery({
    queryKey: ["runtimes", device, pid, socket?.id],
    queryFn: async () => {
      const [rn, pins, il2cpp] = await Promise.allSettled([api!.rn.arch(), api!.pins.list(), api!.il2cpp.available()]);
      return {
        reactNative: rn.status === "fulfilled" && (rn.value.legacy || rn.value.bridgeless),
        flutter: pins.status === "fulfilled" && pins.value.some((pin) => pin.id === "flutter" && pin.available),
        il2cpp: il2cpp.status === "fulfilled" && il2cpp.value,
      };
    },
    enabled: !!api && status === Status.Ready,
    refetchInterval: 5000,
    gcTime: 0,
  });
  return <Context.Provider value={status === Status.Ready ? data ?? absent : absent}>{children}</Context.Provider>;
}

export function RuntimeGate({ runtime, children }: { runtime: Runtime; children: ReactNode }) {
  const runtimes = useRuntimes();
  return runtimes[runtime] ? children : <div className="p-4 text-xs text-muted-foreground">{runtime === "reactNative" ? "React Native" : runtime === "il2cpp" ? "IL2CPP" : "Flutter"} / unavailable</div>;
}
