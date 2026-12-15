import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";

import type { Application, Device, DeviceInfo, Process } from "@/types/device";

interface QueryOptions {
  enabled?: boolean;
  refetchInterval?: number;
}

async function json<T>(path: string, message: string, signal: AbortSignal): Promise<T> {
  const response = await fetch(path, { signal });
  if (!response.ok) throw new Error(message);
  return response.json();
}

export function useDevices(refetchInterval?: number) {
  const { t } = useTranslation();
  return useQuery<Device[], Error>({
    queryKey: ["devices"],
    queryFn: ({ signal }) => json<Device[]>("/api/devices", t("failed_to_fetch_devices"), signal),
    refetchInterval,
  });
}

export function useDeviceInfo(device?: string) {
  const { t } = useTranslation();
  return useQuery<DeviceInfo, Error>({
    queryKey: ["deviceInfo", device],
    queryFn: ({ signal }) =>
      json<DeviceInfo>(`/api/device/${encodeURIComponent(device!)}/info`, t("failed_to_fetch_device_info"), signal),
    enabled: !!device,
    staleTime: 30_000,
  });
}

export function useApps(device?: string, platform?: string | null, options?: QueryOptions) {
  const { t } = useTranslation();
  return useQuery<Application[], Error>({
    queryKey: ["apps", device, platform || undefined],
    queryFn: ({ signal }) => {
      const query = platform ? `?platform=${encodeURIComponent(platform)}` : "";
      return json<Application[]>(`/api/device/${encodeURIComponent(device!)}/apps${query}`, t("failed_to_fetch_apps"), signal);
    },
    enabled: !!device && (options?.enabled ?? true),
    refetchInterval: options?.refetchInterval,
  });
}

export function useProcesses(device?: string, options?: QueryOptions) {
  const { t } = useTranslation();
  return useQuery<Process[], Error>({
    queryKey: ["processes", device],
    queryFn: ({ signal }) =>
      json<Process[]>(`/api/device/${encodeURIComponent(device!)}/processes`, t("failed_to_fetch_processes"), signal),
    enabled: !!device && (options?.enabled ?? true),
    refetchInterval: options?.refetchInterval,
  });
}
