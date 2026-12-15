import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";

interface Device {
  id: string;
  type: "usb" | "local" | "remote";
  removable: boolean;
  name: string;
}

export function useDevices(refetchInterval?: number) {
  const { t } = useTranslation();
  return useQuery<Device[]>({
    queryKey: ["devices"],
    queryFn: async ({ signal }) => {
      const response = await fetch("/api/devices", { signal });
      if (!response.ok) throw new Error(t("failed_to_fetch_devices"));
      return response.json();
    },
    refetchInterval,
  });
}
