import type { AndroidWebViewInfo } from "@agent/droid/modules/webview";

export function status({ interfaces, interfacesComplete }: Pick<AndroidWebViewInfo, "interfaces" | "interfacesComplete">) {
  if (!interfacesComplete) return interfaces.length ? "bridge_partial" : "bridge_unavailable";
  return interfaces.length ? "bridge_reported" : "bridge_empty";
}
