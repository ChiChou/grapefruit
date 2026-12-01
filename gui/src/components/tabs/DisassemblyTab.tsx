import type { ViewProps } from "@/lib/workspace";
import { LiveDisassembly } from "@/components/shared/LiveDisassembly";

export interface DisassemblyTabParams {
  address: string;
  name?: string;
  modulePath?: string;
  view?: import("@/lib/disasm/panels").View;
  panelId?: string;
  selection?: string;
  request?: string;
}

export function DisassemblyTab({ params }: ViewProps<DisassemblyTabParams>) {
  return <LiveDisassembly address={params?.address ?? ""} name={params?.name} initialMode={params?.view} panelId={params?.panelId} selection={params?.selection} request={params?.request} />;
}
