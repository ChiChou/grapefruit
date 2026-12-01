import type { ViewProps } from "@/lib/workspace";
import { useR2 } from "@/context/R2Context";
import { LiveDisassembly } from "@/components/shared/LiveDisassembly";

export function R2DisasmTab(_props: ViewProps) {
  const { addr, showBytes } = useR2();
  return <LiveDisassembly key={addr} address={addr} bytes={showBytes} />;
}
