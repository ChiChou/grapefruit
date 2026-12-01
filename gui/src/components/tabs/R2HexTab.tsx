import type { ViewProps } from "@/lib/workspace";
import { useR2 } from "@/context/R2Context";
import { MemoryPreviewTab } from "./MemoryPreviewTab";

export function R2HexTab(_props: ViewProps) {
  const { addr } = useR2();
  return <MemoryPreviewTab key={addr} params={{ address: addr, size: 512 }} />;
}
