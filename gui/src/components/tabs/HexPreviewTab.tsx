import type { IDockviewPanelProps } from "dockview";
import { useSession } from "@/context/SessionContext";
import { usePlatformQuery } from "@/lib/queries";
import { useFile } from "../preview/source";
import { HexPreview } from "../preview/HexPreview";
export interface HexPreviewTabParams { path: string }
export function HexPreviewTab({ params }: IDockviewPanelProps<HexPreviewTabParams>) {
  const { platform, fruity, droid } = useSession();
  const fs = platform === "droid" ? droid?.fs : fruity?.fs;
  const access = usePlatformQuery(["hexWritable", params.path], () => fs!.access(params.path));
  const source = useFile(params.path, !!access.data);
  return <HexPreview key={source.id} source={source} />;
}
