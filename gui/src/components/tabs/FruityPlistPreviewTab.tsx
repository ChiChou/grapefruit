import type { IDockviewPanelProps } from "dockview";
import { useFile } from "../preview/source";
import { PlistPreview } from "../preview/PlistPreview";
export interface PlistFilePreviewTabParams { path: string; archive?: boolean }
export function FruityPlistPreviewTab({ params }: IDockviewPanelProps<PlistFilePreviewTabParams>) {
  const source = useFile(params.path);
  return <PlistPreview key={source.id} source={source} archive={params.archive} />;
}
