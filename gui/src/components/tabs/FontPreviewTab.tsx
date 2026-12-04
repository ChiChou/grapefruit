import type { IDockviewPanelProps } from "dockview";
import { useFile } from "../preview/source";
import { FontPreview } from "../preview/FontPreview";
export interface FontPreviewTabParams { path: string }
export function FontPreviewTab({ params }: IDockviewPanelProps<FontPreviewTabParams>) {
  const source = useFile(params.path);
  return <FontPreview key={source.id} source={source} />;
}
