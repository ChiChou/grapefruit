import type { IDockviewPanelProps } from "dockview";
import { useFile } from "../preview/source";
import { KtxPreview } from "../preview/KtxPreview";
export interface KtxPreviewTabParams { path: string }
export function KtxPreviewTab({ params }: IDockviewPanelProps<KtxPreviewTabParams>) {
 const source = useFile(params.path);
 return <KtxPreview key={source.id} source={source} />;
}
