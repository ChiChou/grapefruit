import type { IDockviewPanelProps } from "dockview";
import { useFile } from "../preview/source";
import { ImagePreview } from "../preview/ImagePreview";
export interface ImagePreviewTabParams { path: string }
export function ImagePreviewTab({ params }: IDockviewPanelProps<ImagePreviewTabParams>) {
 const source = useFile(params.path);
 return <ImagePreview key={source.id} source={source} />;
}
