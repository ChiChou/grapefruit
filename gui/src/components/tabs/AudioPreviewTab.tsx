import type { IDockviewPanelProps } from "dockview";
import { useFile } from "../preview/source";
import { AudioPreview } from "../preview/AudioPreview";
export interface AudioPreviewTabParams { path: string }
export function AudioPreviewTab({ params }: IDockviewPanelProps<AudioPreviewTabParams>) {
 const source = useFile(params.path);
 return <AudioPreview key={source.id} source={source} />;
}
