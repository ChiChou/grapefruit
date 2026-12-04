import type { IDockviewPanelProps } from "dockview";
import { useDock } from "@/context/DockContext";
import { useFile } from "../preview/source";
import { TextPreview } from "../preview/TextPreview";
export interface TextEditorTabParams { path: string; writable?: boolean }
export function TextEditorTab({ params }: IDockviewPanelProps<TextEditorTabParams>) {
 const source = useFile(params.path, params.writable);
 const { openSingletonPanel } = useDock();
 return <TextPreview key={source.id} source={source} onHex={() => openSingletonPanel({ id: `hexPreview-${params.path}`, component: "hexPreview", title: source.name, params: { path: params.path } })} />;
}
