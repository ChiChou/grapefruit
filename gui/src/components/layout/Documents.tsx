import { close } from "@/lib/close-document";
import { URLDocument } from "../shared/URLSchemes";
import { views, SessionDocument } from "./SessionViews";
import { DockviewReact, DockviewDefaultTab, type IDockviewPanelHeaderProps, type IDockviewPanelProps, type DockviewReadyEvent } from "dockview";
import { useTranslation } from "react-i18next";
import { HermesAnalysisTab } from "../tabs/HermesAnalysisTab";
import { FileTab } from "../files/FileWorkspace";
import { ApkBrowserTab } from "../tabs/ApkBrowserTab";
import { FilesTab } from "../tabs/FilesTab";
import { ImagePreviewTab } from "../tabs/ImagePreviewTab";
import { KtxPreviewTab } from "../tabs/KtxPreviewTab";
import { AudioPreviewTab } from "../tabs/AudioPreviewTab";
import { NibPreviewTab } from "../tabs/NibPreviewTab";
import { HexPreviewTab } from "../tabs/HexPreviewTab";
import { TextEditorTab } from "../tabs/TextEditorTab";
import { FruityPlistPreviewTab } from "../tabs/FruityPlistPreviewTab";
import { SQLiteEditorTab } from "../tabs/SQLiteEditorTab";
import { FontPreviewTab } from "../tabs/FontPreviewTab";
import { HermesFileTab } from "../tabs/HermesFileTab";
import { XCPrivacyTab } from "../tabs/XCPrivacyTab";
import { AssetCatalogTab } from "../tabs/AssetCatalogTab";
import { DexViewerTab } from "../tabs/DexViewerTab";
const components = {
    ...Object.fromEntries(Object.keys(views).map((component) => [component, function Document({ params }: IDockviewPanelProps) { return <SessionDocument component={component} params={params} />; }])),
    urlScheme: URLDocument,
    file: FileTab,
    apkBrowser: ApkBrowserTab,
    files: FilesTab,
    imagePreview: ImagePreviewTab,
    ktxPreview: KtxPreviewTab,
    audioPreview: AudioPreviewTab,
    hexPreview: HexPreviewTab,
    nibPreview: NibPreviewTab,
    textEditor: TextEditorTab,
    plistPreview: FruityPlistPreviewTab,
    sqliteEditor: SQLiteEditorTab,
    fontPreview: FontPreviewTab,
    hermesFile: HermesFileTab,
    hermesAnalysis: HermesAnalysisTab,
    xcprivacy: XCPrivacyTab,
    assetCatalog: AssetCatalogTab,
    dexViewer: DexViewerTab,
};
function Tab(props: IDockviewPanelHeaderProps) {
  const { t } = useTranslation();
  const browser = props.api.id === "files_tab";
  if (browser || props.api.id === "home") {
    const title = t(browser ? "file_browser" : "home");
    return <div className="dv-default-tab" title={title}><span className="dv-default-tab-content">{title}</span></div>;
  }
  return <DockviewDefaultTab {...props} closeActionOverride={() => { const panel = props.containerApi.getPanel(props.api.id); if (panel) close(panel); }} />;
}
export function Documents({ onReady }: { onReady(event: DockviewReadyEvent): void }) {
  return <DockviewReact theme={{ name: "app", className: "dockview-theme-app" }} onReady={onReady} components={components} defaultRenderer="always" defaultTabComponent={Tab} />;
}
