import { useContext } from "react";
import { ArtifactPanels } from "./ArtifactPanels";
import { RemoteFileTab } from "../files/RemoteFileTab";
import { WorkspaceActions } from "./WorkspaceActions";
import { DropdownMenu, DropdownMenuTrigger, DropdownMenuContent, DropdownMenuItem } from "../ui/dropdown-menu";
import { Ellipsis, X } from "lucide-react";
import { Button } from "../ui/button";
import type { IDockviewHeaderActionsProps } from "dockview";
import { close, approve } from "@/lib/close-document";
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
    nativeFile: RemoteFileTab,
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
  const artifacts = useContext(ArtifactPanels);
  const component = props.api.component;
  if (["nativeFile", "dexViewer", "hermesFile", "hermesAnalysis"].includes(component) || artifacts?.panels.some((panel) => panel.id === props.api.id)) return <span data-analysis-tab />;
  const browser = props.api.id === "files_tab";
  if (browser || props.api.id === "home") {
    const title = t(browser ? "file_browser" : "home");
    return <div className="dv-default-tab" title={title}><span className="dv-default-tab-content">{title}</span></div>;
  }
  return <DockviewDefaultTab {...props} closeActionOverride={() => { const panel = props.containerApi.getPanel(props.api.id); if (panel) close(panel); }} />;
}
function Actions({ activePanel, panels }: IDockviewHeaderActionsProps) {
  const artifacts = useContext(ArtifactPanels);
  const documents = panels.filter((panel) => !["nativeFile", "dexViewer", "hermesFile", "hermesAnalysis"].includes(panel.api.component) && !artifacts?.panels.some((entry) => entry.id === panel.id));
  const closable = documents.filter((panel) => !["home", "files_tab"].includes(panel.id));
  async function closeGroup() {
    for (const panel of closable) {
      if (!await approve(panel.view.content.element)) { panel.api.setActive(); return; }
    }
    for (const panel of closable) panel.api.close();
  }
  return <div className="flex items-center" aria-label="Tab group controls">
    <WorkspaceActions panel={activePanel} panelCount={documents.length} />
    <DropdownMenu>
      <DropdownMenuTrigger render={<Button size="icon-sm" variant="ghost" title="Tab group actions" aria-label="Tab group actions" />}><Ellipsis className="size-3.5" /></DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-40">
        <DropdownMenuItem variant="destructive" disabled={!closable.length} onClick={closeGroup}>
          <X />Close {closable.length} {closable.length === 1 ? "tab" : "tabs"}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  </div>;
}
export function Documents({ onReady }: { onReady(event: DockviewReadyEvent): void }) {
  return <DockviewReact theme={{ name: "app", className: "dockview-theme-app" }} onReady={onReady} components={components} defaultRenderer="always" defaultTabComponent={Tab} rightHeaderActionsComponent={Actions} />;
}
