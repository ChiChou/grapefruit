import { DockviewReact, DockviewDefaultTab, type IDockviewPanelHeaderProps, type DockviewReadyEvent } from "dockview";
import { WorkspaceActions } from "./WorkspaceActions";
import { useTranslation } from "react-i18next";
import { HermesAnalysisTab } from "../tabs/HermesAnalysisTab";
import { FileTab } from "../files/FileWorkspace";
import { ApkBrowserTab } from "../tabs/ApkBrowserTab";
import { FilesTab } from "../tabs/FilesTab";
import { ImagePreviewTab } from "../tabs/ImagePreviewTab";
import { AudioPreviewTab } from "../tabs/AudioPreviewTab";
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
    file: FileTab,
    apkBrowser: ApkBrowserTab,
    files: FilesTab,
    imagePreview: ImagePreviewTab,
    audioPreview: AudioPreviewTab,
    hexPreview: HexPreviewTab,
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
  if (browser) return <div className="dv-default-tab" title={t("file_browser")}><span className="dv-default-tab-content">{t("file_browser")}</span></div>;
  return <DockviewDefaultTab {...props} />;
}
export function Documents({ onReady }: { onReady(event: DockviewReadyEvent): void }) {
  return <DockviewReact theme={{ name: "app", className: "dockview-theme-app" }} onReady={onReady} components={components} defaultRenderer="always" defaultTabComponent={Tab} rightHeaderActionsComponent={WorkspaceActions} />;
}
