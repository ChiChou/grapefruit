import { Routes, Route } from "react-router";
import { useTranslation } from "react-i18next";

import "dockview/dist/styles/dockview.css";

import "./App.css";
import { WelcomePage } from "./components/pages/WelcomePage";
import { DefaultMessage } from "./components/pages/DefaultMessage";
import { AppsView } from "./components/pages/AppsView";
import { ProcessesView } from "./components/pages/ProcessesView";
import { DeviceLayout } from "./components/pages/DeviceLayout";
import { Workspace } from "./components/layout/Workspace";
import { SessionViews } from "./components/layout/SessionViews";
import { Shell } from "./components/layout/Shell";
import { FilesPage } from "./components/files/FilesPage";
import { FilePage } from "./components/files/FileWorkspace";
import { LegacyPage } from "./components/files/LegacyPage";

import { ErrorBoundary } from "./components/shared/ErrorBoundary";
import { AlertTriangle } from "lucide-react";

function App() {
  const { t } = useTranslation();

  return (
    <>
      <div className="fixed top-0 left-0 right-0 z-50 block bg-yellow-100 px-4 py-3 text-center text-sm font-medium text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200 sm:hidden">
        <div className="flex items-center justify-center gap-2">
          <AlertTriangle className="h-4 w-4" />
          <span>{t("desktop_only_warning")}</span>
        </div>
      </div>
      <Routes>
        <Route element={<Shell />}>
        {/* Welcome page with device list */}
        <Route path="/" element={<WelcomePage />}>
          <Route index element={<DefaultMessage />} />
          <Route path="list/:udid" element={<DeviceLayout />}>
            <Route path="apps" element={<AppsView />} />
            <Route path="processes" element={<ProcessesView />} />
          </Route>
        </Route>

        <Route path="/files" element={<ErrorBoundary><FilesPage /></ErrorBoundary>} />
        <Route path="/files/:id" element={<ErrorBoundary><FilePage /></ErrorBoundary>} />
        <Route path="/decompiler/:kind" element={<ErrorBoundary><LegacyPage /></ErrorBoundary>} />

        {/* Workspace with platform and mode as route params */}
        <Route path="/workspace/:platform/:device/:mode/:target" element={<ErrorBoundary><Workspace /></ErrorBoundary>}>
          <Route path="*" element={<SessionViews />} />
        </Route>
        </Route>
      </Routes>
    </>
  );
}

export default App;
