import { Routes, Route } from "react-router";

import "dockview/dist/styles/dockview.css";

import "./App.css";
import { WelcomePage } from "./components/pages/WelcomePage";
import { DefaultMessage } from "./components/pages/DefaultMessage";
import { AppsView } from "./components/pages/AppsView";
import { ProcessesView } from "./components/pages/ProcessesView";
import { DeviceLayout } from "./components/pages/DeviceLayout";
import { Workspace } from "./components/layout/Workspace";
import { Shell } from "./components/layout/Shell";
import { FilesPage } from "./components/files/FilesPage";
import { FilePage } from "./components/files/FileWorkspace";
import { LegacyPage } from "./components/files/LegacyPage";

import { ErrorBoundary } from "./components/shared/ErrorBoundary";

function App() {

  return (
    <>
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
        <Route path="/workspace/:platform/:device/:mode/:target/*" element={<ErrorBoundary><Workspace /></ErrorBoundary>} />
        </Route>
      </Routes>
    </>
  );
}

export default App;
