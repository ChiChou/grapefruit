import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";
import { useState } from "react";
import { SessionContext, Status } from "../src/context/SessionContext";
import { DockContext } from "../src/context/DockContext";
import { RuntimeProvider, RuntimeGate } from "../src/context/RuntimeContext";
import { Shell } from "../src/components/layout/Shell";
import { ActivityBar, ToolPanel } from "../src/components/layout/LeftPanelView";
import { HomeTab } from "../src/components/tabs/HomeTab";
import PlistTreeView from "../src/components/shared/PlistTreeView";
import { useFileOpen } from "../src/components/files/FileActions";
import { FileWorkspace } from "../src/components/files/FileWorkspace";
import type { AsyncFruityRPC } from "../src/lib/rpc";

export function mount(view: "home" | "plist" | "file" | "source", id = "") {
  document.getElementById("root")!.style.display = "none";
  const host = document.createElement("div");
  document.body.append(host);
  let detected = false;
  const api = {
    fs: { roots: async () => ({ home: "/var/mobile/Containers/Data/Application/06BCEA54-4920-47C6-BBA1-72BDDABF3423", bundle: "/private/var/containers/Bundle/Application/7B2D1254-9125-4DF7-97A1-8A48F1113B27/Fixture.app" }) },
    info: {
      basics: async () => ({ label: "Fixture", semVer: "1.0", version: "42", minOS: "16", languages: ["en", "it", "zh-Hans", "de", "he", "ar", "el", "ja", "uk", "es-419", "pt-PT", "es", "da", "bg", "sk", "kk", "ms", "sv", "en-AU", "cs", "ko", "nb", "hu", "tr", "pl", "fr-CA", "vi", "ru", "en-GB", "fr", "fi", "id", "nl", "th", "pt", "ro", "zh-HK", "hr", "hi", "ca", "zh-TW"], developmentLanguage: "en", main: "/private/var/containers/Bundle/Application/7B2D1254-9125-4DF7-97A1-8A48F1113B27/Fixture.app/Fixture", tmp: "/var/mobile/Containers/Data/Application/06BCEA54-4920-47C6-BBA1-72BDDABF3423/tmp" }),
      processInfo: async () => ({ platform: "darwin", arch: "arm64", pointerSize: 8 }),
      plist: async () => ({ value: { UILaunchScreen: {}, UIFileSharingEnabled: true, UIBackgroundModes: ["audio"], NSCameraUsageDescription: "Scan codes", CFBundleURLTypes: [{ CFBundleURLSchemes: ["fixture"] }] } }),
    },
    rn: { arch: async () => ({ legacy: detected, bridgeless: false }) },
    pins: { list: async () => [{ id: "flutter", available: detected }] },
    il2cpp: { available: async () => detected },
  } as unknown as AsyncFruityRPC;
  function Fetch() {
    const { open, busy } = useFileOpen();
    return <button disabled={busy} onClick={() => void open("return42.elf", { path: "/app/return42.elf" })}>Open target file</button>;
  }
  function Content() {
    const location = useLocation();
    const [tool, setTool] = useState("");
    const [panel, setPanel] = useState("");
    const [file, setFile] = useState(id);
    const open = (options: { component: string; params?: Record<string, string> }) => { setPanel(options.component); if (options.component === "file") setFile(options.params!.id); };
    return <DockContext.Provider value={{ api: null, openSingletonPanel: open, openFilePanel: open, resetLayout: () => {} }}>
      <span hidden data-testid="fixture-route">{location.pathname}{location.search}</span>
      <div className="flex h-full"><ActivityBar selected={tool} visible select={setTool} /><div className="w-72"><ToolPanel tool={tool} /></div><div className="min-w-0 flex-1">
        {view === "home" ? <><button onClick={() => { detected = true; }}>Load runtimes</button><HomeTab /><output>{panel}</output><RuntimeGate runtime="flutter"><span>Flutter mounted</span></RuntimeGate></> : view === "file" || view === "source" ? <>{view === "source" && <Fetch />}{file && <FileWorkspace key={file} id={file} embedded onOpen={(id) => setFile(id)} />}</> : <PlistTreeView expanded={false} data={{ UILaunchScreen: {}, Empty: [], Nested: { options: [] }, Values: [1, false, "text"] }} />}
      </div></div>
    </DockContext.Provider>;
  }
  createRoot(host).render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <SessionContext.Provider value={{ platform: "fruity", mode: "app", device: "fixture", bundle: "test.fixture", pid: 42, identifier: "test.fixture", fruity: api, droid: null, status: Status.Ready, socket: null, fridaMajor: 17 }}>
      <RuntimeProvider><MemoryRouter initialEntries={["/workspace/fruity/fixture/app/test.fixture/general"]}><Routes><Route element={<Shell />}><Route path="/workspace/:platform/:device/:mode/:target/*" element={<Content />} /></Route></Routes></MemoryRouter></RuntimeProvider>
    </SessionContext.Provider>
  </QueryClientProvider>);
}
