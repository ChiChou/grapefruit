import React from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SessionContext } from "../../src/context/SessionContext";
import { DockContext } from "../../src/context/DockContext";
import { ApkBrowserTab } from "../../src/components/tabs/ApkBrowserTab";
import "../../src/i18n";
import "../../src/index.css";

const apks = [{ name: "base.apk", path: "/app/base.apk" }, { name: "split_config.arm64_v8a.apk", path: "/app/split.apk" }];
const api = { apk: { list: async () => apks, entries: async (path: string) => path === apks[0].path ? [["assets/file.txt", 10], ["classes.dex", 30]] : [["lib/arm64-v8a/libtest.so", 42]] } };
const session = { platform: "droid", status: "ready", device: "fixture", identifier: "fixture", pid: 42, droid: api, socket: { id: "apk" } } as unknown as React.ContextType<typeof SessionContext>;
const dock = { openFilePanel() {} } as unknown as React.ContextType<typeof DockContext>;
createRoot(document.getElementById("root")!).render(<QueryClientProvider client={new QueryClient()}><SessionContext.Provider value={session}><DockContext.Provider value={dock}><div className="h-screen"><ApkBrowserTab /></div></DockContext.Provider></SessionContext.Provider></QueryClientProvider>);
