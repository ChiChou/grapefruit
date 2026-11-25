import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { MemoryRouter, Link, Route, Routes, useParams } from "react-router";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import SessionProvider from "../src/components/providers/SessionProvider";
import { activity, useSession } from "../src/context/SessionContext";
import { Shell } from "../src/components/layout/Shell";

function Probe() {
  const { fruity, status, lifecycle, bundle } = useSession();
  const [reply, setReply] = useState("");
  useEffect(() => {
    let active = true;
    fruity!.info.processInfo().then((info) => {
      if (active) setReply(info.arch);
    }).catch(() => {});
    return () => { active = false; };
  }, [fruity]);
  return <>
    <output data-testid="session-activity">{activity(status, lifecycle)}</output>
    <output data-testid="session-status">{status}</output>
    <output data-testid="session-reply">{reply}</output>
    <span>{bundle}</span>
    <Link to="/workspace/fruity/fixture/app/second">Second target</Link>
    <Link to="/workspace/fruity/fixture/app/pending">Pending target</Link>
  </>;
}

function Session() {
  const { target } = useParams();
  return <SessionProvider key={target}><Probe /></SessionProvider>;
}

export function mount() {
  document.getElementById("root")!.style.display = "none";
  const host = document.createElement("div");
  document.body.append(host);
  createRoot(host).render(<StrictMode>
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter initialEntries={["/workspace/fruity/fixture/app/first"]}>
        <Routes><Route element={<Shell />}>
          <Route path="/workspace/:platform/:device/:mode/:target" element={<Session />} />
          <Route path="/" element={<h1>Home</h1>} />
        </Route></Routes>
      </MemoryRouter>
    </QueryClientProvider>
  </StrictMode>);
}
