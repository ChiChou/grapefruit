import { CloseFile } from "../files/CloseFile";
import { BinaryWorkspaces } from "./BinaryWorkspaces";
import { AppIcon } from "@/components/shared/AppIcon";
import { createContext, useContext, useEffect, useState } from "react";
import { Link, Outlet, useLocation, useMatch } from "react-router";
import { useTranslation } from "react-i18next";
import { FileCode, MonitorSmartphone } from "lucide-react";
import { DarkmodeToggle } from "../shared/DarkmodeToggle";
import { LanguageSelector } from "../shared/LanguageSelector";
import logo from "@/assets/grapefruit.svg";

const Title = createContext<(title: string) => void>(() => {});

export function useTitle(title: string | undefined) {
  const setTitle = useContext(Title);
  useEffect(() => { if (title === undefined) return; setTitle(title); return () => setTitle(""); }, [setTitle, title]);
}

export function Shell() {
  const { t } = useTranslation();
  const { pathname } = useLocation();
  const [last, setLast] = useState(() => {
    try { return { session: sessionStorage.getItem("last-session-route") ?? "/", binaries: sessionStorage.getItem("last-binary-route") ?? "/files" }; } catch { return { session: "/", binaries: "/files" }; }
  });
  useEffect(() => {
    const group = pathname.startsWith("/files") ? "binaries" : "session";
    setLast((old) => old[group] === pathname ? old : { ...old, [group]: pathname });
    try { sessionStorage.setItem(group === "binaries" ? "last-binary-route" : "last-session-route", pathname); } catch { /* Storage is optional. */ }
  }, [pathname]);
  const session = useMatch("/workspace/:platform/:device/:mode/:target/*")?.params;
  const [title, setTitle] = useState("");
  const [small, setSmall] = useState(() => window.innerWidth < 768);
  useEffect(() => {
    const media = matchMedia("(max-width: 767px)");
    const update = () => setSmall(media.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  const target = pathname.startsWith("/workspace/");
  useEffect(() => {
    const key = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.repeat || event.altKey) return;
      const target = event.target as HTMLElement;
      if (target.closest('.monaco-editor, [role="dialog"], [role="alertdialog"]')) return;
      const editing = target.closest('input, textarea, select, [contenteditable="true"]');
      const visible = <T extends HTMLElement>(selector: string) => [...document.querySelectorAll<T>(selector)].find((item) => item.getClientRects().length && !item.closest('[inert]'));
      if (((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "f") || (event.key === "/" && !editing && !event.metaKey && !event.ctrlKey)) {
        const input = visible<HTMLInputElement>('input[data-search], input[type="search"]');
        if (input) { event.preventDefault(); input.focus(); input.select(); }
      }
      if (event.key === "F5" && !event.metaKey && !event.ctrlKey && !event.shiftKey) {
        const refresh = visible<HTMLButtonElement>('[data-action="refresh"]:not(:disabled)');
        if (refresh) { event.preventDefault(); refresh.click(); }
      }
      if (event.key === "ArrowDown" && target.matches('input[data-search], input[type="search"]')) {
        const item = visible<HTMLElement>('[data-nav-index], tbody [data-slot="table-row"], [role="treeitem"]');
        if (item) { event.preventDefault(); item.focus(); }
      }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  return (
    <Title.Provider value={setTitle}>
      <CloseFile />
      <div inert={small} className="flex h-dvh min-w-[768px] flex-col overflow-hidden bg-background text-foreground">
        <header className="native-chrome relative flex h-10 shrink-0 items-center gap-3 border-b bg-sidebar px-3">
          <Link to="/" aria-label="Grapefruit" title={t("home")} className="rounded outline-none focus-visible:ring-2 focus-visible:ring-ring"><img src={logo} alt="" className="h-5 w-5" /></Link>
          <span className="text-xs font-medium">Grapefruit</span>
          <nav aria-label={t("workspace_navigation")} className="flex h-full shrink-0 items-center gap-1 border-l pl-3">
            <Link aria-current={!pathname.startsWith("/files") ? "page" : undefined} to={pathname.startsWith("/files") ? last.session : "/"} className={`flex h-full items-center gap-2 border-b-2 px-4 text-xs font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring ${!pathname.startsWith("/files") ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:bg-accent hover:text-foreground"}`}>
              <MonitorSmartphone className="size-3.5" />{t("file_targets")}
            </Link>
            <Link aria-current={pathname.startsWith("/files") ? "page" : undefined} to={pathname.startsWith("/files") ? "/files" : last.binaries} aria-label={t("file_workspaces")} title={t("file_workspaces")}
              className={`flex h-full items-center gap-2 border-b-2 px-4 text-xs font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring ${pathname.startsWith("/files") ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:bg-accent hover:text-foreground"}`}>
              <FileCode className="h-3.5 w-3.5" />{t("file_workspaces")}
            </Link>
          </nav>
          {target && <div className="flex min-w-0 flex-1 items-center justify-center gap-2 lg:absolute lg:left-1/2 lg:w-[calc(100%-760px)] lg:-translate-x-1/2" title={session?.target}>
            {session?.mode === "app" && session.device && session.target && <AppIcon device={session.device} identifier={session.target} className="size-5 shrink-0 rounded" />}
            <span className="min-w-0 truncate text-xs text-muted-foreground">{session?.mode === "app" ? session.target : title || session?.target}</span>
          </div>}
          {target && <div id="workspace-controls" className="ml-auto flex shrink-0 items-center gap-1" />}
          {pathname.startsWith("/files") && <div id="binary-history" className="flex shrink-0 items-center gap-0.5 empty:hidden" />}
          <BinaryWorkspaces visible={pathname.startsWith("/files")} />
          {pathname.startsWith("/files") && <div id="binary-actions" className="flex shrink-0 items-center gap-1 empty:hidden" />}
          <div className={`${target ? "" : "ml-auto"} flex shrink-0 items-center gap-1`}><LanguageSelector /><DarkmodeToggle /></div>
        </header>
        <div className={`native-chrome flex h-9 shrink-0 items-center gap-3 border-b bg-sidebar/40 px-3 ${(target || pathname.startsWith("/files") || pathname === "/" || pathname.startsWith("/list/")) ? "hidden" : ""}`}>
          <div className="page-chrome flex min-w-0 flex-1 items-center gap-3">
            <div id="page-chrome-context" className="min-w-0 shrink-0 empty:hidden" />
            <span className="page-chrome-title min-w-0 flex-1 truncate text-xs text-muted-foreground">{title || (target ? t("file_target") : pathname.startsWith("/files") ? t("file_workspaces") : t("devices"))}</span>
            <div id="page-chrome-search" className="flex min-w-0 flex-1 justify-center empty:hidden" />
          </div>
          <div id="page-chrome-actions" className="flex shrink-0 items-center gap-1 empty:hidden" />
        </div>
        <main className="min-h-0 min-w-0 flex-1"><Outlet /></main>
        <div className="native-chrome flex h-6 shrink-0 items-center border-t bg-sidebar text-[11px] text-muted-foreground">
          <div id="workspace-status" className="min-w-0 flex-1" />
        </div>
      </div>
      {small && <div role="alert" className="fixed inset-0 z-[100] flex flex-col items-center justify-center gap-4 bg-background p-8 text-center"><MonitorSmartphone className="size-8 text-muted-foreground" /><h1 className="text-lg font-medium">{t("screen_small_title")}</h1><p className="max-w-sm text-sm text-muted-foreground">{t("screen_small_body")}</p></div>}
    </Title.Provider>
  );
}
