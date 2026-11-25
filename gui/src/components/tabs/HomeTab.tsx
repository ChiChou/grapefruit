import { useRuntimes } from "@/context/RuntimeContext";
import { useTranslation } from "react-i18next";
import { useDock } from "@/context/DockContext";
import { activity, Mode, Status, useSession } from "@/context/SessionContext";
import { useDroidQuery, useFruityQuery, usePlatformQuery } from "@/lib/queries";
import { getPanelFeatures, getRouteFeatures, type PanelFeature } from "@/lib/features";
import { FruityInsights, DroidInsights } from "./HomeInsights";

function LauncherItem({ feature }: { feature: PanelFeature }) {
  const { t } = useTranslation();
  const { openSingletonPanel } = useDock();
  const title = t(feature.label);
  const Icon = feature.icon;
  return (
    <button type="button" aria-label={title} onClick={() => openSingletonPanel({ id: feature.id, component: feature.component, title, params: feature.params })}
      className="flex min-w-0 items-center gap-2 rounded px-2 py-2 text-left text-xs hover:bg-accent focus-visible:outline-ring">
      <Icon className="h-4 w-4 shrink-0 text-muted-foreground" />
      <span className="truncate">{title}</span>
    </button>
  );
}

function Summary({ label, rows, languages }: { label?: string; rows: [string, string | number | undefined][]; languages?: string[] }) {
  const { t, i18n } = useTranslation();
  const display = new Intl.DisplayNames([i18n.language], { type: "language" });
  const names = [...new Set(languages ?? [])].filter((language) => language && language !== "Base").map((language) => {
    try { return display.of(language.replace(/_/g, "-")) ?? language; } catch { return language; }
  });
  return <section aria-label={t("app_summary")} className="space-y-2">
    {label && label !== "N/A" && <p className="text-lg font-medium text-foreground">{label}</p>}
    <dl className="flex flex-wrap gap-x-5 gap-y-1 text-xs">
      {rows.filter(([, value]) => value !== undefined && value !== "N/A" && value !== "").map(([name, value]) => <div key={name} className="flex gap-2"><dt className="text-muted-foreground">{name}</dt><dd>{value}</dd></div>)}
    </dl>
    {names.length > 0 && <dl className="flex items-baseline gap-2 text-xs"><dt className="shrink-0 text-muted-foreground">{t("supported_languages")}</dt><dd className="min-w-0 break-words" title={languages?.join(", ")}>{names.join(", ")}</dd></dl>}
  </section>;
}

function FruitySummary() {
  const { t } = useTranslation();
  const { data } = useFruityQuery(["appInfo"], (api) => api.info.basics());
  return data && <Summary label={data.label} languages={data.languages} rows={[[t("version"), data.semVer], [t("build_number"), data.version], [t("min_os"), data.minOS], [t("development_language"), data.developmentLanguage]]} />;
}

function DroidSummary() {
  const { t } = useTranslation();
  const { data } = useDroidQuery(["appInfo"], (api) => api.app.info());
  return data && <Summary label={data.label} languages={data.languages} rows={[[t("version"), data.version], [t("build_number"), data.build], ["UID", data.uid], [t("target_sdk"), data.targetSdkVersion], [t("min_sdk"), data.minSdkVersion]]} />;
}

function Directories() {
  const { t } = useTranslation();
  const { platform, fruity, droid } = useSession();
  const { openSingletonPanel } = useDock();
  const api = platform === "droid" ? droid : fruity;
  const { data: roots } = usePlatformQuery(["fileRoots"], () => api!.fs.roots());
  if (!roots) return null;
  const paths = [
    { label: t("home"), path: roots.home },
    { label: t(platform === "droid" ? "package_directory" : "bundle"), path: roots.bundle },
  ].filter((item) => item.path);
  return <section aria-label={t("directories")} className="mb-5 border-b pb-4">
    <h2 className="mb-2 text-sm font-medium">{t("directories")}</h2>
    <dl className="grid grid-cols-[auto_minmax(0,1fr)] items-baseline gap-x-4 gap-y-2 text-xs">
      {paths.map(({ label, path }) => <div key={label} className="contents"><dt className="text-muted-foreground">{label}</dt><dd className="min-w-0"><button type="button" title={path}
        onClick={() => openSingletonPanel({ id: "files_tab", component: "files", title: t("file_browser"), params: { path, request: crypto.randomUUID() } })}
        className="break-all text-left font-mono text-foreground/80 underline decoration-border underline-offset-4 hover:text-foreground hover:decoration-current focus-visible:outline-ring"
      >{path}</button></dd></div>)}
    </dl>
  </section>;
}

const observe = new Set(["handles", "droidHandles", "privacy", "crypto", "nsurl", "droidHttp", "xpc", "jni"]);
const runtime = new Set(["react-native", "flutter", "il2cpp"]);

export function HomeTab() {
  const { t } = useTranslation();
  const { platform, mode, bundle, pid, status, lifecycle } = useSession();
  const current = activity(status, lifecycle);
  const runtimes = useRuntimes();
  const features = [...getPanelFeatures(platform, mode, runtimes), ...getRouteFeatures(platform, mode, runtimes).filter((feature) => runtime.has(feature.route)).map((feature): PanelFeature => ({ kind: "panel", id: feature.route, component: feature.route, label: feature.label, icon: feature.icon, desc: "" }))];
  const process = usePlatformQuery(["processInfo"], (api) => api.info.processInfo());
  const groups = [
    { label: "home_inspect", items: features.filter((f) => !observe.has(f.component) && !runtime.has(f.component)) },
    { label: "home_observe", items: features.filter((f) => observe.has(f.component)) },
    { label: "home_runtime", items: features.filter((f) => runtime.has(f.component)) },
  ];
  return (
    <div className="flex h-full flex-col overflow-auto p-4">
      <div className="m-auto w-full max-w-6xl shrink-0 @container">
      <header className="mb-5 space-y-2 border-b pb-4">
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="min-w-0 break-all font-mono text-sm font-medium">{bundle || `PID ${pid ?? "—"}`}</h1>
          <span className={`ml-auto flex items-center gap-1.5 text-xs ${current === Status.Ready ? "text-emerald-500" : current === "suspended" || current === "inactive" ? "text-orange-500" : "text-muted-foreground"}`}><span aria-hidden>●</span><span aria-live="polite">{t(current)}</span></span>
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
          {pid && <span>PID {pid}</span>}
          {process.data && <span>{process.data.platform} · {process.data.arch} · {process.data.pointerSize * 8}-bit</span>}
        </div>
        {mode === Mode.App && (platform === "droid" ? <DroidSummary /> : <FruitySummary />)}
        {(runtimes.reactNative || runtimes.flutter || runtimes.il2cpp) && <div className="flex gap-2 text-[11px] text-muted-foreground">{runtimes.reactNative && <span className="rounded bg-muted px-2 py-0.5">React Native</span>}{runtimes.flutter && <span className="rounded bg-muted px-2 py-0.5">Flutter</span>}{runtimes.il2cpp && <span className="rounded bg-muted px-2 py-0.5">IL2CPP</span>}</div>}
      </header>
      {mode === Mode.App && <Directories />}
      <div className="grid items-start gap-6 @3xl:grid-cols-[minmax(0,3fr)_minmax(16rem,2fr)]">
        {mode === Mode.App && (platform === "droid" ? <DroidInsights /> : <FruityInsights />)}
        <div className="space-y-5">
          {groups.filter((group) => group.items.length).map((group) => <section key={group.label} aria-label={t(group.label)}>
            <h2 className="mb-1 border-b pb-2 text-sm font-medium">{t(group.label)}</h2>
            <div className="grid grid-cols-[repeat(auto-fit,minmax(9rem,1fr))] gap-x-2">{group.items.map((feature) => <LauncherItem key={feature.id} feature={feature} />)}</div>
          </section>)}
        </div>
      </div>
      </div>
    </div>
  );
}
