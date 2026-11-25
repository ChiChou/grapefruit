import { useRuntimes } from "@/context/RuntimeContext";
import { useTranslation } from "react-i18next";
import { useDock } from "@/context/DockContext";
import { Mode, Status, useSession } from "@/context/SessionContext";
import { useDroidQuery, useFruityQuery, usePlatformQuery } from "@/lib/queries";
import { getPanelFeatures, type PanelFeature } from "@/lib/features";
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

function FruitySummary() {
  const { t } = useTranslation();
  const { data } = useFruityQuery(["appInfo"], (api) => api.info.basics());
  return data && <><span>{data.label}</span><span>{t("version")} {data.semVer} ({data.version})</span><span>{t("min_os")} {data.minOS}</span></>;
}

function DroidSummary() {
  const { t } = useTranslation();
  const { data } = useDroidQuery(["appInfo"], (api) => api.app.info());
  return data && <><span>UID {data.uid}</span><span>{t("target_sdk")} {data.targetSdkVersion}</span><span>{t("min_sdk")} {data.minSdkVersion}</span></>;
}

const observe = new Set(["handles", "droidHandles", "privacy", "crypto", "nsurl", "droidHttp", "xpc", "jni"]);
const runtime = new Set(["reactNative", "flutterChannels"]);

export function HomeTab() {
  const { t } = useTranslation();
  const { platform, mode, bundle, pid, status } = useSession();
  const runtimes = useRuntimes();
  const features = getPanelFeatures(platform, mode, runtimes).filter((f) => f.component !== "infoPlistInsights");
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
          <span className={`ml-auto flex items-center gap-1.5 text-xs ${status === Status.Ready ? "text-emerald-500" : "text-muted-foreground"}`}><span aria-hidden>●</span>{t(status)}</span>
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
          {pid && <span>PID {pid}</span>}
          {process.data && <span>{process.data.platform} · {process.data.arch} · {process.data.pointerSize * 8}-bit</span>}
          {mode === Mode.App && (platform === "droid" ? <DroidSummary /> : <FruitySummary />)}
        </div>
        {(runtimes.reactNative || runtimes.flutter || runtimes.il2cpp) && <div className="flex gap-2 text-[11px] text-muted-foreground">{runtimes.reactNative && <span className="rounded bg-muted px-2 py-0.5">React Native</span>}{runtimes.flutter && <span className="rounded bg-muted px-2 py-0.5">Flutter</span>}{runtimes.il2cpp && <span className="rounded bg-muted px-2 py-0.5">IL2CPP</span>}</div>}
      </header>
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
