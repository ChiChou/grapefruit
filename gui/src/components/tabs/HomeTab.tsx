import { AppIcon } from "@/components/shared/AppIcon";
import { Loading, LoadingRows } from "@/components/shared/Loading";
import { AppDetails, AppPaths } from "./AppDetails";
import { useTranslation } from "react-i18next";
import { Mode, useSession } from "@/context/SessionContext";
import { useDroidQuery, useFruityQuery, usePlatformQuery } from "@/lib/queries";
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from "@/components/ui/popover";
import { Button } from "@/components/ui/button";
import { FruityInsights, DroidInsights } from "./HomeInsights";

function Summary({ label, rows, languages, development }: { label?: string; rows: [string, string | number | undefined][]; languages?: string[]; development?: string }) {
  const { bundle, identifier } = useSession();
  const { t, i18n } = useTranslation();
  const display = new Intl.DisplayNames([i18n.language], { type: "language" });
  const names = [...new Set(languages ?? [])].filter((language) => language && language !== "Base").map((language) => {
    try { return display.of(language.replace(/_/g, "-")) ?? language; } catch { return language; }
  });
  return <section aria-label={t("app_summary")} className="space-y-2">
    <h1 className="text-xl font-medium">{label && label !== "N/A" ? label : bundle || identifier}</h1>
    <p className="truncate font-mono text-xs text-muted-foreground" title={bundle || identifier}>{bundle || identifier}</p>
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 pt-1">
    <dl className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
      {rows.filter(([, value]) => value !== undefined && value !== "N/A" && value !== "").map(([name, value]) => <div key={name} className="flex gap-2"><dt className="text-muted-foreground">{name}</dt><dd>{value}</dd></div>)}
    </dl>
    {names.length > 0 && <Popover>
      <PopoverTrigger render={<Button variant="ghost" size="xs" className="h-6 px-1 text-muted-foreground" />}>{t("supported_languages")} · {names.length}</PopoverTrigger>
      <PopoverContent align="start" className="w-80 max-w-[calc(100vw-2rem)] gap-3">
        <PopoverTitle className="text-xs">{t("supported_languages")} · {names.length}</PopoverTitle>
        {development && <p className="text-xs text-muted-foreground">{t("development_language")}: {development}</p>}
        <ul className="grid max-h-64 grid-cols-2 gap-x-4 gap-y-2 overflow-auto text-xs">{names.map((name, index) => <li key={index}>{name}</li>)}</ul>
      </PopoverContent>
    </Popover>}
    </div>
  </section>;
}

function FruitySummary() {
  const { t } = useTranslation();
  const { data, isPending, error } = useFruityQuery(["appInfo"], (api) => api.info.basics());
  if (isPending) return <LoadingRows rows={2} />;
  if (error) return <p role="alert" className="text-xs text-destructive">{error.message}</p>;
  return data && <Summary label={data.label} languages={data.languages} development={data.developmentLanguage} rows={[[t("version"), data.semVer], [t("build_number"), data.version === data.semVer ? undefined : data.version], [t("min_os"), data.minOS]]} />;
}

function DroidSummary() {
  const { t } = useTranslation();
  const { data, isPending, error } = useDroidQuery(["appInfo"], (api) => api.app.info());
  if (isPending) return <LoadingRows rows={2} />;
  if (error) return <p role="alert" className="text-xs text-destructive">{error.message}</p>;
  return data && <Summary label={data.label} languages={data.languages} rows={[[t("version"), data.version], [t("build_number"), data.build], ["UID", data.uid], [t("target_sdk"), data.targetSdkVersion], [t("min_sdk"), data.minSdkVersion]]} />;
}

function Directories() {
  const { t } = useTranslation();
  const { platform, fruity, droid } = useSession();
  const api = platform === "droid" ? droid : fruity;
  const { data: roots, isPending, error } = usePlatformQuery(["fileRoots"], () => api!.fs.roots());
  if (isPending) return <LoadingRows rows={3} />;
  if (error) return <p role="alert" className="text-xs text-destructive">{error.message}</p>;
  if (!roots) return null;
  const paths = [
    { label: t("home"), path: roots.home },
    { label: t(platform === "droid" ? "package_directory" : "bundle"), path: roots.bundle },
  ].filter((item) => item.path);
  return <section aria-label={t("directories")} className="min-w-0">
    <h2 className="mb-3 border-b pb-2 text-sm font-medium">{t("directories")}</h2>
    <AppPaths rows={paths.map(({ label, path }) => ({ label, value: path, directory: true }))} />
    <AppDetails />
  </section>;
}

export function HomeTab() {
  const { platform, mode, bundle, device, identifier, pid } = useSession();
  const process = usePlatformQuery(["processInfo"], (api) => api.info.processInfo(), { enabled: mode !== Mode.App });
  return (
    <div className="flex h-full min-h-0 flex-col overflow-auto p-5">
      <div data-testid="home-content" className="m-auto w-full max-w-5xl shrink-0 @container">
        <header className="mb-6 flex items-start gap-4 border-b pb-5">
          {mode === Mode.App && device && identifier && <AppIcon device={device} identifier={identifier} className="size-14 rounded-xl" />}
          <div className="min-w-0 flex-1">
            {mode === Mode.App ? (platform === "droid" ? <DroidSummary /> : <FruitySummary />) : <div className="space-y-2">
              <h1 className="text-xl font-medium">{bundle || `PID ${pid ?? "—"}`}</h1>
              {process.isPending && <Loading className="justify-start p-0" />}
              {process.data && <p className="text-xs text-muted-foreground">{process.data.platform} · {process.data.arch} · {process.data.pointerSize * 8}-bit</p>}
            </div>}
          </div>
        </header>
        {mode === Mode.App && <div data-testid="home-columns" className="grid min-w-0 items-start gap-6 @[800px]:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
          <div data-testid="home-details" className="min-w-0"><Directories /></div>
          <div data-testid="home-insights" className="min-w-0 @[800px]:border-l @[800px]:pl-6">{platform === "droid" ? <DroidInsights /> : <FruityInsights />}</div>
        </div>}
      </div>
    </div>
  );
}
