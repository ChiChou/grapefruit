import { Copy, Download } from "lucide-react";
import { toast } from "sonner";
import { useTranslation } from "react-i18next";
import { useDock } from "@/context/DockContext";
import { useSession } from "@/context/SessionContext";
import { useDroidQuery, useFruityQuery } from "@/lib/queries";
import { Button } from "@/components/ui/button";

type Row = { label: string; value?: string | null; directory?: boolean; download?: boolean };

export function AppPaths({ rows }: { rows: Row[] }) {
  const { t } = useTranslation();
  const { device, pid } = useSession();
  const { openSingletonPanel } = useDock();
  return <dl className="grid grid-cols-[auto_minmax(0,1fr)] items-baseline gap-x-4 gap-y-2 text-xs">
    {rows.filter((row) => row.value).map(({ label, value, directory, download }, index) => <div key={`${label}:${index}`} className="contents">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="group flex min-w-0 items-start gap-1">
        {directory ? <button type="button" title={value!} className="min-w-0 break-all text-left font-mono underline decoration-border underline-offset-4 hover:decoration-current focus-visible:outline-ring" onClick={() => openSingletonPanel({ id: "files_tab", component: "files", title: t("file_browser"), params: { path: value, request: crypto.randomUUID() } })}>{value}</button> : <span className="min-w-0 break-all font-mono">{value}</span>}
        <Button variant="ghost" size="icon-xs" className="shrink-0" aria-label={`${t("copy")} ${label}`} title={t("copy")} onClick={() => void navigator.clipboard.writeText(value!).catch((error) => toast.error(String(error)))}><Copy className="size-3" /></Button>
        {download && device && pid && <a className="flex size-6 shrink-0 items-center justify-center rounded hover:bg-accent" aria-label={`${t("download")} ${value}`} title={t("download")} href={`/api/download/${encodeURIComponent(device)}/${pid}?path=${encodeURIComponent(value!)}`} download><Download className="size-3" /></a>}
      </dd>
    </div>)}
  </dl>;
}

function FruityDetails() {
  const { t } = useTranslation();
  const { data, error } = useFruityQuery(["appInfo"], (api) => api.info.basics());
  if (error) return <p role="alert">{error.message}</p>;
  return data && <AppPaths rows={[
    { label: t("executable"), value: data.main },
    { label: t("tmp_dir"), value: data.tmp, directory: true },
  ]} />;
}

function DroidDetails() {
  const { t } = useTranslation();
  const { data, error } = useDroidQuery(["appInfo"], (api) => api.app.info());
  if (error) return <p role="alert">{error.message}</p>;
  return data && <AppPaths rows={[
    { label: t("process_name"), value: data.processName },
    { label: `${t("data_dir")} (DE)`, value: data.deviceProtectedDataDir, directory: true },
    { label: t("native_library_dir"), value: data.nativeLibraryDir, directory: true },
    { label: t("public_source_dir"), value: data.publicSourceDir, download: true },
    { label: t("source_dir"), value: data.sourceDir, download: true },
    ...[...new Set([...(data.splitPublicSourceDirs ?? []), ...(data.splitSourceDirs ?? [])])].map((value) => ({ label: t("split_apks"), value, download: true })),
    ...(data.sharedLibraryFiles ?? []).map((value) => ({ label: t("shared_library_files"), value, download: true })),
  ]} />;
}

export function AppDetails() {
  const { platform } = useSession();
  return <details className="mt-3 text-xs"><summary className="w-fit cursor-pointer py-1 text-muted-foreground">App details</summary><div className="pt-2">{platform === "droid" ? <DroidDetails /> : <FruityDetails />}</div></details>;
}
