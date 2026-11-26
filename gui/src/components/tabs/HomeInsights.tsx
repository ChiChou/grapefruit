import { LoadingRows } from "@/components/shared/Loading";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ArrowUpRight } from "lucide-react";
import { useDock } from "@/context/DockContext";
import { useFruityQuery, useDroidQuery } from "@/lib/queries";
import { parse as plist, PermissionRow as PlistPermission } from "./InfoPlistInsights";
import { parse as manifest, PermissionRow as ManifestPermission } from "./ManifestInsights";

interface Finding {
  id: string;
  title: string;
  description: string;
  severity: "high" | "medium" | "info" | "ok";
  list?: string[];
}

const colors = { high: "text-red-500", medium: "text-amber-500", info: "text-muted-foreground", ok: "text-emerald-500" };
const rank = { high: 0, medium: 1, info: 2, ok: 3 };

function Findings({ items }: { items: Finding[] }) {
  const { t } = useTranslation();
  return <div className="divide-y divide-border/50">
    {[...items].sort((a, b) => rank[a.severity] - rank[b.severity]).map((item) => (
      <details key={item.id} className="group text-xs">
        <summary className="flex cursor-pointer list-none items-center gap-2 py-2.5 outline-none focus-visible:ring-2 focus-visible:ring-ring">
          <span aria-label={t(`severity_${item.severity}`)} className={`shrink-0 ${colors[item.severity]}`}>●</span>
          <span className="min-w-0 flex-1">{item.title}</span>
          <span aria-hidden className="text-muted-foreground group-open:rotate-90">›</span>
        </summary>
        <div className="pb-3 pl-4 text-muted-foreground">
          <p>{item.description}</p>
          {item.list && <ul className="mt-2 space-y-1 font-mono">{item.list.map((line, i) => <li key={i}>{line}</li>)}</ul>}
        </div>
      </details>
    ))}
  </div>;
}

function State({ loading, error }: { loading: boolean; error: Error | null }) {
  const { t } = useTranslation();
  if (loading) return <LoadingRows rows={3} />;
  return <p role={error ? "alert" : "status"} className="py-3 text-xs text-muted-foreground">{error?.message ?? t(loading ? "loading" : "no_content")}</p>;
}

export function FruityInsights() {
  const { t } = useTranslation();
  const { openSingletonPanel } = useDock();
  const [permissions, setPermissions] = useState(false);
  const query = useFruityQuery(["infoPlist"], (api) => api.info.plist());
  const value = query.data?.value;
  const data = value && typeof value === "object" && !Array.isArray(value) ? plist(value, t) : null;
  const open = () => openSingletonPanel({ id: "info_plist_tab", component: "infoPlist", title: "Info.plist" });
  return <section aria-label={t("insights")}>
    <div className="flex items-center justify-between border-b pb-2">
      <h2 className="text-sm font-medium">{t("insights")}</h2>
      <button type="button" onClick={open} className="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">Info.plist<ArrowUpRight className="h-3.5 w-3.5" /></button>
    </div>
    {data ? <>
      <div className="flex flex-wrap gap-4 border-b py-2 text-xs text-muted-foreground">
        <button type="button" aria-expanded={permissions} onClick={() => setPermissions((open) => !open)} className="hover:text-foreground">{t("home_permissions", { count: data.permissions.length })}</button>
        <button type="button" onClick={() => openSingletonPanel({ id: "urls", component: "urls", title: t("url_schemes") })} className="hover:text-foreground">{t("plist_url_schemes_count", { count: data.urlSchemes.reduce((n, row) => n + row.schemes.length, 0) })}</button>
      </div>
      {permissions && <div role="region" aria-label="Declared permissions" className="max-h-80 overflow-auto border-b">{data.permissions.length ? data.permissions.map((perm) => <PlistPermission key={perm.key} perm={perm} />) : <p className="py-3 text-xs text-muted-foreground">{t("no_results")}</p>}</div>}
      <Findings items={data.insights} />
    </> : <State loading={query.isPending} error={query.error} />}
  </section>;
}

export function DroidInsights() {
  const { t } = useTranslation();
  const { openSingletonPanel } = useDock();
  const [permissions, setPermissions] = useState(false);
  const query = useDroidQuery(["manifest"], (api) => api.manifest.xml());
  const data = query.data ? manifest(query.data, t) : null;
  const open = () => openSingletonPanel({ id: "droid_manifest_tab", component: "droidManifest", title: "AndroidManifest.xml" });
  return <section aria-label={t("insights")}>
    <div className="flex items-center justify-between border-b pb-2">
      <h2 className="text-sm font-medium">{t("insights")}</h2>
      <button type="button" onClick={open} className="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">AndroidManifest.xml<ArrowUpRight className="h-3.5 w-3.5" /></button>
    </div>
    {data ? <>
      <button type="button" aria-expanded={permissions} onClick={() => setPermissions((open) => !open)} className="py-2 text-xs text-muted-foreground hover:text-foreground">{t("home_permissions", { count: data.permissions.length })}</button>
      {permissions && <div role="region" aria-label="Declared permissions" className="max-h-80 overflow-auto border-b">{data.permissions.length ? data.permissions.map((perm) => <ManifestPermission key={perm.name} perm={perm} />) : <p className="py-3 text-xs text-muted-foreground">{t("no_results")}</p>}</div>}
      <Findings items={data.insights} />
    </> : <State loading={query.isPending} error={query.error} />}
  </section>;
}
