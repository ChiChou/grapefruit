import { LoadingRows } from "@/components/shared/Loading";
import { useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Copy, Download, ExternalLink, KeyRound, Trash2 } from "lucide-react";
import type { KeyChainItem } from "@agent/fruity/modules/keychain";
import { useFruityMutation, useFruityQuery, useQueryClient } from "@/lib/queries";
import { canLeave } from "@/lib/close-document";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import HexView from "@/components/shared/HexView";
import type { Patch } from "@/lib/hex-edit";

export const name = (item: KeyChainItem) => item.label || item.service || item.account || item.clazz || "—";

const fields: Partial<Record<keyof KeyChainItem, string>> = { clazz: "class", service: "service", account: "account", label: "label", entitlementGroup: "entitlement_group", prot: "prot", acl: "acl", creation: "creation_time", modification: "modification_time", customIcon: "custom_icon", scriptCode: "script_code" };

export function ItemInspector({ item, open, missing = false }: { item: KeyChainItem; open?: () => void; missing?: boolean }) {
  const { t } = useTranslation();
  const ref = useRef<HTMLDivElement>(null);
  const client = useQueryClient();
  const [view, setView] = useState(item.raw !== undefined ? "data" : "attributes");
  const [error, setError] = useState("");
  const data = useMemo(() => {
    if (item.raw === undefined) return null;
    try { return Uint8Array.from(atob(item.raw), (char) => char.charCodeAt(0)); } catch { return null; }
  }, [item.raw]);
  const patch = useFruityMutation((api, patches: Patch[]) => api.keychain.patch(item.persistentRef!, item.clazz!, data!.length, patches));
  const remove = useFruityMutation((api) => api.keychain.remove(item.persistentRef!), { onSuccess: () => client.invalidateQueries({ queryKey: ["fruity", "keychain"] }) });
  const editable = !!item.persistentRef && ["generic", "internet"].includes(item.clazz ?? "");
  const copy = async () => {
    if (!data) return;
    try { await navigator.clipboard.writeText(new TextDecoder().decode(data)); setError(""); } catch (error) { setError(String(error)); }
  };
  const download = () => {
    if (!data) return;
    const url = URL.createObjectURL(new Blob([data], { type: "application/octet-stream" }));
    const link = document.createElement("a"); link.href = url; link.download = `${name(item)}.bin`; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  return <section ref={ref} aria-label={t("keychain_inspector")} className="flex h-full min-h-0 min-w-0 flex-col">
    {missing && <p role="alert" className="border-b px-3 py-2 text-xs text-destructive">{t("keychain_item_missing")}</p>}
    <header className="flex shrink-0 flex-wrap items-center gap-2 border-b px-3 py-1">
      <KeyRound className="size-4 shrink-0 text-muted-foreground" />
      <div className="min-w-0 flex-1 basis-40"><h2 className="truncate text-sm font-medium" title={name(item)}>{name(item)}</h2><p className="truncate text-[11px] text-muted-foreground">{t(`keychain_kind_${item.clazz}`, item.clazz ?? "—")}{item.account && ` · ${item.account}`}</p></div>
      <div className="flex shrink-0 items-center gap-1">
        <Tabs value={view} onValueChange={(value) => setView(String(value))}><TabsList><TabsTrigger value="attributes">{t("keychain_attributes")}</TabsTrigger><TabsTrigger value="data">{t("data")}</TabsTrigger></TabsList></Tabs>
        <div className="flex items-center gap-1"><Button variant="ghost" size="icon-xs" aria-label={t("download")} title={t("download")} disabled={!data} onClick={download}><Download className="size-3.5" /></Button><Button variant="ghost" size="icon-xs" aria-label={t("copy")} title={t("copy")} disabled={!data} onClick={() => void copy()}><Copy className="size-3.5" /></Button></div>
      </div>
      {open && <Button variant="ghost" size="icon-sm" aria-label={t("keychain_open_item")} title={t("keychain_open_item")} disabled={!item.persistentRef} onClick={() => { if (canLeave(ref.current)) open(); }}><ExternalLink className="size-3.5" /></Button>}
      <DropdownMenu><DropdownMenuTrigger render={<Button variant="ghost" size="icon-sm" aria-label={t("remove")} title={t("remove")} disabled={missing || !item.persistentRef || remove.isPending} />}><Trash2 className="size-3.5" /></DropdownMenuTrigger><DropdownMenuContent align="end"><DropdownMenuItem className="text-destructive" onClick={() => { if (canLeave(ref.current)) remove.mutate(undefined); }}>{t("remove")}</DropdownMenuItem></DropdownMenuContent></DropdownMenu>
    </header>
    {(error || remove.error) && <p role="alert" className="px-3 py-2 text-xs text-destructive">{error || remove.error?.message}</p>}
    <div hidden={view !== "attributes"} className="min-h-0 flex-1 overflow-auto p-4">
      <dl className="grid grid-cols-[minmax(6rem,auto)_1fr] gap-x-5 gap-y-2 text-xs">{Object.entries(item).filter(([key]) => !["raw", "persistentRef"].includes(key)).map(([key, value]) => <div key={key} className="contents"><dt className="text-muted-foreground">{t(fields[key as keyof KeyChainItem] ?? key, key)}</dt><dd className="min-w-0 break-words whitespace-pre-wrap font-mono">{key === "clazz" ? t(`keychain_kind_${String(value)}`, String(value)) : ["creation", "modification"].includes(key) && value ? new Date(value).toLocaleString() : typeof value === "boolean" ? String(value) : String(value ?? "—")}</dd></div>)}</dl>
    </div>
    <div hidden={view !== "data"} className="min-h-0 flex-1 overflow-hidden">
      {data ? <HexView data={data} onCommit={editable ? async (patches) => { if (missing) throw new Error(t("keychain_item_missing")); await patch.mutateAsync(patches); await client.invalidateQueries({ queryKey: ["fruity", "keychain"] }); } : undefined} /> : <p role={item.raw !== undefined ? "alert" : undefined} className="p-4 text-xs text-muted-foreground">{t(item.raw !== undefined ? "invalid_base64" : "keychain_no_data")}</p>}
    </div>
  </section>;
}

export function FruityKeychainItemTab({ params }: { params: { reference: string; biometric?: boolean } }) {
  const { t } = useTranslation();
  const query = useFruityQuery(["keychain", String(!!params.biometric)], (api) => api.keychain.list(!!params.biometric));
  const current = query.data?.find((item) => item.persistentRef === params.reference);
  const [snapshot, setSnapshot] = useState<KeyChainItem>();
  if (current && current !== snapshot) setSnapshot(current);
  const item = current ?? snapshot;
  if (query.isPending) return <LoadingRows />;
  if (!item) return <p role={query.error ? "alert" : undefined} className="p-4 text-xs text-muted-foreground">{query.error?.message ?? t("keychain_item_missing")}</p>;
  return <ItemInspector key={params.reference} item={item} missing={!!query.data && !current} />;
}
