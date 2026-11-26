import { LoadingRows } from "@/components/shared/Loading";
import { useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ArrowDown, ArrowUp, KeyRound, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useFruityQuery } from "@/lib/queries";
import { useDock } from "@/context/DockContext";
import { canLeave } from "@/lib/close-document";
import { useList } from "@/lib/use-list";
import { activate } from "@/lib/keyboard";
import { ItemInspector, name } from "./FruityKeychainItemTab";
import type { KeyChainItem } from "@agent/fruity/modules/keychain";

const empty: KeyChainItem[] = [];
const categories: Record<string, string[]> = { all: [], passwords: ["generic", "internet"], keys: ["key"], certificates: ["cert"], identities: ["id"] };
const id = (item: KeyChainItem) => item.persistentRef ?? JSON.stringify([item.clazz, item.service, item.account, item.label, item.entitlementGroup]);

export function FruityKeychainTab() {
  const { t } = useTranslation();
  const { openFilePanel } = useDock();
  const host = useRef<HTMLDivElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const keys = useList(list, { selector: "tbody > tr" });
  const [biometric, setBiometric] = useState(false);
  const [category, setCategory] = useState("all");
  const [search, setSearch] = useState("");
  const [protection, setProtection] = useState("");
  const [selected, setSelected] = useState<KeyChainItem>();
  const [sort, setSort] = useState<{ field: "name" | "clazz" | "modification"; desc: boolean }>({ field: "name", desc: false });
  const query = useFruityQuery(["keychain", String(biometric)], (api) => api.keychain.list(biometric));
  const items = query.data ?? empty;
  const filtered = useMemo(() => items.filter((item) => {
    return (!categories[category].length || categories[category].includes(item.clazz ?? "")) && (!protection || item.prot === protection) && [item.label, item.service, item.account, item.entitlementGroup].some((value) => (value ?? "").toLowerCase().includes(search.toLowerCase()));
  }).sort((a, b) => {
    const aValue = sort.field === "name" ? name(a) : String(a[sort.field] ?? "");
    const bValue = sort.field === "name" ? name(b) : String(b[sort.field] ?? "");
    return aValue.localeCompare(bValue, undefined, { numeric: true }) * (sort.desc ? -1 : 1);
  }), [items, category, protection, search, sort]);
  const current = items.find((item) => id(item) === (selected && id(selected)));
  const item = current ?? selected;
  const select = (item: KeyChainItem) => { if (id(item) === (selected && id(selected)) || canLeave(host.current)) setSelected(item); };
  const open = (item: KeyChainItem) => {
    if (!item.persistentRef || !canLeave(host.current)) return;
    openFilePanel({ id: `keychain:${item.persistentRef}`, component: "keychainItem", title: name(item), params: { reference: item.persistentRef, biometric } });
  };
  const filter = (change: () => void) => { if (canLeave(host.current)) { change(); setSelected(undefined); } };
  return <div ref={host} className="@container flex h-full min-h-0 flex-col">
    <div className="flex shrink-0 flex-wrap items-center gap-2 border-b px-3 py-1">
      <div className="max-w-full overflow-x-auto"><Tabs value={category} onValueChange={(value) => filter(() => setCategory(String(value)))}><TabsList>{Object.keys(categories).map((key) => <TabsTrigger key={key} value={key}>{t(`keychain_${key}`)}</TabsTrigger>)}</TabsList></Tabs></div>
      <div className="flex min-h-8 min-w-0 flex-1 basis-[32rem] flex-wrap items-center gap-2">
        <Input data-search aria-label={t("keychain_search")} placeholder={t("keychain_search")} value={search} onChange={(event) => filter(() => setSearch(event.target.value))} className="h-7 min-w-36 flex-1" />
        <select aria-label={t("prot")} value={protection} onChange={(event) => filter(() => setProtection(event.target.value))} className="h-7 max-w-40 truncate bg-transparent text-xs text-muted-foreground"><option value="">{t("keychain_all_protection")}</option>{[...new Set(items.map((item) => item.prot).filter(Boolean))].map((value) => <option key={value} value={value}>{value}</option>)}</select>
        <span className="text-[11px] tabular-nums text-muted-foreground">{filtered.length}/{items.length}</span>
        <Button variant="ghost" size="icon-sm" data-action="refresh" aria-label={t("reload")} title={t("reload")} disabled={query.isFetching} onClick={() => { if (canLeave(host.current)) void query.refetch(); }}><RefreshCw className={`size-3.5 ${query.isFetching ? "animate-spin" : ""}`} /></Button>
        <label className="flex items-center gap-2 text-xs text-muted-foreground"><Checkbox checked={biometric} onCheckedChange={(value) => filter(() => setBiometric(value))} />{t("require_biometric_id")}</label>
      </div>
    </div>
    {query.error && <p role="alert" className="px-3 py-2 text-xs text-destructive">{query.error.message}</p>}
    <div className="grid min-h-0 flex-1 grid-rows-[minmax(140px,35%)_minmax(0,1fr)] @min-[1000px]:grid-cols-[minmax(360px,42%)_minmax(0,1fr)] @min-[1000px]:grid-rows-1">
      <div ref={list} {...keys} data-testid="keychain-list" className="min-h-0 min-w-0 overflow-auto border-b @min-[1000px]:border-r @min-[1000px]:border-b-0">
        <table className="w-full table-fixed border-collapse text-xs"><colgroup><col className="w-[50%]" /><col className="w-[23%]" /><col className="w-[27%]" /></colgroup><thead className="sticky top-0 z-10 bg-background"><tr>{([['name', 'name'], ['clazz', 'keychain_kind'], ['modification', 'modification_time']] as const).map(([field, label]) => <th key={field} aria-sort={sort.field === field ? sort.desc ? "descending" : "ascending" : "none"} className="border-b px-3 py-1.5 text-left font-medium text-muted-foreground"><button className="flex w-full items-center gap-1 text-left" onClick={() => setSort({ field, desc: sort.field === field && !sort.desc })}><span className="truncate">{t(label)}</span>{sort.field === field && (sort.desc ? <ArrowDown className="size-3 shrink-0" /> : <ArrowUp className="size-3 shrink-0" />)}</button></th>)}</tr></thead><tbody>{filtered.map((entry) => <tr key={id(entry)} tabIndex={0} aria-selected={selected && id(selected) === id(entry)} className="tree-row cursor-pointer border-b border-border/40 hover:bg-muted/40 aria-selected:bg-accent" onClick={() => select(entry)} onDoubleClick={() => open(entry)} onKeyDown={(event) => { if (event.key === "Enter") { event.preventDefault(); select(entry); open(entry); } else activate(event); }}>
          <td className="px-3 py-2"><div className="flex items-center gap-2"><KeyRound className="size-3.5 shrink-0 text-muted-foreground" /><div className="min-w-0"><div className="truncate" title={name(entry)}>{name(entry)}</div><div className="mt-0.5 truncate text-[11px] text-muted-foreground" title={entry.account}>{entry.account || entry.entitlementGroup || "—"}</div></div></div></td>
          <td className="truncate px-3 py-2 text-muted-foreground" title={t(`keychain_kind_${entry.clazz}`, entry.clazz ?? "—")}>{t(`keychain_kind_${entry.clazz}`, entry.clazz ?? "—")}</td>
          <td className="truncate px-3 py-2 text-[11px] text-muted-foreground" title={entry.modification ? new Date(entry.modification).toLocaleString() : undefined}>{entry.modification ? new Date(entry.modification).toLocaleDateString() : "—"}</td>
        </tr>)}</tbody></table>
        {query.isPending ? <LoadingRows /> : !query.error && !filtered.length && <p className="p-4 text-xs text-muted-foreground">{t("no_keychain_items")}</p>}
      </div>
      <div className="min-h-0 min-w-0" data-testid="keychain-inspector">{item ? <ItemInspector key={id(item)} item={item} missing={!!query.data && !current} open={() => open(item)} /> : <div className="flex h-full items-center justify-center text-xs text-muted-foreground">{t("select_item")}</div>}</div>
    </div>
  </div>;
}
