import { LoadingRows } from "@/components/shared/Loading";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useList } from "@/lib/use-list";
import { useState, useMemo, useRef, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ShieldCheck, ShieldX, ShieldAlert, Download, RefreshCw, Search } from "lucide-react";

import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Platform, useSession } from "@/context/SessionContext";
import { useFruityQuery, useDroidQuery } from "@/lib/queries";

import type { ELFResult, ELFCFI } from "@agent/droid/modules/checksec/elf";
import type { MachOModuleResult } from "@agent/fruity/modules/checksec";
import type { SecurityConfig } from "@agent/fruity/modules/checksec/secconfig";

type ELFRow = ELFResult & { name: string; path: string };
type MachORow = MachOModuleResult;

interface Entitlements {
  [key: string]: string | boolean | number | string[];
}

interface EntitlementsPlistResult {
  xml: string;
  value: Entitlements;
}

// Hardened process & hardware memory tagging entitlements
const SECURITY_ENTITLEMENTS: Record<
  string,
  { label: string; secure: (v: unknown) => boolean; desc: string }
> = {
  // Hardened process
  "com.apple.security.hardened-process": {
    label: "Hardened Process",
    secure: (v) => v === true,
    desc: "Opts in to additional security checks",
  },
  "com.apple.security.hardened-process.enhanced-security-version": {
    label: "Enhanced Security Version",
    secure: (v) => typeof v === "number" && v > 0,
    desc: "Opts in to enhanced security protections",
  },
  "com.apple.security.hardened-process.enhanced-security-version-string": {
    label: "Enhanced Security Version (string)",
    secure: (v) => typeof v === "string" && v.length > 0,
    desc: "Opts in to enhanced security protections",
  },
  "com.apple.security.hardened-process.hardened-heap": {
    label: "Hardened Heap",
    secure: (v) => v === true,
    desc: "Type-aware memory allocations",
  },
  "com.apple.security.hardened-process.platform-restrictions": {
    label: "Platform Restrictions",
    secure: (v) => typeof v === "number" && v > 0,
    desc: "Additional runtime security protections",
  },
  "com.apple.security.hardened-process.platform-restrictions-string": {
    label: "Platform Restrictions (string)",
    secure: (v) => typeof v === "string" && v.length > 0,
    desc: "Additional runtime security protections",
  },
  "com.apple.security.hardened-process.dyld-ro": {
    label: "DYLD Read-Only",
    secure: (v) => v === true,
    desc: "Marks dyld internal state as read-only",
  },
  // Hardware memory tagging
  "com.apple.security.hardened-process.checked-allocations": {
    label: "Memory Tagging",
    secure: (v) => v === true,
    desc: "Tags pointers and memory allocations",
  },
  "com.apple.security.hardened-process.checked-allocations.soft-mode": {
    label: "Memory Tagging Soft Mode",
    secure: () => false,
    desc: "Logs faults instead of terminating — weaker enforcement",
  },
  "com.apple.security.hardened-process.checked-allocations.enable-pure-data": {
    label: "Tag Pure Data",
    secure: (v) => v === true,
    desc: "Tags memory containing only data",
  },
  "com.apple.security.hardened-process.checked-allocations.no-tagged-receive": {
    label: "No Tagged Receive",
    secure: (v) => v === true,
    desc: "Prevents receiving tagged memory from other processes",
  },
};

function SecureBadge({ secure, label }: { secure: boolean; label: string }) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-medium ${
        secure
          ? "bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-400"
          : "bg-muted text-muted-foreground"
      }`}
    >
      {secure ? (
        <ShieldCheck className="h-3 w-3" />
      ) : (
        <ShieldX className="h-3 w-3" />
      )}
      {label}
    </span>
  );
}

function BoolBadge({
  value,
  trueLabel,
  falseLabel,
}: {
  value: boolean | string;
  trueLabel?: string;
  falseLabel?: string;
}) {
  const isSecure = !!value;
  const label =
    typeof value === "string"
      ? value
      : isSecure
        ? (trueLabel ?? "Yes")
        : (falseLabel ?? "No");
  return <SecureBadge secure={isSecure} label={label} />;
}

function NaBadge() {
  return (
    <span className="inline-flex items-center rounded-full px-2 py-0.5 text-[10px] font-medium bg-muted text-muted-foreground">
      N/A
    </span>
  );
}

/** For symbol-dependent checks: show green when detected, N/A when not */
function SymbolBadge({
  value,
  label,
}: {
  value: boolean | string;
  label?: string;
}) {
  if (!value) return <NaBadge />;
  const text = typeof value === "string" ? value : (label ?? "Yes");
  return <SecureBadge secure={true} label={text} />;
}

function RelroBadge({ value }: { value: "full" | "partial" | "none" }) {
  const colors: Record<string, string> = {
    full: "bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-400",
    partial:
      "bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-400",
    none: "bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-400",
  };
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-medium ${colors[value]}`}
    >
      {value === "full" ? (
        <ShieldCheck className="h-3 w-3" />
      ) : value === "partial" ? (
        <ShieldAlert className="h-3 w-3" />
      ) : (
        <ShieldX className="h-3 w-3" />
      )}
      {value}
    </span>
  );
}

function FortifyBadge({
  fortified,
  fortifiable,
}: {
  fortified: number;
  fortifiable: number;
}) {
  if (fortifiable === 0) return <NaBadge />;
  const ratio = fortified / fortifiable;
  const color =
    ratio >= 0.5
      ? "bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-400"
      : ratio > 0
        ? "bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-400"
        : "bg-muted text-muted-foreground";
  return (
    <span
      className={`inline-flex items-center rounded-full px-2 py-0.5 text-[10px] font-medium ${color}`}
    >
      {fortified}/{fortifiable}
    </span>
  );
}

function CfiBadge({ cfi }: { cfi: ELFCFI }) {
  const parts: string[] = [];
  if (cfi.clang !== "none") parts.push(`clang:${cfi.clang}`);
  if (cfi.shstk) parts.push("SHSTK");
  if (cfi.ibt) parts.push("IBT");
  if (cfi.pac) parts.push("PAC");
  if (cfi.bti) parts.push("BTI");
  if (parts.length === 0) {
    return <SecureBadge secure={false} label="none" />;
  }
  return <SecureBadge secure={true} label={parts.join(", ")} />;
}

function PieBadge({ value }: { value: boolean | "rel" }) {
  if (value === "rel")
    return (
      <span className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-medium bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-400">
        <ShieldAlert className="h-3 w-3" />
        REL
      </span>
    );
  return <BoolBadge value={value} />;
}

function Checks({ row }: { row: MachORow | ELFRow }) {
  const checks: { name: string; value: ReactNode }[] = [
    { name: "PIE", value: <PieBadge value={row.pie} /> },
    { name: "NX", value: <BoolBadge value={row.nx} /> },
    { name: "Canary", value: <SymbolBadge value={row.canary} /> },
    { name: "Stripped", value: <BoolBadge value={row.stripped} /> },
    { name: "Fortify", value: <FortifyBadge fortified={row.fortify.fortified} fortifiable={row.fortify.fortifiable} /> },
  ];
  if ("isMain" in row) checks.push(
    { name: "ARC", value: <SymbolBadge value={row.arc} /> },
    { name: "Code signature", value: <SymbolBadge value={row.codesign} /> },
    { name: "Encryption", value: <EncryptionBadge value={row.encryption} /> },
    { name: "PAC", value: <BoolBadge value={row.pac} /> },
    { name: "Secure malloc", value: <BoolBadge value={row.secureMalloc} /> },
  );
  else checks.push(
    { name: "RELRO", value: <RelroBadge value={row.relro} /> },
    { name: "SafeStack", value: <BoolBadge value={row.safeStack} /> },
    { name: "CFI", value: <CfiBadge cfi={row.cfi} /> },
    { name: "RPATH", value: <span className="text-xs">{row.rpath ? "Present" : "Absent"}</span> },
    { name: "RUNPATH", value: <span className="text-xs">{row.runpath ? "Present" : "Absent"}</span> },
  );
  return <dl aria-label="Module checks" className="grid grid-cols-[repeat(auto-fit,minmax(11rem,1fr))] gap-x-5 px-4 py-2">
    {checks.map(({ name, value }) => <div key={name} className="flex min-h-10 items-center justify-between gap-3 border-b border-border/40 text-xs"><dt className="text-muted-foreground">{name}</dt><dd>{value}</dd></div>)}
  </dl>;
}

function EncryptionBadge({ value }: { value: boolean | string }) {
  if (value === true) return <SecureBadge secure={true} label="Encrypted" />;
  if (value === false) return <SecureBadge secure={false} label="No" />;
  return (
    <span className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-medium bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-400">
      <ShieldAlert className="h-3 w-3" />
      {value}
    </span>
  );
}


const SECURITY_CONFIG_FLAGS: {
  key: keyof Omit<SecurityConfig, "raw">;
  label: string;
  desc: string;
}[] = [
  {
    key: "hardenedHeap",
    label: "Hardened Heap",
    desc: "Security-critical settings for system memory allocator",
  },
  {
    key: "tpro",
    label: "TPRO",
    desc: "Trusted Path Read-Only",
  },
  {
    key: "mte",
    label: "MTE",
    desc: "Memory Tagging Extension (ARM)",
  },
  {
    key: "scriptRestrictions",
    label: "Script Restrictions",
    desc: "Script execution restrictions",
  },
  {
    key: "guardObjects",
    label: "Guard Objects",
    desc: "Guard Objects protection",
  },
];

function RuntimeSecurityPanel({ data }: { data: SecurityConfig }) {
  const hasAny = SECURITY_CONFIG_FLAGS.some((f) => data[f.key]);

  return (
    <div>
      <h3 className="text-sm font-medium mb-2 flex items-center gap-1.5">
        <ShieldCheck className="h-4 w-4" />
        Runtime Security Config
        <span className="text-xs text-muted-foreground font-normal ml-1">
          (macOS/iOS 26+)
        </span>
      </h3>
      {!hasAny ? (
        <div className="text-xs text-muted-foreground">
          No runtime security flags active for this process.
        </div>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Flag</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Description</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {SECURITY_CONFIG_FLAGS.filter((f) => data[f.key]).map((f) => (
              <TableRow key={f.key}>
                <TableCell className="font-mono text-xs">{f.label}</TableCell>
                <TableCell>
                  <SecureBadge secure={true} label="Active" />
                </TableCell>
                <TableCell className="text-xs text-muted-foreground max-w-80">
                  {f.desc}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      <div className="text-xs text-muted-foreground mt-2">
        Raw value: <code className="font-mono">{data.raw}</code>
      </div>
    </div>
  );
}


function EntitlementsPanel({ data }: { data: EntitlementsPlistResult }) {
  const ents = data.value;
  if (!ents || Object.keys(ents).length === 0) {
    return (
      <div className="text-xs text-muted-foreground p-4">
        No entitlements found for main executable.
      </div>
    );
  }

  // Split into security-relevant and other
  const securityEntries: {
    key: string;
    value: unknown;
    meta: (typeof SECURITY_ENTITLEMENTS)[string];
  }[] = [];

  for (const [key, value] of Object.entries(ents)) {
    const meta = SECURITY_ENTITLEMENTS[key];
    if (meta) {
      securityEntries.push({ key, value, meta });
    }
  }

  if (securityEntries.length === 0) {
    return (
      <div className="text-xs text-muted-foreground">
        No hardened process or memory tagging entitlements found.
      </div>
    );
  }

  return (
    <div>
      <h3 className="text-sm font-medium mb-2 flex items-center gap-1.5">
        <ShieldCheck className="h-4 w-4" />
        Security Entitlements
      </h3>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Entitlement</TableHead>
            <TableHead>Value</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Description</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {securityEntries.map(({ key, value, meta }) => {
            const isSecure = meta.secure(value);
            return (
              <TableRow key={key}>
                <TableCell className="font-mono text-xs">
                  {meta.label}
                </TableCell>
                <TableCell className="text-xs">
                  {typeof value === "boolean" ? (
                    <Badge variant={value ? "default" : "secondary"}>
                      {String(value)}
                    </Badge>
                  ) : (
                    <span className="font-mono">{String(value)}</span>
                  )}
                </TableCell>
                <TableCell>
                  <SecureBadge
                    secure={isSecure}
                    label={isSecure ? "Secure" : "Insecure"}
                  />
                </TableCell>
                <TableCell className="text-xs text-muted-foreground max-w-80">
                  {meta.desc}
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}

export function ChecksecTab() {
  const { t } = useTranslation();
  const { platform, bundle } = useSession();
  const isFruity = platform === Platform.Fruity;
  const [filter, setFilter] = useState("");
  const [path, setPath] = useState("");
  const list = useRef<HTMLDivElement>(null);
  const fruity = useFruityQuery(["checksec", "all"], (api) => api.checksec.all(), { enabled: isFruity });
  const droid = useDroidQuery(["checksec", "all"], (api) => api.checksec.all(), { enabled: !isFruity });
  const query = isFruity ? fruity : droid;
  const entitlements = useFruityQuery(["entitlements", ""], (api) => api.entitlements.plist(), { enabled: isFruity });
  const config = useFruityQuery(["checksec", "securityConfig"], (api) => api.checksec.securityConfig(), { enabled: isFruity });
  const modules = useMemo(() => (query.data ?? []).filter((row) => `${row.name} ${row.path}`.toLowerCase().includes(filter.toLowerCase())), [query.data, filter]);
  const selected = modules.find((row) => row.path === path) ?? modules.find((row) => "isMain" in row && row.isMain) ?? modules[0];
  const rows = useVirtualizer({ count: modules.length, getScrollElement: () => list.current, estimateSize: () => 48, overscan: 6 });
  const keys = useList(list, { count: modules.length, scroll: (index) => rows.scrollToIndex(index) });
  const busy = query.isFetching || (isFruity && (entitlements.isFetching || config.isFetching));
  const refresh = () => { void query.refetch(); if (isFruity) { void entitlements.refetch(); void config.refetch(); } };
  const download = () => {
    const data = isFruity ? { modules: query.data, entitlements: entitlements.data, securityConfig: config.data } : { modules: query.data };
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
    const a = document.createElement("a"); a.href = url; a.download = `${bundle ?? "checksec"}.json`; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  return <div className="@container flex h-full min-h-0 flex-col overflow-hidden">
    <div role="toolbar" className="flex min-h-9 shrink-0 items-center gap-2 border-b px-3 py-1">
      <div className="relative min-w-0 max-w-md flex-1"><Search className="absolute left-2 top-2 size-3.5 text-muted-foreground" /><Input data-search aria-label="Search mitigations" placeholder={t("modules_search")} value={filter} onChange={(event) => setFilter(event.target.value)} className="h-7 pl-7 text-xs" /></div>
      <span className="text-[11px] tabular-nums text-muted-foreground">{query.data ? `${modules.length} / ${query.data.length}` : "—"}</span>
      <Button size="icon-sm" variant="ghost" className="ml-auto" aria-label={t("reload")} title={t("reload")} disabled={busy} onClick={refresh}><RefreshCw className={`size-3.5 ${busy ? "animate-spin" : ""}`} /></Button>
      <Button size="icon-sm" variant="ghost" aria-label={t("export")} title={t("export")} disabled={!query.data} onClick={download}><Download className="size-3.5" /></Button>
    </div>
    {query.error && <p role="alert" className="px-3 py-2 text-xs text-destructive">{query.error.message}</p>}
    <div className="flex min-h-0 flex-1 flex-col @[640px]:flex-row">
      <div ref={list} {...keys} aria-label="Mitigation modules" className="min-h-24 max-h-[35%] shrink-0 overflow-auto border-b @[640px]:h-full @[640px]:max-h-none @[640px]:w-64 @[640px]:border-r @[640px]:border-b-0">
        {query.isPending ? <LoadingRows /> : !modules.length ? <p className="p-3 text-xs text-muted-foreground">{t("no_results")}</p> : <div style={{ position: "relative", height: rows.getTotalSize() }}>{rows.getVirtualItems().map((entry) => {
          const row = modules[entry.index];
          return <button type="button" key={row.path} data-nav-index={entry.index} aria-pressed={selected?.path === row.path} onClick={() => setPath(row.path)} title={row.path} className="absolute inset-x-0 flex flex-col justify-center border-b border-border/30 px-3 text-left hover:bg-muted/40 aria-pressed:bg-accent" style={{ height: entry.size, transform: `translateY(${entry.start}px)` }}>
            <span className="flex w-full items-center gap-2 text-xs"><span className="truncate font-medium">{row.name}</span>{"isMain" in row && row.isMain && <span className="ml-auto text-[10px] text-muted-foreground">{t("main")}</span>}</span>
            <span className="w-full truncate font-mono text-[10px] text-muted-foreground">{row.path}</span>
          </button>;
        })}</div>}
      </div>
      <div role="region" aria-label="Mitigation details" className="min-h-0 min-w-0 flex-1 overflow-auto">
        {query.isPending ? <LoadingRows rows={8} /> : selected && <>
          <div className="space-y-1 border-b px-4 py-3"><h2 className="text-sm font-medium">{selected.name}</h2><p className="break-all font-mono text-[11px] text-muted-foreground">{selected.path}</p></div>
          <Checks row={selected} />
        </>}
        {isFruity && <div className="mt-4 space-y-4 border-t p-4">
          {config.isPending ? <LoadingRows rows={2} /> : config.error ? <p role="alert" className="text-xs text-destructive">{config.error.message}</p> : config.data && <RuntimeSecurityPanel data={config.data} />}
          {entitlements.isPending ? <LoadingRows rows={2} /> : entitlements.error ? <p role="alert" className="text-xs text-destructive">{entitlements.error.message}</p> : entitlements.data && <EntitlementsPanel data={entitlements.data as unknown as EntitlementsPlistResult} />}
        </div>}
      </div>
    </div>
  </div>;
}
