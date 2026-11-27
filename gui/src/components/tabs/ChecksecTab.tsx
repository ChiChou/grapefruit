import { LoadingRows } from "@/components/shared/Loading";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useRef, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ShieldCheck, ShieldX, ShieldAlert } from "lucide-react";

import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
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
          ? "bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-400"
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
    full: "bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-400",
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
      ? "bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-400"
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

function checksFor(row: MachORow | ELFRow) {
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
  return checks;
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

function RuntimeSecurityPanel({ data }: { data: SecurityConfig | null }) {
  if (!data) return <div><p className="mb-3 text-xs text-muted-foreground">Runtime security configuration is unavailable on this process. No enabled/disabled state was determined.</p><dl className="grid grid-cols-2 gap-x-5 gap-y-2 text-xs">{SECURITY_CONFIG_FLAGS.map((flag) => <div key={flag.key} className="flex items-center justify-between gap-2" title={flag.desc}><dt>{flag.label}</dt><dd><NaBadge /></dd></div>)}</dl></div>;
  return <div><dl className="grid grid-cols-2 gap-x-5 gap-y-2 text-xs">{SECURITY_CONFIG_FLAGS.map((flag) => <div key={flag.key} className="flex items-center justify-between gap-2" title={flag.desc}><dt>{flag.label}</dt><dd><BoolBadge value={data[flag.key]} /></dd></div>)}</dl><p className="mt-3 text-[10px] text-muted-foreground">Runtime security configuration (macOS/iOS 26+) / raw <code>{data.raw}</code></p></div>;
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
  const list = useRef<HTMLDivElement>(null);
  const fruity = useFruityQuery(["checksec", "all"], (api) => api.checksec.all(), { enabled: isFruity });
  const droid = useDroidQuery(["checksec", "all"], (api) => api.checksec.all(), { enabled: !isFruity });
  const query = isFruity ? fruity : droid;
  const entitlements = useFruityQuery(["entitlements", ""], (api) => api.entitlements.plist(), { enabled: isFruity });
  const config = useFruityQuery(["checksec", "securityConfig"], (api) => api.checksec.securityConfig(), { enabled: isFruity });
  const modules = query.data ?? [];
  const columns = ["PIE", "NX", "Canary", "Stripped", "Fortify", ...(isFruity ? ["ARC", "Code signature", "Encryption", "PAC", "Secure malloc"] : ["RELRO", "SafeStack", "CFI", "RPATH", "RUNPATH"])];
  const rows = useVirtualizer({ count: modules.length, getScrollElement: () => list.current, estimateSize: () => 52, overscan: 8 });
  const visible = rows.getVirtualItems();
  return <div className="@container flex h-full min-h-0 flex-col overflow-hidden">
    {query.error && <p role="alert" className="px-3 py-2 text-xs text-destructive">{query.error.message}</p>}
    {isFruity && <div className="grid max-h-[40%] shrink-0 gap-4 overflow-auto border-b bg-muted/20 p-4 @min-[900px]:grid-cols-2">
      <section aria-label="Process mitigations" className="min-w-0 rounded border bg-background p-3"><h2 className="mb-1 text-sm font-semibold">Process / runtime policy</h2><p className="mb-3 text-xs text-muted-foreground">Applies to the attached process as a whole.</p>{config.isPending ? <LoadingRows rows={2} /> : config.error ? <p role="alert" className="text-xs text-destructive">{config.error.message}</p> : <RuntimeSecurityPanel data={config.data ?? null} />}</section>
      <section aria-label="App mitigations" className="min-w-0 rounded border bg-background p-3"><h2 className="mb-1 text-sm font-semibold">{bundle ? "App" : "Executable"} / security entitlements</h2><p className="mb-3 break-all text-xs text-muted-foreground">{bundle ?? "Main executable"} / declared capabilities and opt-ins.</p>{entitlements.isPending ? <LoadingRows rows={2} /> : entitlements.error ? <p role="alert" className="text-xs text-destructive">{entitlements.error.message}</p> : entitlements.data && <EntitlementsPanel data={entitlements.data as unknown as EntitlementsPlistResult} />}</section>
    </div>}
    <div role="region" aria-label="Mitigation details" className="flex min-h-0 flex-1 flex-col">
      <div ref={list} className="min-h-0 flex-1 overflow-auto">
        {query.isPending ? <LoadingRows rows={8} /> : <table aria-label="Module mitigations" className="w-full border-separate border-spacing-0 text-xs">
          <thead className="sticky top-0 z-20 bg-background"><tr><th scope="col" className="sticky left-0 z-30 min-w-64 border-b bg-background px-3 py-2 text-left">Module / path</th>{columns.map((column) => <th key={column} scope="col" className="whitespace-nowrap border-b px-3 py-2 text-center font-medium">{column}</th>)}</tr></thead>
          <tbody>
            {visible.length > 0 && visible[0].start > 0 && <tr aria-hidden="true"><td colSpan={columns.length + 1} style={{ height: visible[0].start }} /></tr>}
            {visible.map((entry) => {
              const row = modules[entry.index];
              return <tr key={row.path} className="group" style={{ height: entry.size }}><th scope="row" title={row.path} className="sticky left-0 z-10 max-w-80 border-b bg-background px-3 py-2 text-left font-normal group-hover:bg-muted"><span className="block truncate font-medium">{row.name}{"isMain" in row && row.isMain && <span className="ml-2 text-[10px] text-muted-foreground">Main</span>}</span><span className="block truncate font-mono text-[10px] text-muted-foreground">{row.path}</span></th>{"error" in row ? <td colSpan={columns.length} className="border-b px-3 text-destructive"><span role="alert">Unable to inspect this module: {row.error}</span></td> : checksFor(row).map((check) => <td key={check.name} className="whitespace-nowrap border-b px-3 text-center group-hover:bg-muted/40">{check.value}</td>)}</tr>;
            })}
            {visible.length > 0 && <tr aria-hidden="true"><td colSpan={columns.length + 1} style={{ height: Math.max(0, rows.getTotalSize() - visible[visible.length - 1].end) }} /></tr>}
            {!modules.length && <tr><td colSpan={columns.length + 1} className="p-6 text-center text-muted-foreground">{t("no_results")}</td></tr>}
          </tbody>
        </table>}
      </div>
    </div>
  </div>;
}
