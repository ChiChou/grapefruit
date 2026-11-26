import { Loading } from "@/components/shared/Loading";
import { AnalyzeFile } from "./AnalyzeFile";
import { bundlePath } from "@/lib/runtime-source";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Download, ExternalLink, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useDock } from "@/context/DockContext";
import { useSession } from "@/context/SessionContext";
import { usePlatformQuery } from "@/lib/queries";
import type { RNInstance } from "@agent/common/hermes";
import type { FlutterDetails } from "@agent/common/runtime";

export function Issues({
  error,
  issues = [],
}: {
  error?: Error | null;
  issues?: string[];
}) {
  return (
    <>
      {[...(error ? [error.message] : []), ...issues].map((value, index) => (
        <p
          role="alert"
          key={index}
          className="border-b px-3 py-2 text-xs text-muted-foreground"
        >
          {value}
        </p>
      ))}
    </>
  );
}

export function SnapshotActions({
  name,
  label,
  value,
  busy,
  refresh,
  children,
  inline = false,
}: {
  name: string;
  label?: string;
  value: unknown;
  busy: boolean;
  refresh: () => unknown;
  children?: ReactNode;
  inline?: boolean;
}) {
  const { t } = useTranslation();
  const save = () => {
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(value, null, 2)], { type: "application/json" }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = `${name}.json`;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  return (
    <div className={inline ? "flex shrink-0 items-center gap-1" : "flex min-h-9 shrink-0 flex-wrap items-center gap-2 border-b px-3 py-1"}>
      <Button
        size={inline ? "icon-xs" : "sm"}
        variant="ghost"
        aria-label={label ?? t("reload")}
        title={label ?? t("reload")}
        data-action="refresh"
        disabled={busy}
        onClick={refresh}
      >
        <RefreshCw className={`size-3.5 ${busy ? "animate-spin" : ""}`} />
        {!inline && (label ?? t("reload"))}
      </Button>
      {children}
      <Button
        size={inline ? "icon-xs" : "icon-sm"}
        variant="ghost"
        className="ml-auto"
        disabled={!value}
        aria-label={t("export")}
        title={t("export")}
        onClick={save}
      >
        <Download className="size-3.5" />
      </Button>
    </div>
  );
}

export function ClassLink({ name }: { name: string }) {
  const { platform } = useSession();
  const { openSingletonPanel } = useDock();
  return (
    <button
      type="button"
      data-row-action
      className="inline-flex max-w-full items-center gap-1.5 text-left font-mono text-xs hover:underline"
      onClick={() =>
        openSingletonPanel({
          id: `runtime-class-${name}`,
          component: platform === "droid" ? "javaClassDetail" : "classDetail",
          title: name,
          params: { className: name },
        })
      }
    >
      <span className="truncate">{name}</span>
      <ExternalLink className="size-3 shrink-0 text-muted-foreground" />
    </button>
  );
}

export function ReactInspector({ instance, module, actions }: { instance: RNInstance; module?: string; actions?: ReactNode }) {
  const { t } = useTranslation();
  const { platform } = useSession();
  const [search, setSearch] = useState("");
  const [className, setClassName] = useState(module ?? "");
  const [methodSearch, setMethodSearch] = useState("");
  const query = usePlatformQuery(
    ["rnInspect", instance.handle, instance.arch],
    (api) => api.rn.inspect(instance.handle, instance.arch),
  );
  const methods = usePlatformQuery(
    ["rnMethods", className],
    (api) => api.rn.methods(className),
    { enabled: !!className },
  );
  const path = bundlePath(query.data?.bundle);
  const visibleMethods = (methods.data ?? []).filter((method) => `${method.name} ${method.signature}`.toLowerCase().includes(methodSearch.toLowerCase()));
  const modules = (query.data?.modules ?? []).filter((module) =>
    `${module.name} ${module.className}`
      .toLowerCase()
      .includes(search.toLowerCase()),
  );
  return (
    <div className="flex h-full min-h-0 flex-col">
      <SnapshotActions
        name="react-native"
        value={query.data}
        busy={query.isFetching}
        refresh={() => {
          void query.refetch();
          if (className) void methods.refetch();
        }}
      >
        {!module && <Input
          data-search
          className="h-7 max-w-sm"
          aria-label={t("runtime_search_modules")}
          placeholder={t("runtime_search_modules")}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />}
        {path && <AnalyzeFile path={path} label="Analyze bundle" />}
        {actions}
      </SnapshotActions>
      <Issues error={query.error} issues={query.data?.issues} />
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 border-b px-3 py-2 text-xs">
        <dt className="text-muted-foreground">{t("runtime_js_libraries")}</dt>
        <dd className="truncate font-mono">{query.data?.engine ?? "—"}</dd>
        <dt className="text-muted-foreground">Instance</dt>
        <dd className="font-mono">{instance.arch} · {instance.handle}</dd>
        <dt className="text-muted-foreground">Native modules</dt>
        <dd>{query.data?.modules.length ?? 0} registered · {query.data?.modules.filter((item) => item.initialized).length ?? 0} initialized</dd>
        <dt className="text-muted-foreground">{t("bundle")}</dt>
        <dd className="truncate font-mono" title={query.data?.bundle ?? ""}>
          {query.data?.bundle ?? "—"}
        </dd>
      </dl>
      <div className="flex min-h-0 flex-1">
        {!module && <div className="w-[45%] min-w-56 overflow-auto border-r">
          {query.isPending && <Loading />}
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>
                  {t("runtime_native_modules")} · {modules.length}
                </TableHead>
                <TableHead>{t("runtime_initialized")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {modules.map((module) => (
                <TableRow
                  key={`${module.name}:${module.className}`}
                  data-state={
                    className === module.className ? "selected" : undefined
                  }
                >
                  <TableCell>
                    <button
                      type="button"
                      data-row-action
                      className="max-w-full truncate text-left font-mono text-xs"
                      disabled={!module.className}
                      onClick={() => setClassName(module.className)}
                    >
                      {module.name}
                    </button>
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    {module.initialized === null
                      ? "—"
                      : module.initialized
                        ? t("yes")
                        : t("no")}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {!query.isPending && !query.error && !modules.length && (
            <p className="p-3 text-xs text-muted-foreground">
              {t("runtime_no_modules")}
            </p>
          )}
        </div>}
        <div className="min-w-0 flex-1 overflow-auto">
          <Issues error={methods.error} />
          {className ? (
            <>
              <div className="flex min-h-9 flex-wrap items-center gap-2 border-b px-3 py-1">
                <ClassLink name={className} />
                <span className="text-xs text-muted-foreground">
                {platform === "droid"
                  ? "@ReactMethod"
                  : t("runtime_native_methods")} · {visibleMethods.length}</span>
                <Input data-search className="ml-auto h-7 min-w-24 max-w-sm flex-1 text-xs" aria-label="Search native methods" placeholder="Search native methods" value={methodSearch} onChange={(event) => setMethodSearch(event.target.value)} />
              </div>
              {methods.isPending ? (
                <Loading />
              ) : (
                <Table>
                  <TableBody>
                    {visibleMethods.map((method) => (
                      <TableRow key={method.signature + method.name}>
                        <TableCell className="font-mono text-xs whitespace-normal break-all">
                          <div>{method.name}</div>
                          <div className="mt-1 text-[11px] text-muted-foreground">
                            {method.signature}
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </>
          ) : (
            <p className="p-3 text-xs text-muted-foreground">
              {t("select_item")}
            </p>
          )}
        </div>
      </div>
    </div>
  );
}

export function FlutterEngines({ data, initial = "" }: { data: FlutterDetails | undefined; initial?: string }) {
  const { t } = useTranslation();
  const [id, setId] = useState(initial);
  const selected =
    data?.engines.find((engine) => engine.id === id) ?? data?.engines[0];
  return (
    <div className="h-full overflow-auto">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t("runtime_engine")}</TableHead>
            <TableHead>{t("runtime_isolate")}</TableHead>
            <TableHead>{t("status")}</TableHead>
            <TableHead>{t("runtime_view")}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {data?.engines.map((engine) => (
            <TableRow
              key={engine.id}
              data-state={engine.id === selected?.id ? "selected" : undefined}
            >
              <TableCell>
                <button
                  type="button"
                  data-row-action
                  className="font-mono text-xs"
                  onClick={() => setId(engine.id)}
                >
                  {engine.id}
                </button>
              </TableCell>
              <TableCell className="font-mono text-xs">
                {engine.isolate ?? "—"}
              </TableCell>
              <TableCell>
                {engine.running === null
                  ? "—"
                  : engine.running
                    ? t("runtime_running")
                    : t("runtime_idle")}
              </TableCell>
              <TableCell>{engine.view ?? "—"}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {!data?.engines.length && (
        <p className="p-3 text-xs text-muted-foreground">
          {t("runtime_no_engines")}
        </p>
      )}
      {selected && (
        <>
          <h3 className="border-y px-3 py-2 text-xs text-muted-foreground">
            {t("runtime_plugins")} · {selected.plugins.length}
          </h3>
          <Table>
            <TableBody>
              {selected.plugins.map((plugin) => (
                <TableRow key={plugin.name}>
                  <TableCell className="font-mono text-xs">
                    {plugin.name}
                  </TableCell>
                  <TableCell>
                    {plugin.className ? (
                      <ClassLink name={plugin.className} />
                    ) : (
                      "—"
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </>
      )}
      <h3 className="border-y px-3 py-2 text-xs text-muted-foreground">
        {t("modules")}
      </h3>
      <Table>
        <TableBody>
          {data?.libraries.map((module) => (
            <TableRow key={module.path}>
              <TableCell className="font-mono text-xs">{module.name}</TableCell>
              <TableCell className="font-mono text-xs text-muted-foreground">
                {module.base}
              </TableCell>
              <TableCell className="font-mono text-xs whitespace-normal break-all">
                {module.path}
              </TableCell>
              <TableCell><AnalyzeFile path={module.path} /></TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

export function FlutterChannels({
  data,
  select,
}: {
  data: FlutterDetails | undefined;
  select: (name: string) => void;
}) {
  const { t } = useTranslation();
  const [search, setSearch] = useState("");
  const channels = (data?.channels ?? []).filter((channel) =>
    `${channel.name} ${channel.type} ${channel.codec}`
      .toLowerCase()
      .includes(search.toLowerCase()),
  );
  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex min-h-9 items-center gap-3 border-b px-3 py-1">
        <Input
          data-search
          className="h-7 max-w-sm"
          aria-label={t("runtime_search_channels")}
          placeholder={t("runtime_search_channels")}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <span className="text-xs text-muted-foreground">{channels.length}</span>
      </div>
      <div className="min-h-0 flex-1 overflow-auto">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("flutter_channel")}</TableHead>
              <TableHead>{t("type")}</TableHead>
              <TableHead>Codec</TableHead>
              <TableHead>Messenger</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {channels.map((channel) => (
              <TableRow key={channel.id}>
                <TableCell>
                  <button
                    type="button"
                    data-row-action
                    title={t("runtime_view_traffic")}
                    className="text-left font-mono text-xs hover:underline"
                    onClick={() => select(channel.name)}
                  >
                    {channel.name}
                  </button>
                </TableCell>
                <TableCell className="text-xs">{channel.type}</TableCell>
                <TableCell className="font-mono text-xs">
                  {channel.codec ?? "—"}
                </TableCell>
                <TableCell className="font-mono text-xs text-muted-foreground">
                  {channel.messenger ?? "—"}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {!channels.length && (
          <p className="p-3 text-xs text-muted-foreground">
            {t("runtime_no_channels")}
          </p>
        )}
      </div>
    </div>
  );
}
