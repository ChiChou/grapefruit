import { useState } from "react";
import { useTranslation } from "react-i18next";
import { download } from "@/components/files/data";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { parse, read } from "@/lib/bridge-report";
import helper from "@/lib/webview-debug.mjs?raw";

type Props = { android?: boolean; evaluate: (script: string) => Promise<unknown> };

export function BridgeReport({ android = false, evaluate }: Props) {
  const { t } = useTranslation();
  const [report, setReport] = useState<ReturnType<typeof parse>>();
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState(false);
  const [filter, setFilter] = useState("");
  const [calls, setCalls] = useState(false);

  async function refresh() {
    setPending(true);
    setFailed(false);
    try {
      setReport(parse(await evaluate(read), android));
    } catch {
      setReport(undefined);
      setFailed(true);
    } finally {
      setPending(false);
    }
  }

  return <section className="space-y-2 border-y py-3 text-xs">
    <div className="flex flex-wrap items-center gap-2">
      <h3 className="mr-auto text-sm font-medium">{t("wv_bridges")}</h3>
      <Button size="sm" variant="ghost" onClick={() => download(helper, "webview-debug.mjs")}>{t("wv_helper")}</Button>
      <Button size="sm" variant="outline" disabled={pending} onClick={refresh}>{t("wv_read")}</Button>
    </div>
    <p className="text-muted-foreground">{t("wv_scope")}</p>
    {failed && <p role="alert" className="text-destructive">{t("wv_failed")}</p>}
    {report === null && <p role="status">{t("wv_missing")}</p>}
    {report && <>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant={calls ? "ghost" : "secondary"} aria-pressed={!calls} onClick={() => setCalls(false)}>
          {t("wv_interfaces")} · {report.interfaces.length}
        </Button>
        <Button size="sm" variant={calls ? "secondary" : "ghost"} aria-pressed={calls} onClick={() => setCalls(true)}>
          {t("wv_calls")} · {report.events.length} / {report.sequence}
        </Button>
        <Input className="h-7 min-w-32 flex-1 text-xs" aria-label={t("wv_filter")} placeholder={t("wv_filter")}
          value={filter} onChange={e => setFilter(e.target.value)} />
      </div>
      <div className="max-h-64 overflow-auto divide-y">
        {(calls ? report.events.map(event => ({ item: report.interfaces[event.id], event }))
          : report.interfaces.map(item => ({ item, event: null })))
          .filter(({ item }) => (item.framework + " " + item.name).toLowerCase().includes(filter.trim().toLowerCase()))
          .map(({ item, event }, index) => (
            <div className="flex items-center gap-2 py-1.5" key={event?.seq ?? index}>
              <span className="shrink-0 text-muted-foreground">{item.direction === "in" ? "Native → JS" : "JS → Native"}</span>
              <span className="min-w-0 flex-1 break-all">
                <span className="text-muted-foreground">{item.framework} </span><code>{item.name}</code>
              </span>
              {event?.threw && <span className="text-destructive">{t("wv_threw")}</span>}
              <span className="shrink-0 tabular-nums">{event ? "#" + event.seq + " · " + new Date(event.time).toLocaleTimeString() : item.calls + "×"}</span>
            </div>
          ))}
        <p className="hidden py-2 text-muted-foreground only:block">{t("wv_empty")}</p>
      </div>
    </>}
  </section>;
}
