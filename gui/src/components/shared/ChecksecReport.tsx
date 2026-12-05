import type { Check, Result } from "../../../../agent/src/common/checksec/types";

export function CheckBadge({ check }: { check?: Check }) {
  const tone = check?.status === "pass" ? "text-green-600 dark:text-green-400" : check?.status === "fail" ? "text-amber-600 dark:text-amber-400" : "text-muted-foreground";
  return <span className={`text-xs ${tone}`} title={check?.evidence.map((e) => e.description).join("\n")}>{check?.value ?? "Unavailable"}</span>;
}

export function ChecksecReport({ result }: { result: Result }) {
  return <section className="p-4">
    <h3 className="mb-3 text-sm font-medium">{result.arch} <span className="ml-2 text-xs text-muted-foreground">{result.file_type} · {result.source}</span></h3>
    {result.errors.map((error, i) => <p role="alert" key={i} className="mb-2 text-xs text-amber-600">{error}</p>)}
    {result.checks.map((check) => <details key={check.id} className="border-b text-xs"><summary className="cursor-pointer py-2"><span className="ml-1">{check.name}</span><span className="float-right"><CheckBadge check={check} /></span></summary><div className="space-y-2 pb-3 pl-4 text-muted-foreground">{check.evidence.map((e, i) => <p key={i}>{e.description}</p>)}</div></details>)}
  </section>;
}
