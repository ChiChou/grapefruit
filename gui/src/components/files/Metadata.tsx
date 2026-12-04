import type { Item } from "@/lib/analysis/types";
import { address } from "@/lib/analysis/model";

export function Metadata({ item }: { item: Item }) {
  return <section className="space-y-4 p-4 text-xs" aria-label={`${item.name} metadata`}>
    <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-6 gap-y-2">
      {Object.entries(item.properties ?? {}).map(([key, value]) => <div key={key} className="contents"><dt className="text-muted-foreground">{key}</dt><dd className="break-all font-mono">{value}</dd></div>)}
    </dl>
    {!!item.fields?.length && <table className="w-full text-left" aria-label="Recovered fields">
      <thead className="border-b text-muted-foreground"><tr><th className="py-2 font-normal">Field</th><th className="font-normal">Offset</th><th className="font-normal">Source</th></tr></thead>
      <tbody>{item.fields.map((field, index) => <tr key={index} className="border-b border-border/40"><td className="py-2 font-mono">{field.name}</td><td className="font-mono">{address(field.offset)}</td><td>{field.source === "rec" ? "Snapshot" : field.source === "accessor" ? "Accessor" : field.source}</td></tr>)}</tbody>
    </table>}
    {!item.members && item.detail && <pre className="whitespace-pre-wrap break-all font-mono leading-5">{item.detail}</pre>}
  </section>;
}
