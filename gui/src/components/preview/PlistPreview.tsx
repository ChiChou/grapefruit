import { useQuery } from "@tanstack/react-query";
import type { Source } from "@/lib/preview";
import { parse as binary } from "@/lib/bplist";
import { parse, type Value } from "@/lib/plist";
import { PlistView } from "../shared/UnifiedPlistViewer";

function xml(value: Value): string {
  const escape = (text: string) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  if (Array.isArray(value)) return `<array>${value.map(xml).join("")}</array>`;
  if (value && typeof value === "object") {
    for (const [key, tag] of [["$data", "data"], ["$date", "date"], ["$integer", "integer"], ["$real", "real"]]) if (Object.keys(value).length === 1 && key in value) return `<${tag}>${escape(String(value[key]))}</${tag}>`;
    return `<dict>${Object.entries(value).map(([key, val]) => `<key>${escape(key)}</key>${xml(val)}`).join("")}</dict>`;
  }
  if (typeof value === "boolean") return `<${value ? "true" : "false"}/>`;
  if (typeof value === "number") return `<${Number.isInteger(value) ? "integer" : "real"}>${value}</${Number.isInteger(value) ? "integer" : "real"}>`;
  return `<string>${escape(String(value ?? ""))}</string>`;
}

export function PlistPreview({ source, archive }: { source: Source; archive?: boolean }) {
  const query = useQuery({ queryKey: ["plist-preview", source.id], queryFn: async ({ signal }) => {
    const data = await source.read(signal, 4 * 1024 * 1024);
    if (new TextDecoder().decode(data.slice(0, 8)) === "bplist00") {
      const value = binary(data);
      return { value, xml: `<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">${xml(value)}</plist>` };
    }
    const text = new TextDecoder("utf-8", { fatal: true }).decode(data);
    return { value: parse(text), xml: text };
  }, gcTime: 0 });
  if (query.error) return <p role="alert" className="p-4 text-sm text-destructive">{query.error.message}</p>;
  if (!query.data) return <p role="status" className="p-4 text-sm">Loading property list…</p>;
  return <PlistView {...query.data} filename={source.name} requireArchive={archive} />;
}
