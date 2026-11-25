import { URLSchemes } from "@/components/shared/URLSchemes";
import { useFruityQuery } from "@/lib/queries";

export function FruityURLSchemesPanel() {
  const { data = [], isLoading, error } = useFruityQuery(["urlSchemes"], (api) => api.info.urls());
  return <URLSchemes
    entries={data.flatMap((entry, index) => (entry.schemes ?? []).map((scheme) => ({
      id: `${index}:${scheme}`, scheme, name: entry.name ?? "", url: `${scheme}://`,
      role: entry.role, fields: [],
    })))}
    loading={isLoading} error={error}
  />;
}
