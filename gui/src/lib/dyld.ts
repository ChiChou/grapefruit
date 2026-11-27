import { useMemo } from "react";
import { useFruityQuery } from "@/lib/queries";

export function useCache() {
  const query = useFruityQuery(["dyld-cache"], (api) => api.dyld.capture(), { retry: false });
  const modules = useFruityQuery(["modules"], (api) => api.symbol.modules(), { enabled: !!query.data, retry: false });
  const images = useMemo(() => {
    const loaded = new Map(modules.data?.map((module) => [module.path, module]));
    return (query.data?.images ?? []).map((image) => ({
      path: image.path,
      loaded: modules.data ? loaded.has(image.path) : undefined,
      address: loaded.get(image.path)?.base ?? image.address,
      size: loaded.get(image.path)?.size ?? image.size,
    }));
  }, [query.data, modules.data]);
  return { query, modules, images };
}
