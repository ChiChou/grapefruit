import type { ViewProps } from "@/lib/workspace";
import { LoadingRows } from "@/components/shared/Loading";

import { PlistView, type PlistValue } from "@/components/shared/UnifiedPlistViewer";
import { useFruityQuery } from "@/lib/queries";

export interface EntitlementsTabParams {
  path?: string;
}

export function FruityEntitlementsTab({
  params,
}: ViewProps<EntitlementsTabParams>) {

  const { data, isPending, error } = useFruityQuery(
    ["entitlements", params?.path ?? ""],
    (api) => api.entitlements.plist(params?.path)
  );

  if (isPending) return <LoadingRows rows={8} />;
  if (error) return <p role="alert" className="p-4 text-xs text-destructive">{error.message}</p>;

  return (
    <PlistView
      xml={data?.xml ?? ""}
      value={(data?.value as PlistValue) ?? null}
      filename="Entitlements.plist"
    />
  );
}
