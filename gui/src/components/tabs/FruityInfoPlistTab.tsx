import { LoadingRows } from "@/components/shared/Loading";

import { PlistView, type PlistValue } from "@/components/shared/UnifiedPlistViewer";
import { useFruityQuery } from "@/lib/queries";

export function FruityInfoPlistTab() {

  const { data, isPending, error } = useFruityQuery(["infoPlist"], (api) =>
    api.info.plist()
  );

  if (isPending) return <LoadingRows rows={8} />;
  if (error) return <p role="alert" className="p-4 text-xs text-destructive">{error.message}</p>;

  return (
    <PlistView
      xml={data?.xml ?? ""}
      value={(data?.value as PlistValue) ?? null}
      filename="Info.plist"
    />
  );
}
