import { LoadingRows } from "@/components/shared/Loading";
import type { ViewProps } from "@/lib/workspace";
import { FlutterEngines, Issues, SnapshotActions } from "@/components/shared/RuntimeInspector";
import { usePlatformQuery } from "@/lib/queries";

export function FlutterTab({ params }: ViewProps<{ engine?: string }>) {
  const query = usePlatformQuery(["flutterInspect"], (api) => api.flutter.inspect());
  return <div className="flex h-full min-h-0 flex-col">
    <SnapshotActions name="flutter" value={query.data} busy={query.isFetching} refresh={() => query.refetch()} />
    <Issues error={query.error} issues={query.data?.issues} />
    <div className="min-h-0 flex-1">{query.isPending ? <LoadingRows /> : <FlutterEngines data={query.data} initial={params.engine} />}</div>
  </div>;
}
