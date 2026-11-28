import { LoadingRows } from "@/components/shared/Loading";
import { useState } from "react";
import { usePlatformQuery } from "@/lib/queries";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Issues, SnapshotActions } from "./RuntimeInspector";

export function Il2CppLive({
  assemblyName,
  fullName,
  mode,
  active,
}: {
  assemblyName: string;
  fullName: string;
  mode: "values" | "instances";
  active: boolean;
}) {
  const [search, setSearch] = useState("");
  const values = usePlatformQuery(
    ["il2cpp", "statics", assemblyName, fullName],
    (api) => api.il2cpp.statics(assemblyName, fullName),
    { enabled: active && mode === "values" },
  );
  const instances = usePlatformQuery(
    ["il2cpp", "instances", assemblyName, fullName],
    (api) => api.il2cpp.instances(assemblyName, fullName),
    { enabled: false },
  );
  const query = mode === "values" ? values : instances;
  const matches = (text: string) =>
    text.toLowerCase().includes(search.toLowerCase());
  return (
    <div className="flex h-full flex-col">
      <SnapshotActions
        label={mode === "instances" ? "Capture heap" : "Read values"}
        name={`${fullName}-${mode}`}
        value={query.data}
        busy={query.isFetching}
        refresh={() => query.refetch()}
      >
        <Input
          data-search
          aria-label="Filter snapshot"
          placeholder="Filter"
          className="h-7 max-w-sm"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
        />
      </SnapshotActions>
      <Issues error={query.error} />
      <div className="min-h-0 flex-1 overflow-auto">
        {query.isLoading && <LoadingRows />}
        {mode === "values" ? (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Field</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Value</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {values.data
                ?.filter((field) =>
                  matches(`${field.name} ${field.type} ${field.value}`),
                )
                .map((field) => (
                  <TableRow key={field.name}>
                    <TableCell className="font-mono text-xs">
                      {field.name}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {field.type}
                    </TableCell>
                    <TableCell className="font-mono text-xs whitespace-normal break-all">
                      {field.error ?? field.value}
                    </TableCell>
                  </TableRow>
                ))}
            </TableBody>
          </Table>
        ) : (
          <>
            <p className="border-b px-3 py-2 text-xs text-muted-foreground">
              {instances.data
                ? `${instances.data.total} instances / ${instances.data.objects.length} shown / ${new Date(instances.data.capturedAt).toLocaleTimeString()}`
                : "Heap snapshot"}
            </p>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Address at capture</TableHead>
                  <TableHead>Class</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {instances.data?.objects
                  .filter((object) =>
                    matches(`${object.address} ${object.className}`),
                  )
                  .map((object) => (
                    <TableRow key={object.address}>
                      <TableCell className="font-mono text-xs">
                        {object.address}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {object.className}
                      </TableCell>
                    </TableRow>
                  ))}
              </TableBody>
            </Table>
          </>
        )}
        {query.data &&
          (mode === "values"
            ? !values.data?.length
            : !instances.data?.total) && (
            <p className="p-3 text-xs text-muted-foreground">No results</p>
          )}
      </div>
    </div>
  );
}
