import { useEffect } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import * as store from "@/lib/analysis/store";

export function useFiles() {
  const query = useQuery({ queryKey: ["files"], queryFn: store.list });
  useChanges();
  return query;
}

export function useChanges() {
  const client = useQueryClient();
  useEffect(() => store.subscribe(({ name, id }) => {
    if (name === "files" || name === "removed") {
      void client.invalidateQueries({ queryKey: ["files"] });
      if (id) void client.invalidateQueries({ queryKey: ["file", id] });
    }
    if (name === "removed" && id) {
      client.removeQueries({ predicate: (query) => query.queryKey.includes(id) });
      client.removeQueries({ predicate: (query) => query.queryKey[0] === "file-transfer" && (query.state.data as { id?: string } | undefined)?.id === id });
    }
    if (name === "state") void client.invalidateQueries({ queryKey: ["file-state", id] });
  }), [client]);
}

export function download(data: BlobPart, name: string) {
  const url = URL.createObjectURL(new Blob([data]));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
