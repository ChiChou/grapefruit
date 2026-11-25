import { useState, useMemo } from "react";
import { useParams, Link } from "react-router";
import { useTranslation } from "react-i18next";
import { AlertCircleIcon, ArrowUpDown, XCircle } from "lucide-react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { Skeleton } from "@/components/ui/skeleton";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

interface Process {
  name: string;
  pid: number;
  path?: string;
  user?: string;
  ppid?: number;
  started?: string;
}

import { useDevice } from "./DeviceLayout";

type SortField = "pid" | "name" | "user" | "path";
type SortDirection = "asc" | "desc";

interface SortState {
  field: SortField;
  direction: SortDirection;
}

export function ProcessesView() {
  const { udid } = useParams();
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const { searchQuery, platform, loading: infoLoading, error: infoError } = useDevice();
  const [sort, setSort] = useState<SortState>({ field: "pid", direction: "asc" });

  const killProcessMutation = useMutation({
    mutationFn: async (pid: number) => {
      const res = await fetch(`/api/device/${udid}/kill/${pid}`, { method: "POST" });
      if (!res.ok) throw new Error("Failed to kill process");
      return pid;
    },
    onSuccess: (pid) => {
      toast.success(t("process_killed", { pid }));
      queryClient.invalidateQueries({ queryKey: ["processes", udid] });
    },
    onError: () => {
      toast.error(t("failed_to_kill_process"));
    },
  });

  const handleKillProcess = (pid: number, e: React.MouseEvent) => {
    e.preventDefault();
    e.stopPropagation();
    killProcessMutation.mutate(pid);
  };

  const {
    data: processes = [],
    isLoading: processesLoading,
    error: processesError,
  } = useQuery<Process[], Error>({
    queryKey: ["processes", udid],
    queryFn: async ({ signal }) => {
      const res = await fetch(`/api/device/${udid}/processes`, { signal });
      if (!res.ok) throw new Error(t("failed_to_fetch_processes"));
      return res.json();
    },
    enabled: !!udid,
    refetchInterval: 5000,
  });

  const loading = infoLoading || processesLoading;
  const error = infoError || processesError;

  const handleSort = (field: SortField) => {
    setSort((prev) => ({
      field,
      direction: prev.field === field && prev.direction === "asc" ? "desc" : "asc",
    }));
  };

  const filteredAndSortedProcesses = useMemo(() => {
    const query = searchQuery.toLowerCase();
    const filtered = processes.filter((p) =>
      p.name.toLowerCase().includes(query) ||
      p.pid.toString().includes(query) ||
      p.path?.toLowerCase().includes(query) ||
      p.user?.toLowerCase().includes(query)
    );

    const sortAccessors: Record<SortField, (p: Process) => string | number> = {
      pid: (p) => p.pid,
      name: (p) => p.name.toLowerCase(),
      user: (p) => (p.user ?? "").toLowerCase(),
      path: (p) => (p.path ?? "").toLowerCase(),
    };
    const accessor = sortAccessors[sort.field];
    const dir = sort.direction === "asc" ? 1 : -1;

    return [...filtered].sort((a, b) => {
      const aVal = accessor(a), bVal = accessor(b);
      return aVal < bVal ? -dir : aVal > bVal ? dir : 0;
    });
  }, [processes, searchQuery, sort]);

  const SortableHead = ({ field, children }: { field: SortField; children: React.ReactNode }) => (
    <TableHead
      aria-sort={
        sort.field !== field ? "none" : sort.direction === "asc" ? "ascending" : "descending"
      }
      className="select-none p-0"
    >
      <button
        type="button"
        onClick={() => handleSort(field)}
        disabled={loading}
        className="flex h-10 w-full items-center gap-1 px-2 text-left outline-none hover:bg-muted/50 focus-visible:ring-2 focus-visible:ring-ring/50"
      >
        {children}
        <ArrowUpDown className={`h-3 w-3 ${sort.field === field ? "text-amber-500" : "text-muted-foreground"}`} />
      </button>
    </TableHead>
  );

  if (error) {
    return (
      <div className="p-6 flex items-center justify-center h-full">
        <Alert variant="destructive" className="max-w-md w-full">
          <AlertCircleIcon />
          <AlertTitle>{t("error")}</AlertTitle>
          <AlertDescription>
            <p>{error.message}</p>
          </AlertDescription>
        </Alert>
      </div>
    );
  }

  return (
    <div className="p-6">
      {!loading && filteredAndSortedProcesses.length === 0 ? (
        <p className="text-center text-muted-foreground">
          {searchQuery ? t("no_processes_matching_search") : t("no_processes_found")}
        </p>
      ) : (
        <Table className="table-fixed" aria-label={t("processes")} aria-busy={loading}>
          <colgroup><col className="w-24" /><col className="w-1/4" /><col className="w-28" /><col /><col className="w-12" /></colgroup>
          <TableHeader>
            <TableRow className="border-border hover:bg-transparent">
              <SortableHead field="pid">PID</SortableHead>
              <SortableHead field="name">{t("name")}</SortableHead>
              <SortableHead field="user">{t("user")}</SortableHead>
              <SortableHead field="path">{t("path")}</SortableHead>
              <TableHead className="w-12"></TableHead>
            </TableRow>
          </TableHeader>
          <TableBody className="[&_tr]:border-border/40">
            {loading ? Array.from({ length: 12 }, (_, index) => <TableRow key={index} aria-hidden="true" className="h-10 pointer-events-none">
              <TableCell><Skeleton className="h-3 w-10" /></TableCell>
              <TableCell><Skeleton className={`h-3 max-w-full ${index % 2 ? "w-24" : "w-36"}`} /></TableCell>
              <TableCell><Skeleton className="h-3 w-14" /></TableCell>
              <TableCell><Skeleton className={`h-3 max-w-full ${index % 2 ? "w-3/4" : "w-1/2"}`} /></TableCell>
              <TableCell><Skeleton className="size-4 rounded-full" /></TableCell>
            </TableRow>) : filteredAndSortedProcesses.map((process) => (
              <TableRow key={process.pid} className="h-10">
                <TableCell>
                  <Link
                    to={`/workspace/${platform}/${udid}/daemon/${process.pid}?name=${encodeURIComponent(process.name)}`}
                    className="text-amber-600 dark:text-amber-400 hover:underline"
                  >
                    {process.pid}
                  </Link>
                </TableCell>
                <TableCell>
                  <Link
                    to={`/workspace/${platform}/${udid}/daemon/${process.pid}?name=${encodeURIComponent(process.name)}`}
                    className="block truncate"
                    title={process.name}
                  >
                    {process.name}
                  </Link>
                </TableCell>
                <TableCell className="truncate text-muted-foreground" title={process.user}>
                  {process.user ?? "-"}
                </TableCell>
                <TableCell
                  className="text-muted-foreground text-xs font-mono truncate"
                  title={process.path}
                >
                  {process.path ?? "-"}
                </TableCell>
                <TableCell>
                  <DropdownMenu>
                    <DropdownMenuTrigger
                      render={
                        <button
                          type="button"
                          onClick={(e) => e.stopPropagation()}
                          className="p-1 rounded hover:bg-red-100 dark:hover:bg-red-900/30 text-muted-foreground hover:text-red-500 transition-colors"
                          title={t("kill_process")}
                        />
                      }
                    >
                      <XCircle className="w-4 h-4" />
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                      <DropdownMenuItem
                        onClick={(e) => handleKillProcess(process.pid, e)}
                        className="text-destructive focus:text-destructive"
                      >
                        {t("kill_process")}
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </div>
  );
}
