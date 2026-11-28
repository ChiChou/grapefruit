import { useColumnSizing } from "@/lib/use-column-sizing";
import { canLeave } from "@/lib/close-document";
import { DataEditor } from "@/components/shared/DataEditor";
import { useList } from "@/lib/use-list";
import { Fragment, useRef, useState, useMemo } from "react";
import { useTranslation } from "react-i18next";
import {
  ChevronRight,
  RefreshCw,
  Trash2,
  Search,
  Edit2,
  Check,
  X,
  CalendarIcon,
  Clock,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { Calendar } from "@/components/ui/calendar";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Label } from "@/components/ui/label";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useFruityQuery, useFruityMutation, useQueryClient } from "@/lib/queries";
import {
  useReactTable,
  getCoreRowModel,
  flexRender,
  type ColumnDef,
  type ColumnResizeMode,
} from "@tanstack/react-table";

import type { UserDefaultsEntry } from "@agent/fruity/modules/userdefaults";

interface UserDefaultsItem extends UserDefaultsEntry {
  key: string;
}

function ValueEditor({ item, close }: { item: UserDefaultsItem; close(): void }) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const [value, setValue] = useState(item.readable);
  const [expected] = useState({ type: item.type, readable: item.readable });
  const [error, setError] = useState("");
  const mutation = useFruityMutation((api, text: string) => api.userdefaults.update(item.key, text, expected));
  async function save() {
    if (mutation.isPending) return;
    try {
      await mutation.mutateAsync(value);
      await client.invalidateQueries({ queryKey: ["fruity", "userdefaults"] });
      close();
    } catch (reason) { setError(reason instanceof Error ? reason.message : String(reason)); }
  }
  return <div className="space-y-1"><div className="flex items-center gap-2">
    <Input autoFocus aria-label={`${t("value")} / ${item.key}`} value={value}
      disabled={mutation.isPending} onFocus={(event) => event.target.select()}
      onChange={(event) => { setValue(event.target.value); setError(""); }}
      onKeyDown={(event) => {
        if (event.nativeEvent.isComposing || mutation.isPending) return;
        if (event.key === "Enter") { event.preventDefault(); void save(); }
        if (event.key === "Escape") { event.preventDefault(); close(); }
      }} className="h-7 font-mono text-xs" />
    <Button size="icon-sm" variant="ghost" aria-label={t("save")} disabled={mutation.isPending} onClick={() => void save()}><Check className="size-3.5" /></Button>
    <Button size="icon-sm" variant="ghost" aria-label={t("cancel")} disabled={mutation.isPending} onClick={close}><X className="size-3.5" /></Button>
  </div>{error && <p role="alert" className="text-xs text-destructive">{error}</p>}</div>;
}

export function FruityUserDefaultsTab() {
  const { t } = useTranslation();
  const list = useRef<HTMLDivElement>(null);
  const keys = useList(list, { selector: "tbody > tr[data-item]" });
  const queryClient = useQueryClient();
  const [searchQuery, setSearchQuery] = useState("");
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [editingKey, setEditingKey] = useState<string | null>(null);
  const [datePickerKey, setDatePickerKey] = useState<string | null>(null);
  const [datePickerValue, setDatePickerValue] = useState<Date | undefined>(
    undefined,
  );
  const [timeHours, setTimeHours] = useState<string>("00");
  const [timeMinutes, setTimeMinutes] = useState<string>("00");
  const [timeSeconds, setTimeSeconds] = useState<string>("00");
  const [columnSizing, setColumnSizing] = useColumnSizing("user-defaults");

  const {
    data: defaults,
    isLoading,
    refetch,
  } = useFruityQuery(["userdefaults"], (api) => api.userdefaults.enumerate());

  const removeMutation = useFruityMutation(
    (api, { key }: { key: string }) => api.userdefaults.remove(key),
    {
      onSuccess: () => {
        queryClient.invalidateQueries({ queryKey: ["fruity", "userdefaults"] });
      },
    },
  );

  const updateMutation = useFruityMutation(
    (api, { key, value, expected }: { key: string; value: string | number; expected?: Pick<UserDefaultsEntry, "type" | "readable"> }) =>
      api.userdefaults.update(key, value, expected),
    {
      onSuccess: () => {
        queryClient.invalidateQueries({ queryKey: ["fruity", "userdefaults"] });
        setEditingKey(null);
      },
    },
  );

  const patchMutation = useFruityMutation((api, { key, size, patches }: { key: string; size: number; patches: import("@/lib/hex-edit").Patch[] }) => api.userdefaults.patch(key, size, patches));

  const items: UserDefaultsItem[] = useMemo(() => {
    if (!defaults) return [];
    return Object.entries(defaults).map(([key, entry]) => ({
      key,
      ...entry,
    }));
  }, [defaults]);

  const filteredItems = useMemo(() => {
    if (!searchQuery) return items;
    const query = searchQuery.toLowerCase();
    return items.filter(
      (item) =>
        item.key.toLowerCase().includes(query) ||
        item.readable.toLowerCase().includes(query),
    );
  }, [items, searchQuery]);

  const handleDelete = async (key: string) => {
    if (canLeave(list.current)) await removeMutation.mutateAsync({ key });
  };

  const startEdit = (item: UserDefaultsItem) => {
    if (item.type === "string" || item.type === "number") {
      setEditingKey(item.key);
    }
  };

  const startDateEdit = (item: UserDefaultsItem) => {
    const date = new Date(item.readable);
    setDatePickerKey(item.key);
    setDatePickerValue(date);
    setTimeHours(date.getHours().toString().padStart(2, "0"));
    setTimeMinutes(date.getMinutes().toString().padStart(2, "0"));
    setTimeSeconds(date.getSeconds().toString().padStart(2, "0"));
  };

  const handleDateSelect = (date: Date | undefined) => {
    if (!date) return;
    const newDate = new Date(date);
    newDate.setHours(parseInt(timeHours) || 0);
    newDate.setMinutes(parseInt(timeMinutes) || 0);
    newDate.setSeconds(parseInt(timeSeconds) || 0);
    setDatePickerValue(newDate);
  };

  const saveDateTimeEdit = async () => {
    if (!datePickerValue || !datePickerKey) return;
    const finalDate = new Date(datePickerValue);
    finalDate.setHours(parseInt(timeHours) || 0);
    finalDate.setMinutes(parseInt(timeMinutes) || 0);
    finalDate.setSeconds(parseInt(timeSeconds) || 0);
    const timestamp = finalDate.getTime() / 1000;
    await updateMutation.mutateAsync({ key: datePickerKey, value: timestamp });
    setDatePickerKey(null);
    setDatePickerValue(undefined);
  };

  const closeDatePicker = () => {
    setDatePickerKey(null);
    setDatePickerValue(undefined);
  };

  const columns: ColumnDef<UserDefaultsItem>[] = [
      {
        accessorKey: "type",
        header: () => t("type"),
        size: 80,
        minSize: 60,
        cell: ({ row }) => (
          <span
            className="font-mono text-[11px] text-muted-foreground"
          >
            {row.original.type}
          </span>
        ),
      },
      {
        accessorKey: "key",
        header: () => t("key"),
        size: 300,
        minSize: 150,
        cell: ({ row }) => (
          <span
            className="block truncate font-mono text-xs"
            title={row.original.key}
          >
            {row.original.key}
          </span>
        ),
      },
      {
        accessorKey: "readable",
        header: () => t("value"),
        size: 400,
        minSize: 200,
        cell: ({ row }) => {
          const item = row.original;
          if (item.type === "data" && item.raw !== undefined) return <button type="button" aria-label={`${t("bytes")} / ${item.key}`} aria-expanded={expanded.has(item.key)} onClick={() => { if (!canLeave(list.current)) return; setExpanded((old) => { const next = new Set(old); if (!next.delete(item.key)) next.add(item.key); return next; }); }} className="inline-flex items-center gap-1.5 font-mono text-xs hover:underline"><ChevronRight className={`size-3.5 ${expanded.has(item.key) ? "rotate-90" : ""}`} />{Math.max(0, Math.floor(item.raw.length * 3 / 4) - (item.raw.match(/=+$/)?.[0].length ?? 0))} B</button>;
          if (editingKey === item.key) return <ValueEditor item={item} close={() => setEditingKey(null)} />;
          return (
            <pre
              className="font-mono text-xs whitespace-pre-wrap break-all max-h-32 overflow-auto"
              onDoubleClick={() => startEdit(item)}
              title={item.type === "string" || item.type === "number" ? `${t("edit")} / ${item.readable}` : item.readable}
            >
              {item.readable}
            </pre>
          );
        },
      },
      {
        id: "actions",
        header: () => t("actions"),
        size: 96,
        minSize: 60,
        enableResizing: false,
        cell: ({ row }) => {
          const item = row.original;
          return (
            <div className="pointer-events-none flex justify-end gap-1 opacity-0 group-hover/defaults:pointer-events-auto group-hover/defaults:opacity-100 group-focus-within/defaults:pointer-events-auto group-focus-within/defaults:opacity-100 [@media(hover:none)]:pointer-events-auto [@media(hover:none)]:opacity-100">
              {(item.type === "string" || item.type === "number") && editingKey !== item.key && (
                <Button
                  variant="ghost"
                  size="icon"
                  className="h-7 w-7"
                  onClick={() => startEdit(item)}
                  title={t("edit")}
                >
                  <Edit2 className="h-4 w-4" />
                </Button>
              )}
              {item.type === "date" && (
                <Popover
                  open={datePickerKey === item.key}
                  onOpenChange={(open) => {
                    if (!open) {
                      closeDatePicker();
                    }
                  }}
                >
                  <PopoverTrigger
                    render={
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7"
                        onClick={() => startDateEdit(item)}
                        title={t("edit")}
                      />
                    }
                  >
                    <CalendarIcon className="h-4 w-4" />
                  </PopoverTrigger>
                  <PopoverContent className="w-auto p-3" align="end">
                    <Calendar
                      mode="single"
                      selected={datePickerValue}
                      onSelect={handleDateSelect}
                      defaultMonth={datePickerValue}
                    />
                    <div className="border-t pt-3 mt-3">
                      <div className="flex items-center gap-2">
                        <Clock className="h-4 w-4 text-muted-foreground" />
                        <Label className="text-sm">{t("time")}</Label>
                      </div>
                      <div className="flex items-center gap-1 mt-2">
                        <Input
                          type="number"
                          min="0"
                          max="23"
                          value={timeHours}
                          onChange={(e) =>
                            setTimeHours(
                              e.target.value.padStart(2, "0").slice(-2),
                            )
                          }
                          className="w-14 h-8 text-center font-mono"
                          placeholder="HH"
                        />
                        <span className="text-lg">:</span>
                        <Input
                          type="number"
                          min="0"
                          max="59"
                          value={timeMinutes}
                          onChange={(e) =>
                            setTimeMinutes(
                              e.target.value.padStart(2, "0").slice(-2),
                            )
                          }
                          className="w-14 h-8 text-center font-mono"
                          placeholder="MM"
                        />
                        <span className="text-lg">:</span>
                        <Input
                          type="number"
                          min="0"
                          max="59"
                          value={timeSeconds}
                          onChange={(e) =>
                            setTimeSeconds(
                              e.target.value.padStart(2, "0").slice(-2),
                            )
                          }
                          className="w-14 h-8 text-center font-mono"
                          placeholder="SS"
                        />
                      </div>
                    </div>
                    <div className="flex justify-end gap-2 mt-3 pt-3 border-t">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={closeDatePicker}
                      >
                        {t("cancel")}
                      </Button>
                      <Button
                        size="sm"
                        onClick={saveDateTimeEdit}
                        disabled={updateMutation.isPending}
                      >
                        {t("save")}
                      </Button>
                    </div>
                  </PopoverContent>
                </Popover>
              )}
              <DropdownMenu>
                <DropdownMenuTrigger
                  render={
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-7 w-7 text-destructive hover:text-destructive"
                      title={t("remove")}
                    />
                  }
                >
                  <Trash2 className="h-4 w-4" />
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuItem
                    onClick={() => handleDelete(item.key)}
                    className="text-destructive focus:text-destructive"
                  >
                    {t("remove")}
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
          );
        },
      },
  ];

  const table = useReactTable({
    data: filteredItems,
    columns,
    state: { columnSizing },
    onColumnSizingChange: setColumnSizing,
    getCoreRowModel: getCoreRowModel(),
    columnResizeMode: "onChange" as ColumnResizeMode,
    enableColumnResizing: true,
  });

  return (
    <div ref={list} {...keys} className="flex flex-col h-full">
      <div className="flex min-h-9 items-center gap-2 px-3 py-1 border-b">
        <Button variant="ghost"
          size="sm"
          data-action="refresh" onClick={() => { if (canLeave(list.current)) void refetch(); }}
          disabled={isLoading}
        >
          <RefreshCw className="w-4 h-4 " />
          {t("reload")}
        </Button>
        <div className="flex-1 max-w-sm ml-auto">
          <div className="relative">
            <Search className="absolute left-2 top-1/2 transform -translate-y-1/2 w-4 h-4 text-muted-foreground" />
            <Input
              data-search
              placeholder={t("search")}
              value={searchQuery}
              onChange={(e) => { if (canLeave(list.current)) setSearchQuery(e.target.value); }}
              className="pl-8 h-8"
            />
          </div>
        </div>
        <span className="text-sm text-muted-foreground">
          {filteredItems.length} / {items.length}
        </span>
      </div>
      <div className="flex-1 overflow-auto">
        {isLoading ? (
          <div className="flex items-center justify-center h-full gap-2 text-muted-foreground">
            <Spinner className="w-5 h-5" />
            <span>{t("loading")}...</span>
          </div>
        ) : filteredItems.length === 0 ? (
          <div className="flex items-center justify-center h-full text-muted-foreground">
            {searchQuery ? "No matching entries" : "No UserDefaults entries"}
          </div>
        ) : (
          <table
            className="w-full text-sm border-collapse"
            style={{ width: table.getCenterTotalSize() }}
          >
            <thead className="sticky top-0 bg-background z-10">
              {table.getHeaderGroups().map((headerGroup) => (
                <tr key={headerGroup.id} className="border-b">
                  {headerGroup.headers.map((header) => (
                    <th
                      key={header.id}
                      className="relative text-left text-xs text-muted-foreground font-medium p-2 select-none"
                      style={{ width: header.getSize() }}
                    >
                      {header.isPlaceholder
                        ? null
                        : flexRender(
                            header.column.columnDef.header,
                            header.getContext(),
                          )}
                      {header.column.getCanResize() && (
                        <div
                          onMouseDown={header.getResizeHandler()}
                          onTouchStart={header.getResizeHandler()}
                          className={`absolute right-0 top-0 h-full w-1 cursor-col-resize select-none touch-none hover:bg-amber-500/50 ${
                            header.column.getIsResizing() ? "bg-amber-500" : ""
                          }`}
                        />
                      )}
                    </th>
                  ))}
                </tr>
              ))}
            </thead>
            <tbody>
              {table.getRowModel().rows.map((row) => (
                <Fragment key={row.original.key}><tr
                  key={row.original.key} data-item
                  onKeyDown={(event) => { if (event.key === "F2") { event.preventDefault(); startEdit(row.original); } }}
                  className="group/defaults tree-row border-b border-border/50 hover:bg-muted/50"
                >
                  {row.getVisibleCells().map((cell) => (
                    <td
                      key={cell.id}
                      className="p-2 text-xs"
                      style={{
                        width: cell.column.getSize(),
                        maxWidth: cell.column.getSize(),
                      }}
                    >
                      {flexRender(
                        cell.column.columnDef.cell,
                        cell.getContext(),
                      )}
                    </td>
                  ))}
                </tr>
                {expanded.has(row.original.key) && row.original.raw !== undefined && <tr><td colSpan={columns.length} className="p-2">
                  <DataEditor raw={row.original.raw} onCommit={async (patches) => {
                    await patchMutation.mutateAsync({ key: row.original.key, size: atob(row.original.raw!).length, patches });
                    await queryClient.invalidateQueries({ queryKey: ["fruity", "userdefaults"] });
                  }} />
                </td></tr>}
                </Fragment>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
