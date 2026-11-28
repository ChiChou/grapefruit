import { useEffect, useMemo, useRef, useState } from "react";
import type { IDockviewPanelProps } from "dockview";
import { ChevronLeft, ChevronRight, Database, Download, Play, RefreshCw, Save, Undo2 } from "lucide-react";
import Editor from "@/components/shared/CodeEditor";
import type { editor } from "monaco-editor";
import { useMutation } from "@tanstack/react-query";
import { useReactTable, getCoreRowModel, flexRender, type ColumnDef } from "@tanstack/react-table";
import type { Cell, Edit, Result, Schema } from "@agent/common/sqlite";
import { Platform, useSession } from "@/context/SessionContext";
import { usePlatformQuery } from "@/lib/queries";
import { useColumnSizing } from "@/lib/use-column-sizing";
import { blob, display, csv, graph } from "@/lib/sqlite";
import { useTheme } from "@/components/providers/ThemeProvider";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Loading } from "@/components/shared/Loading";
import { ArchiveGraph } from "@/components/shared/ArchiveGraph";
import HexView from "@/components/shared/HexView";
import { ResizablePanelGroup, ResizablePanel, ResizableHandle } from "@/components/ui/resizable";
import type { Patch } from "@/lib/hex-edit";

export interface SQLiteEditorTabParams { path: string }
type Mode = "Data" | "Structure" | "Relationships" | "SQL";
const noObjects: Schema[] = [];
const empty: Result = { columns: [], types: [], rows: [], more: false, elapsed: 0 };
function read(key: string) { try { return localStorage.getItem(key); } catch { return null; } }
function save(key: string, value: string) { try { localStorage.setItem(key, value); } catch { /* Continue without persistence. */ } }
function CellPreview({ cell, original = false }: { cell: Cell; original?: boolean }) {
  return <pre className={`${original ? "max-h-24" : "max-h-64"} overflow-auto whitespace-pre-wrap break-all font-mono`}>{display(cell)}</pre>;
}
function preview(cell: Cell) {
  if (cell.kind !== "blob") return display(cell);
  const value = cell.value.slice(0, 24);
  return `X'${value}${value.length < cell.value.length || cell.truncated ? "…" : ""}'`;
}

export function SQLiteEditorTab({ params }: IDockviewPanelProps<SQLiteEditorTabParams>) {
  const session = useSession(), { theme } = useTheme();
  const sqlite = session.platform === Platform.Droid ? session.droid?.sqlite : session.fruity?.sqlite;
  const path = params.path, scope = `${session.device}:${session.identifier}:${path}`;
  const [mode, setMode] = useState<Mode>("Data");
  const [name, setName] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [sort, setSort] = useState<{ name?: string; desc?: boolean }>({});
  const [filter, setFilter] = useState({ column: "", text: "" });
  const [applied, setApplied] = useState(filter);
  const [drafts, setDrafts] = useState<Record<string, Cell>>({});
  const [originals, setOriginals] = useState<Record<number, Cell[]>>({});
  const [selected, setSelected] = useState<{ row: number; column: number } | null>(null);
  const [focused, setFocused] = useState<{ row: number; column: number } | null>(null);
  const [draft, setDraft] = useState<Cell | null>(null);
  const [inspectorWidth, setInspectorWidth] = useState(640);
  const [resize, setResize] = useState<{ x: number; width: number } | null>(null);
  const [sql, setSql] = useState(() => read(`sqlite:sql:${scope}`) ?? "SELECT name, type FROM sqlite_master ORDER BY name");
  const [history, setHistory] = useState<string[]>(() => { try { return JSON.parse(read(`sqlite:history:${scope}`) ?? "[]"); } catch { return []; } });
  const editorRef = useRef<editor.IStandaloneCodeEditor | null>(null);
  const schema = usePlatformQuery(["sqlite-schema", path], (api) => api.sqlite.schema(path));
  const objects = schema.data ?? noObjects, active = name || objects[0]?.name || "";
  const meta = objects.find((item) => item.name === active);
  const page = usePlatformQuery(["sqlite-page", path, active, String(offset), sort.name ?? "", String(sort.desc), applied.column, applied.text], (api) => api.sqlite.page(path, active, { offset, limit: 100, sort: sort.name, desc: sort.desc, column: applied.column, filter: applied.text }), { enabled: !!active && mode === "Data" });
  const query = useMutation({ mutationFn: (text: string) => sqlite!.execute(path, text), onSuccess: (_, text) => { const next = [text, ...history.filter((item) => item !== text)].slice(0, 20); setHistory(next); save(`sqlite:history:${scope}`, JSON.stringify(next)); void schema.refetch(); if (active) void page.refetch(); } });
  const commit = useMutation({ mutationFn: (edits: Edit[]) => sqlite!.commit(path, active, edits), onSuccess: () => { setDrafts({}); setDraft(null); setSelected(null); void page.refetch(); } });
  const dirty = Object.keys(drafts).length > 0 || !!draft;
  useEffect(() => { if (!dirty) return; const stop = (event: BeforeUnloadEvent) => { event.preventDefault(); }; window.addEventListener("beforeunload", stop); return () => window.removeEventListener("beforeunload", stop); }, [dirty]);
  const result = mode === "SQL" ? query.data ?? empty : page.data ?? empty;
  const pending = mode === "SQL" ? query.isPending : page.isFetching;
  const error = schema.error ?? (mode === "SQL" ? query.error : page.error) ?? commit.error;
  const model = useMemo(() => graph(objects), [objects]);
  const [sizing, setSizing] = useColumnSizing(`sqlite:${scope}:${mode === "SQL" ? "query" : active}`);
  const columns = useMemo<ColumnDef<Cell[]>[]>(() => result.columns.map((name, index) => ({ id: name, accessorFn: (row) => row[index], size: 180, minSize: 72, header: () => <span className="flex items-center gap-2"><span className="truncate">{name}</span><small className="truncate text-muted-foreground">{result.types[index]}</small></span>, cell: (info) => {
    const original = info.getValue<Cell>(), value = drafts[`${info.row.index}:${index}`] ?? original;
    return <span className={value.kind === "null" ? "italic text-muted-foreground" : ""} title={value.truncated ? "Value exceeds preview limit, or integer precision is unavailable in this SQL result" : undefined}>{preview(value)}</span>;
  } })), [result.columns, result.types, drafts]);
  const table = useReactTable({ data: result.rows, columns, getCoreRowModel: getCoreRowModel(), columnResizeMode: "onChange", state: { columnSizing: sizing }, onColumnSizingChange: setSizing });
  function reset() { setOriginals({}); setSelected(null); setFocused(null); setDraft(null); commit.reset(); }
  function choose(value: string) { if (dirty) return; setName(value); setOffset(0); setSort({}); setFilter({ column: "", text: "" }); setApplied({ column: "", text: "" }); reset(); if (mode === "SQL" || mode === "Relationships") setMode("Data"); }
  function run() { if (query.isPending || dirty) return; const selection = editorRef.current?.getSelection(); const selectedSql = selection ? editorRef.current?.getModel()?.getValueInRange(selection) : ""; const text = selectedSql?.trim() || sql.trim(); if (text) { reset(); query.mutate(text); } }
  const runRef = useRef(run); runRef.current = run;
  function exportRows() { const url = URL.createObjectURL(new Blob([csv(result.columns, result.rows)], { type: "text/csv" })); const link = document.createElement("a"); link.href = url; link.download = `${mode === "SQL" ? "query" : active}.csv`; link.click(); URL.revokeObjectURL(url); }
  function apply() {
    const edits = new Map<number, Edit>();
    for (const [key, value] of Object.entries(drafts)) { const [row, column] = key.split(":").map(Number); let edit = edits.get(row); if (!edit) { edit = { before: originals[row] ?? result.rows[row], changes: [] }; edits.set(row, edit); } edit.changes.push({ column: result.columns[column], value }); }
    commit.mutate([...edits.values()]);
  }
  function cellEditable(row: number, column: number) {
    return Boolean(mode === "Data" && page.data?.editable && !meta?.columns.find((col) => col.name === result.columns[column])?.hidden && result.rows[row]?.every((value, i) => !value.truncated && (!meta?.columns.find((col) => col.name === result.columns[i])?.pk || value.kind !== "null")));
  }
  function stageCell(row: number, column: number, value: Cell) {
    const original = result.rows[row][column], key = `${row}:${column}`;
    setOriginals((previous) => ({ ...previous, [row]: previous[row] ?? result.rows[row] }));
    setDrafts((previous) => {
      const next = { ...previous };
      if (value.kind === original.kind && value.value === original.value) delete next[key];
      else next[key] = value;
      return next;
    });
  }
  function navigateCells(event: React.KeyboardEvent<HTMLElement>) {
    const target = (event.target as HTMLElement).closest<HTMLElement>("[data-cell-row][data-cell-column]");
    if (!target) return;
    if (event.key === "Escape") {
      if (draft) setDraft(null);
      else setSelected(null);
      return;
    }
    if (!["ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
    const sourceRow = Number(target.dataset.cellRow), sourceColumn = Number(target.dataset.cellColumn);
    let row = sourceRow, column = sourceColumn;
    if (event.key === "ArrowUp") row--;
    if (event.key === "ArrowDown") row++;
    if (event.key === "ArrowLeft") column--;
    if (event.key === "ArrowRight") column++;
    if (event.key === "Home") { column = 0; if (event.ctrlKey || event.metaKey) row = 0; }
    if (event.key === "End") { column = result.columns.length - 1; if (event.ctrlKey || event.metaKey) row = result.rows.length - 1; }
    row = Math.max(0, Math.min(result.rows.length - 1, row));
    column = Math.max(0, Math.min(result.columns.length - 1, column));
    if (row === sourceRow && column === sourceColumn) return;
    event.preventDefault();
    const cell = drafts[`${row}:${column}`] ?? result.rows[row]?.[column];
    setSelected(cell ? { row, column } : null);
    setFocused({ row, column });
    requestAnimationFrame(() => document.querySelector<HTMLElement>(`[data-cell-row="${row}"][data-cell-column="${column}"]`)?.focus());
  }
  const current = selected && result.rows[selected.row]?.[selected.column];
  const editable = !!selected && cellEditable(selected.row, selected.column);
  const shown = current && selected ? drafts[`${selected.row}:${selected.column}`] ?? current : null;
  const bytes = shown?.kind === "blob" ? blob(shown) : null;
  const blobCommit = bytes && selected && shown && editable && !shown.truncated ? async (patches: Patch[]) => {
    const next = bytes.slice();
    for (const patch of patches) next.set(patch.after, patch.offset);
    stageCell(selected.row, selected.column, { kind: "blob", value: Array.from(next, (byte) => byte.toString(16).padStart(2, "0")).join("") });
  } : undefined;
  return <div className="h-full min-h-0" data-unsaved={dirty ? "true" : undefined}>
    <ResizablePanelGroup orientation="horizontal" autoSaveId="sqlite-workbench">
      <ResizablePanel defaultSize="20%" minSize="150px" maxSize="35%"><div className="flex h-full flex-col border-r">
        <div className="flex h-10 shrink-0 items-center gap-1 border-b px-2"><Input aria-label="Find table" placeholder="Tables and views" className="h-7 text-xs" value={search} onChange={(event) => setSearch(event.target.value)} /><span className="shrink-0 text-xs text-muted-foreground">{objects.length}</span><Button size="icon-xs" variant="ghost" aria-label="Refresh schema" disabled={dirty || schema.isFetching} onClick={() => void schema.refetch()}><RefreshCw /></Button></div>
        <div className="min-h-0 flex-1 overflow-auto" role="listbox" aria-label="Database objects" onKeyDown={(event) => { if (!["ArrowUp", "ArrowDown", "Home", "End"].includes(event.key) || dirty) return; event.preventDefault(); const list = objects.filter((item) => item.name.toLowerCase().includes(search.toLowerCase())); const i = list.findIndex((item) => item.name === active); const next = event.key === "Home" ? 0 : event.key === "End" ? list.length - 1 : Math.max(0, Math.min(list.length - 1, i + (event.key === "ArrowDown" ? 1 : -1))); if (list[next]) { choose(list[next].name); event.currentTarget.querySelectorAll<HTMLButtonElement>("[role=option]")[next]?.focus(); } }}>
          {schema.isPending ? <Loading /> : objects.filter((item) => item.name.toLowerCase().includes(search.toLowerCase())).map((item) => <button role="option" aria-selected={active === item.name} tabIndex={active === item.name ? 0 : -1} disabled={dirty} key={item.name} title={item.name} onClick={() => choose(item.name)} className={`flex w-full items-center gap-2 px-3 py-2 text-left text-xs hover:bg-muted ${active === item.name ? "bg-muted text-foreground" : "text-muted-foreground"}`}><Database className="size-3.5 shrink-0" /><span className="truncate">{item.name}</span>{item.kind === "view" && <small className="ml-auto">view</small>}</button>)}
        </div>
      </div></ResizablePanel><ResizableHandle />
      <ResizablePanel minSize="40%"><div className="@container flex h-full min-h-0 flex-col">
        <div className="flex h-10 shrink-0 items-stretch border-b" role="tablist" aria-label="Database view">{(["Data", "Structure", "Relationships", "SQL"] as Mode[]).map((item) => <button role="tab" aria-selected={mode === item} disabled={dirty} key={item} className={`px-4 text-xs border-b-2 ${mode === item ? "border-primary text-foreground" : "border-transparent text-muted-foreground"}`} onClick={() => { setMode(item); reset(); }}>{item}</button>)}<span className="ml-auto min-w-0 truncate self-center px-3 text-xs text-muted-foreground">{mode !== "SQL" && active}</span>{mode === "Relationships" && <Button className="mr-2 self-center" size="xs" variant="ghost" onClick={() => setMode("Structure")}>Inspect table</Button>}</div>
        {error && <p role="alert" className="max-h-24 shrink-0 overflow-auto border-b p-2 text-xs text-destructive">{error.message}</p>}
        {mode === "Structure" && meta && <Structure item={meta} choose={choose} />}
        {mode === "Relationships" && <div className="relative min-h-0 flex-1">{objects.length ? <ArchiveGraph archive={model} selected={Math.max(0, objects.findIndex((item) => item.name === active))} select={(id) => setName(objects[id].name)} semantic /> : <p className="p-3 text-xs text-muted-foreground">No schema objects.</p>}</div>}
        {(mode === "Data" || mode === "SQL") && <>
          {mode === "SQL" && <div className="flex h-52 min-h-32 shrink-0 flex-col border-b"><div className="flex h-9 shrink-0 items-center gap-2 border-b px-2"><Button size="xs" variant="ghost" disabled={pending || !sql.trim()} onClick={run}><Play />Run selection / statement</Button><span className="text-xs text-muted-foreground">⌘/Ctrl Enter</span><select aria-label="Query history" className="ml-auto max-w-56 bg-transparent text-xs" value="" onChange={(event) => { setSql(event.target.value); save(`sqlite:sql:${scope}`, event.target.value); }}><option value="">History</option>{history.map((text, i) => <option key={i} value={text}>{text.slice(0, 80)}</option>)}</select></div><div className="min-h-0 flex-1"><Editor loading={<Loading />} height="100%" language="sql" value={sql} theme={theme === "dark" ? "vs-dark" : "light"} onChange={(text) => { setSql(text ?? ""); save(`sqlite:sql:${scope}`, text ?? ""); }} onMount={(instance, monaco) => { editorRef.current = instance; instance.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.Enter, () => runRef.current()); }} options={{ fontSize: 12, minimap: { enabled: false }, automaticLayout: true, scrollBeyondLastLine: false, padding: { top: 8, bottom: 8 }, ariaLabel: "SQL statement" }} /></div></div>}
          <div className="flex min-h-10 shrink-0 flex-wrap items-center gap-2 border-b px-2 py-1 text-xs">
            {mode === "Data" && <form className="flex min-w-0 items-center gap-1" onSubmit={(event) => { event.preventDefault(); if (dirty) return; setOffset(0); setApplied(filter); reset(); }}><select aria-label="Filter column" className="max-w-32 bg-transparent" disabled={dirty} value={filter.column} onChange={(event) => setFilter({ ...filter, column: event.target.value })}><option value="">Column</option>{result.columns.map((name) => <option key={name}>{name}</option>)}</select><Input aria-label="Filter rows" placeholder="Contains…" className="h-7 w-36 text-xs" disabled={dirty} value={filter.text} onChange={(event) => setFilter({ ...filter, text: event.target.value })} /><Button type="submit" variant="ghost" size="xs" disabled={dirty || !filter.column}>Filter</Button></form>}
            <span className="text-muted-foreground">{result.rows.length ? `${mode === "Data" ? `${offset + 1}–${offset + result.rows.length}` : result.rows.length} rows` : "0 rows"} / {result.elapsed} ms{result.more && " / more available"}</span>
            <div className="ml-auto flex items-center gap-1"><Button size="icon-xs" variant="ghost" title="Export loaded rows as CSV" aria-label="Export loaded rows" disabled={!result.rows.length || dirty} onClick={exportRows}><Download /></Button>{mode === "Data" && <><Button size="icon-xs" variant="ghost" aria-label="Reload data" disabled={pending || dirty} onClick={() => { reset(); void page.refetch(); }}><RefreshCw /></Button><Button size="icon-xs" variant="ghost" aria-label="Previous page" disabled={!offset || pending || dirty} onClick={() => { setOffset(Math.max(0, offset-100)); reset(); }}><ChevronLeft /></Button><Button size="icon-xs" variant="ghost" aria-label="Next page" disabled={!result.more || pending || dirty} onClick={() => { setOffset(offset + result.rows.length); reset(); }}><ChevronRight /></Button></>}</div>
          </div>
          <div className="flex min-h-0 flex-1 flex-col @[1000px]:flex-row"><div className="min-h-0 min-w-0 flex-1 overflow-auto" aria-busy={pending} onKeyDown={navigateCells}>
            {pending ? <Loading /> : result.columns.length ? <table className="table-fixed border-collapse text-xs" style={{ width: table.getTotalSize() }}><thead className="sticky top-0 z-10 bg-muted"><tr>{table.getHeaderGroups()[0].headers.map((header) => <th key={header.id} style={{ width: header.getSize() }} className="relative border-b px-3 py-2 text-left font-medium"><button className="w-full overflow-hidden text-left" disabled={mode !== "Data" || dirty} onClick={() => { setSort({ name: header.id, desc: sort.name === header.id && !sort.desc }); setOffset(0); reset(); }}>{flexRender(header.column.columnDef.header, header.getContext())}{sort.name === header.id && <span className="text-primary">{sort.desc ? " DESC" : " ASC"}</span>}</button><div role="separator" aria-label={`Resize ${header.id}`} aria-orientation="vertical" onMouseDown={header.getResizeHandler()} onTouchStart={header.getResizeHandler()} className="absolute right-0 top-0 h-full w-1 cursor-col-resize hover:bg-primary" /></th>)}</tr></thead><tbody>{table.getRowModel().rows.map((row) => <tr key={row.id}>{row.getVisibleCells().map((value, column) => {
              const key = `${row.index}:${column}`;
              const active = focused?.row === row.index && focused.column === column;
              const tabIndex = active || (!focused && row.index === 0 && column === 0) ? 0 : -1;
              const focus = () => setFocused({ row: row.index, column });
              return <td key={value.id} className={`overflow-hidden border-b border-border/50 p-0 font-mono ${drafts[key] ? "bg-amber-500/15" : active ? "bg-muted" : ""}`}>
                <button data-cell-row={row.index} data-cell-column={column} tabIndex={tabIndex} className="block w-full truncate px-3 py-2 text-left" onFocus={focus} onClick={() => { if (draft || commit.isPending) return; setSelected({ row: row.index, column }); }}>{flexRender(value.column.columnDef.cell, value.getContext())}</button>
              </td>;
            })}</tr>)}</tbody></table> : <p className="p-3 text-xs text-muted-foreground">{mode === "SQL" ? query.isSuccess ? "Statement completed without result columns." : "Run a statement to inspect results." : "Select a table or view."}</p>}
          </div>
          {current && selected && shown && <><div role="separator" aria-label="Resize cell inspector" aria-orientation="vertical" className="hidden w-1 shrink-0 cursor-col-resize touch-none bg-border hover:bg-primary @[1000px]:block" onDoubleClick={() => setInspectorWidth(640)} onPointerDown={(event) => { event.currentTarget.setPointerCapture(event.pointerId); setResize({ x: event.clientX, width: inspectorWidth }); }} onPointerMove={(event) => { if (resize) setInspectorWidth(Math.max(320, Math.min(window.innerWidth * 0.7, resize.width + resize.x - event.clientX))); }} onPointerUp={(event) => { event.currentTarget.releasePointerCapture(event.pointerId); setResize(null); }} /><aside aria-label="Cell inspector" style={{ "--inspector-width": `${inspectorWidth}px` } as React.CSSProperties} className="flex max-h-[45%] w-full shrink-0 flex-col overflow-hidden border-t text-xs @[1000px]:max-h-none @[1000px]:w-[var(--inspector-width)] @[1000px]:border-t-0"><div className="flex h-10 shrink-0 items-center justify-between gap-3 border-b px-3"><strong className="min-w-0 flex-1 truncate">{result.columns[selected.column]}</strong><span className="text-muted-foreground">{shown.kind}{bytes && ` / ${bytes.length} B`}{shown.truncated && " / preview only"}</span><Button variant="ghost" size="xs" disabled={!!draft || commit.isPending} onClick={() => setSelected(null)}>Close</Button></div>
            {bytes ? <div className="min-h-0 flex-1"><HexView data={bytes} stride={16} onCommit={blobCommit} /></div> : <div className="min-h-0 flex-1 overflow-auto p-3">{draft ? <><select aria-label="Cell type" className="mb-2 bg-transparent" value={draft.kind} onChange={(event) => setDraft({ kind: event.target.value as Cell["kind"], value: event.target.value === "null" ? "" : draft.value })}>{["text", "integer", "real", "blob", "null"].map((kind) => <option key={kind}>{kind}</option>)}</select><textarea aria-label="Cell value" className="h-36 w-full resize-y rounded border bg-transparent p-2 font-mono" disabled={draft.kind === "null" || commit.isPending} value={draft.value} onChange={(event) => setDraft({ ...draft, value: event.target.value })} /><div className="mt-2 flex gap-1"><Button size="xs" variant="secondary" onClick={() => { stageCell(selected.row, selected.column, draft); setDraft(null); }}>Stage cell</Button><Button size="xs" variant="ghost" onClick={() => setDraft(null)}>Cancel</Button></div></> : <><CellPreview cell={shown} />{drafts[`${selected.row}:${selected.column}`] && <div className="mt-3 border-t pt-2"><p className="text-muted-foreground">Original</p><CellPreview cell={current} original /></div>}<Button className="mt-3" size="xs" variant="secondary" disabled={!editable || commit.isPending} onClick={() => setDraft({ ...shown })}>Edit cell</Button>{!editable && <p className="mt-2 text-muted-foreground">Edits require a complete table row with a non-null primary key. Query results and generated columns are read-only.</p>}</>}</div>}
          </aside></>}
          </div>
          {Object.keys(drafts).length > 0 && <div className="flex h-10 shrink-0 items-center gap-2 border-t px-3 text-xs"><span>{Object.keys(drafts).length} staged cells</span><Button size="xs" variant="secondary" disabled={commit.isPending || !!draft} onClick={apply}><Save />{commit.isPending ? "Committing" : "Commit changes"}</Button><Button size="xs" variant="ghost" disabled={commit.isPending} onClick={() => { setDrafts({}); reset(); }}><Undo2 />Revert</Button></div>}
        </>}
      </div></ResizablePanel>
    </ResizablePanelGroup>
  </div>;
}
function Structure({ item, choose }: { item: Schema; choose(name: string): void }) {
  return <div className="min-h-0 flex-1 overflow-auto p-3 text-xs"><table className="w-full text-left"><thead className="text-muted-foreground"><tr>{["Column", "Type", "Key", "Null", "Default"].map((text) => <th key={text} className="border-b px-2 py-2 font-medium">{text}</th>)}</tr></thead><tbody>{item.columns.map((col) => <tr key={col.name}>{[col.name, col.type, col.pk ? `PK ${col.pk}` : col.hidden ? "Generated" : "", col.notNull ? "NOT NULL" : "", col.defaultValue ?? ""].map((text, i) => <td key={i} className="border-b border-border/50 px-2 py-2 font-mono">{text}</td>)}</tr>)}</tbody></table>
    {!!item.keys.length && <section className="mt-5"><h3 className="mb-2 font-medium">Foreign keys</h3>{item.keys.map((key, i) => <button key={i} className="block py-1 text-left font-mono hover:text-primary" onClick={() => choose(key.table)}>{key.from} / {key.table}.{key.to ?? "primary key"} <span className="text-muted-foreground">ON DELETE {key.onDelete}</span></button>)}</section>}
    {!!item.indexes.length && <section className="mt-5"><h3 className="mb-2 font-medium">Indexes</h3>{item.indexes.map((index) => <div key={index.name} className="mb-2"><p className="font-mono">{index.name}</p><pre className="whitespace-pre-wrap text-muted-foreground">{index.sql ?? "Automatic constraint index"}</pre></div>)}</section>}
    <h3 className="mb-2 mt-5 font-medium">Definition</h3><pre className="overflow-auto whitespace-pre-wrap rounded border bg-muted/30 p-3 font-mono">{item.sql}</pre>
  </div>;
}
