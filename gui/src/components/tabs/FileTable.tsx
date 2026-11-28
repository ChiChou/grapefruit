import { useSession } from "@/context/SessionContext";
import { FileActions } from "../files/FileActions";
import { useState, useRef, useEffect, useCallback, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import {
  Folder,
  File,
  Download,
  Pencil,
  Trash2,
  Check,
  X,
  Loader2,
  Upload,
  FolderPlus,
  RefreshCw,
  Ellipsis,
} from "lucide-react";
import { toast } from "sonner";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import type { MetaData } from "@agent/fruity/modules/fs";
import { FILE_DRAG, formatSize, formatDate, typeFor } from "@/lib/explorer.ts";

interface FileTableProps {
  reveal?: string;
  request?: string;
  controls?: ReactNode;
  items: MetaData[];
  isLoading: boolean;
  cwd: string;
  onDownload: (fileName: string) => void;
  onPreview: (fileName: string, type: string) => void;
  onNavigate?: (folderName: string) => void;
  onRename: (oldName: string, newName: string) => Promise<void>;
  onDelete: (fileName: string) => Promise<void>;
  onBatchDelete?: (fileNames: string[]) => Promise<void>;
  onUpload?: () => void;
  onCreateFolder?: (name: string) => Promise<void>;
  onRefresh?: () => void;
  isReadOnly?: boolean;
}

export function FileTable({
  reveal,
  request,
  controls,
  items,
  isLoading,
  cwd,
  onDownload,
  onPreview,
  onNavigate,
  onRename,
  onDelete,
  onBatchDelete,
  onUpload,
  onCreateFolder,
  onRefresh,
  isReadOnly,
}: FileTableProps) {
  const { t } = useTranslation();
  const { platform } = useSession();
  const [editingFile, setEditingFile] = useState<string | null>(null);
  const [openMenu, setOpenMenu] = useState<string | null>(null);
  const [menuPoint, setMenuPoint] = useState<{ x: number; y: number } | null>(null);
  const [editValue, setEditValue] = useState("");
  const [isRenaming, setIsRenaming] = useState(false);
  const [deletingFile, setDeletingFile] = useState<string | null>(null);
  const [selectedFiles, setSelectedFiles] = useState<Set<string>>(new Set());
  const [isBatchDeleting, setIsBatchDeleting] = useState(false);
  const [showBatchDeleteDialog, setShowBatchDeleteDialog] = useState(false);
  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState("");
  const [isCreatingFolder, setIsCreatingFolder] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const menuAnchor = menuPoint ? { getBoundingClientRect: () => new DOMRect(menuPoint.x, menuPoint.y, 0, 0) } : undefined;

  const root = useRef<HTMLDivElement>(null);
  const revealed = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (isLoading) { revealed.current = undefined; return; }
    if (!reveal) return;
    const key = `${cwd}:${reveal}:${request ?? ""}`;
    if (revealed.current === key) return;
    const row = [...(root.current?.querySelectorAll<HTMLElement>("[data-file-name]") ?? [])].find((row) => row.dataset.fileName === reveal);
    if (!row) return;
    let frame = 0;
    const focus = () => {
      if (!row.getClientRects().length || revealed.current === key) return;
      row.focus();
      row.scrollIntoView({ block: "center" });
      revealed.current = key;
    };
    const observer = new IntersectionObserver(() => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(focus);
    });
    observer.observe(root.current!);
    frame = requestAnimationFrame(focus);
    return () => { cancelAnimationFrame(frame); observer.disconnect(); };
  }, [cwd, reveal, request, items, isLoading]);

  // Preserve scroll position across dockview tab switches.
  // Dockview hides inactive panels with display:none which resets scrollTop.
  const scrollTopRef = useRef(0);
  const observerRef = useRef<IntersectionObserver | null>(null);

  useEffect(() => {
    scrollTopRef.current = 0;
  }, [cwd]);

  // Clear selection when items change
  useEffect(() => {
    setSelectedFiles(new Set());
  }, [items]);

  const scrollContainerRef = useCallback((el: HTMLDivElement | null) => {
    if (observerRef.current) {
      observerRef.current.disconnect();
      observerRef.current = null;
    }
    if (!el) return;

    el.addEventListener(
      "scroll",
      () => {
        scrollTopRef.current = el.scrollTop;
      },
      { passive: true },
    );

    observerRef.current = new IntersectionObserver((entries) => {
      if (entries[0]?.isIntersecting && scrollTopRef.current > 0) {
        el.scrollTop = scrollTopRef.current;
      }
    });
    observerRef.current.observe(el);

    if (scrollTopRef.current > 0) {
      requestAnimationFrame(() => {
        el.scrollTop = scrollTopRef.current;
      });
    }
  }, []);

  // Focus input when editing starts
  useEffect(() => {
    if (editingFile && inputRef.current) {
      inputRef.current.focus();
      // Select filename without extension
      const dotIndex = editValue.lastIndexOf(".");
      if (dotIndex > 0) {
        inputRef.current.setSelectionRange(0, dotIndex);
      } else {
        inputRef.current.select();
      }
    }
  }, [editingFile, editValue]);

  const startEditing = (fileName: string) => {
    setEditingFile(fileName);
    setEditValue(fileName);
  };

  const copyPath = async (fileName: string) => {
    const path = `${cwd.replace(/\/$/, "")}/${fileName}`;
    try {
      await navigator.clipboard.writeText(path);
      toast.success(t("copied"));
    } catch (error) {
      toast.error(String(error));
    }
  };

  const cancelEditing = () => {
    setEditingFile(null);
    setEditValue("");
  };

  const confirmRename = async () => {
    if (!editingFile || !editValue.trim() || editValue === editingFile) {
      cancelEditing();
      return;
    }

    setIsRenaming(true);
    try {
      await onRename(editingFile, editValue.trim());
      setEditingFile(null);
      setEditValue("");
    } catch (err) {
      console.error("Failed to rename:", err);
    } finally {
      setIsRenaming(false);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Enter") {
      e.preventDefault();
      confirmRename();
    } else if (e.key === "Escape") {
      e.preventDefault();
      cancelEditing();
    }
  };

  const handleDelete = async (fileName: string) => {
    setDeletingFile(fileName);
    try {
      await onDelete(fileName);
    } catch (err) {
      console.error("Failed to delete:", err);
    } finally {
      setDeletingFile(null);
    }
  };

  const toggleSelect = (fileName: string) => {
    setSelectedFiles((prev) => {
      const next = new Set(prev);
      if (next.has(fileName)) {
        next.delete(fileName);
      } else {
        next.add(fileName);
      }
      return next;
    });
  };

  const toggleSelectAll = () => {
    if (selectedFiles.size === items.length) {
      setSelectedFiles(new Set());
    } else {
      setSelectedFiles(new Set(items.map((item) => item.name)));
    }
  };

  const handleBatchDelete = async () => {
    if (!onBatchDelete || selectedFiles.size === 0) return;

    setShowBatchDeleteDialog(false);
    setIsBatchDeleting(true);
    try {
      await onBatchDelete(Array.from(selectedFiles));
      setSelectedFiles(new Set());
    } catch (err) {
      console.error("Failed to batch delete:", err);
    } finally {
      setIsBatchDeleting(false);
    }
  };

  const createFolder = async () => {
    const name = newFolderName.trim();
    if (!onCreateFolder || !name) return;
    setIsCreatingFolder(true);
    try {
      await onCreateFolder(name);
      setNewFolderName("");
      setNewFolderOpen(false);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    } finally {
      setIsCreatingFolder(false);
    }
  };

  const createFolderButton = !isReadOnly && onCreateFolder ? <Button variant="ghost" size="icon-sm" onClick={() => setNewFolderOpen(true)} aria-label={t("new_folder")} title={t("new_folder")}><FolderPlus className="h-3.5 w-3.5" /></Button> : null;
  const folderDialog = <Dialog open={newFolderOpen} onOpenChange={(open) => { if (!isCreatingFolder) setNewFolderOpen(open); }}>
    <DialogContent>
      <DialogHeader><DialogTitle>{t("new_folder")}</DialogTitle></DialogHeader>
      <form className="space-y-4" onSubmit={(event) => { event.preventDefault(); void createFolder(); }}>
        <Input autoFocus value={newFolderName} onChange={(event) => setNewFolderName(event.target.value)} aria-label={t("folder_name")} placeholder={t("folder_name")} />
        <DialogFooter><Button type="button" variant="outline" disabled={isCreatingFolder} onClick={() => setNewFolderOpen(false)}>{t("cancel")}</Button><Button type="submit" disabled={isCreatingFolder || !newFolderName.trim()}>{t("create")}</Button></DialogFooter>
      </form>
    </DialogContent>
  </Dialog>;

  if (isLoading) {
    return (
      <div className="flex flex-col h-full">
        <div className="flex-1 flex items-center justify-center text-muted-foreground">
          <Loader2 className="h-4 w-4 animate-spin mr-2" />
          {t("loading")}
        </div>
        {cwd && (
          <div className="px-2 py-1 text-xs text-muted-foreground border-t">
            {cwd}
          </div>
        )}
        {folderDialog}
      </div>
    );
  }

  if (items.length === 0) {
    return (
      <div className="flex flex-col h-full">
        {(controls || onRefresh || (!isReadOnly && (onUpload || onCreateFolder))) && (
          <div className="flex h-9 items-center gap-2 px-3 border-b">
            {controls}
            <div className="ml-auto flex items-center gap-2">
            {createFolderButton}
            {!isReadOnly && onUpload && (
              <Button
                variant="ghost"
                size="sm"
                className="h-7 text-xs"
                onClick={onUpload}
              >
                <Upload className="h-3 w-3 " />
                {t("upload")}
              </Button>
            )}
            {onRefresh && (
              <Button
                variant="ghost"
                size="icon-sm"
                data-action="refresh" onClick={onRefresh}
                  aria-label={t("reload")} title={t("reload")}
              >
                <RefreshCw className="h-3 w-3" />
              </Button>
            )}
            </div>
          </div>
        )}
        <div className="flex-1 flex items-center justify-center text-muted-foreground">
          {t("empty_directory")}
        </div>
        {cwd && (
          <div className="px-2 py-1 text-xs text-muted-foreground border-t">
            {cwd}
          </div>
        )}
        {folderDialog}
      </div>
    );
  }

  return (
    <div ref={root} className="flex flex-col h-full">
      {(controls || onRefresh || (!isReadOnly && (selectedFiles.size > 0 || onUpload || onCreateFolder))) && (
        <div className="flex h-9 items-center gap-2 px-3 border-b shrink-0">
          {controls}
          {selectedFiles.size > 0 && (
            <>
              <span className="text-xs text-muted-foreground">
                {t("selected_count", { count: selectedFiles.size })}
              </span>
              <Button
                variant="outline"
                size="sm"
                className="h-7 text-xs text-destructive hover:text-destructive"
                disabled={isBatchDeleting}
                onClick={() => setShowBatchDeleteDialog(true)}
              >
                {isBatchDeleting ? (
                  <Loader2 className="h-3 w-3 animate-spin " />
                ) : (
                  <Trash2 className="h-3 w-3 " />
                )}
                {t("batch_delete")}
              </Button>
              <Dialog
                open={showBatchDeleteDialog}
                onOpenChange={setShowBatchDeleteDialog}
              >
                <DialogContent>
                  <DialogHeader>
                    <DialogTitle>{t("batch_delete")}</DialogTitle>
                    <DialogDescription>
                      {t("batch_delete_confirm", {
                        count: selectedFiles.size,
                      })}{" "}
                      {t("batch_delete_warning")}
                    </DialogDescription>
                  </DialogHeader>
                  <DialogFooter>
                    <Button
                      variant="outline"
                      onClick={() => setShowBatchDeleteDialog(false)}
                    >
                      {t("cancel")}
                    </Button>
                    <Button variant="destructive" onClick={handleBatchDelete}>
                      {t("delete")}
                    </Button>
                  </DialogFooter>
                </DialogContent>
              </Dialog>
            </>
          )}
          {(onCreateFolder || onUpload || onRefresh) && (
            <div className="flex items-center gap-2 ml-auto">
              {createFolderButton}
              {onUpload && (
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-7 text-xs"
                  onClick={onUpload}
                >
                  <Upload className="h-3 w-3 " />
                  {t("upload")}
                </Button>
              )}
              {onRefresh && (
                <Button
                  variant="ghost"
                  size="icon-sm"
                  data-action="refresh" onClick={onRefresh}
                  aria-label={t("reload")} title={t("reload")}
                >
                  <RefreshCw className="h-3 w-3" />
                </Button>
              )}
            </div>
          )}
        </div>
      )}
      <div ref={scrollContainerRef} className="flex-1 overflow-auto">
        <Table>
          <TableHeader>
            <TableRow>
              {!isReadOnly && <TableHead className="w-10"><Checkbox checked={selectedFiles.size === items.length && items.length > 0} indeterminate={selectedFiles.size > 0 && selectedFiles.size < items.length} onCheckedChange={toggleSelectAll} aria-label={t("select_all")} /></TableHead>}
              <TableHead className="w-8"></TableHead>
              <TableHead>{t("name")}</TableHead>
              <TableHead className="w-24 text-right">{t("size")}</TableHead>
              <TableHead className="w-48">{t("modified")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.map((item) => {
              const isFolder = item.dir;
              const isEditing = editingFile === item.name;
              const isDeleting = deletingFile === item.name;

              return (
                <TableRow key={item.name} data-file-name={item.name} tabIndex={-1} draggable={!isReadOnly} className="group focus:bg-muted" onDragStart={(event) => { event.dataTransfer.effectAllowed = "move"; event.dataTransfer.setData(FILE_DRAG, JSON.stringify({ path: `${cwd.replace(/\/$/, "")}/${item.name}`, name: item.name, dir: item.dir })); }} onContextMenu={(event) => { if (isEditing) return; event.preventDefault(); setMenuPoint({ x: event.clientX, y: event.clientY }); setOpenMenu(item.name); }}>
                  {!isReadOnly && (
                    <TableCell>
                      <Checkbox
                        data-row-select
                        aria-label={`${t("select")} ${item.name}`}
                        checked={selectedFiles.has(item.name)}
                        onCheckedChange={() => toggleSelect(item.name)}
                      />
                    </TableCell>
                  )}
                  <TableCell>
                    {isFolder ? (
                      <Folder className="w-4 h-4 text-muted-foreground" />
                    ) : (
                      <File className="w-4 h-4 text-muted-foreground" />
                    )}
                  </TableCell>
                  <TableCell className="text-[13px]"><div className="flex min-w-0 items-center gap-1"><div className="min-w-0 flex-1">
                    {isEditing ? (
                      <div className="flex items-center gap-1">
                        <Input
                          ref={inputRef}
                          value={editValue}
                          onChange={(e) => setEditValue(e.target.value)}
                          onKeyDown={handleKeyDown}
                          className="h-7 text-sm font-mono"
                          disabled={isRenaming}
                        />
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 text-green-600 shrink-0"
                          onClick={confirmRename}
                          disabled={isRenaming}
                          title={t("confirm")}
                        >
                          {isRenaming ? (
                            <Loader2 className="h-4 w-4 animate-spin" />
                          ) : (
                            <Check className="h-4 w-4" />
                          )}
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 shrink-0"
                          onClick={cancelEditing}
                          disabled={isRenaming}
                          title={t("cancel")}
                        >
                          <X className="h-4 w-4" />
                        </Button>
                      </div>
                    ) : isFolder ? (
                      <button
                        type="button"
                        data-row-action
                        onClick={() => onNavigate?.(item.name)}
                        className="block w-full truncate text-left underline-offset-2 hover:underline"
                      >
                        {item.name}
                      </button>
                    ) : (
                      <button
                        type="button"
                        data-row-action
                        onClick={() => onPreview(item.name, typeFor(item.name))}
                        className="block w-full truncate text-left underline-offset-2 hover:underline"
                      >
                        {item.name}
                      </button>
                    )}
                  </div>
                    {!isEditing && (
                      <div className="ml-auto flex shrink-0 gap-1">
                        {isFolder ? (
                          <DropdownMenu open={openMenu === item.name} onOpenChange={(open) => { setMenuPoint(null); setOpenMenu(open ? item.name : null); }}>
                            <DropdownMenuTrigger render={<Button variant="ghost" size="icon" className="h-7 w-7 opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100" title={t("actions")} />}><Ellipsis className="h-4 w-4" /></DropdownMenuTrigger>
                            <DropdownMenuContent align="start" anchor={menuAnchor} positionMethod={menuAnchor ? "fixed" : undefined} className="min-w-52 whitespace-nowrap">
                              <DropdownMenuItem onClick={() => void copyPath(item.name)}>{t("copy_full_path")}</DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        ) : (
                          <DropdownMenu open={openMenu === item.name} onOpenChange={(open) => { setMenuPoint(null); setOpenMenu(open ? item.name : null); }}>
                            <DropdownMenuTrigger
                              render={
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="h-7 w-7 opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100"
                                  title={t("actions")}
                                />
                              }
                            >
                              <Ellipsis className="h-4 w-4" />
                            </DropdownMenuTrigger>
                            <DropdownMenuContent
                              align="start"
                              anchor={menuAnchor}
                              positionMethod={menuAnchor ? "fixed" : undefined}
                              className="min-w-52 whitespace-nowrap"
                            >
                              <FileActions name={item.name} path={`${cwd}/${item.name}`} />
                              <DropdownMenuItem onClick={() => onPreview(item.name, "text")}>{t("file_open_text")}</DropdownMenuItem>
                              <DropdownMenuItem onClick={() => onPreview(item.name, "hex")}>{t("file_open_hex")}</DropdownMenuItem>
                              <DropdownMenuItem onClick={() => onPreview(item.name, "sqlite")}>{t("file_open_sqlite")}</DropdownMenuItem>
                              <DropdownMenuItem onClick={() => onPreview(item.name, "image")}>{t("file_preview_image")}</DropdownMenuItem>
                              <DropdownMenuItem onClick={() => onPreview(item.name, "audio")}>{t("file_play_audio")}</DropdownMenuItem>
                              <DropdownMenuItem onClick={() => onPreview(item.name, "plist")}>{t("file_view_plist")}</DropdownMenuItem>
                              {platform === "fruity" && <DropdownMenuItem onClick={() => onPreview(item.name, "nib")}>{t("file_inspect_nib")}</DropdownMenuItem>}
                              {platform === "fruity" && <DropdownMenuItem onClick={() => onPreview(item.name, "archive")}>{t("file_inspect_archive")}</DropdownMenuItem>}
                              <DropdownMenuItem onClick={() => onPreview(item.name, "font")}>{t("file_preview_font")}</DropdownMenuItem>
                              <DropdownMenuItem onClick={() => onPreview(item.name, "car")}>{t("file_inspect_assets")}</DropdownMenuItem>
                              <DropdownMenuItem onClick={() => onPreview(item.name, "hermes")}>{t("file_disassemble_hermes")}</DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem onClick={() => void copyPath(item.name)}>{t("copy_full_path")}</DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        )}
                        {!isFolder && (
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-7 w-7 opacity-0 group-hover:opacity-100 group-focus-within:opacity-100 transition-opacity"
                            onClick={() => onDownload(item.name)}
                            title={t("download")}
                          >
                            <Download className="h-4 w-4" />
                          </Button>
                        )}
                        {!isReadOnly && (
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-7 w-7 opacity-0 group-hover:opacity-100 group-focus-within:opacity-100 transition-opacity"
                            onClick={() => startEditing(item.name)}
                            title={t("rename")}
                          >
                            <Pencil className="h-4 w-4" />
                          </Button>
                        )}
                      </div>
                    )}
                    {!isReadOnly && !isEditing && (
                      <DropdownMenu>
                        <DropdownMenuTrigger
                          render={
                            <Button
                              variant="ghost"
                              size="icon"
                              className="h-7 w-7 text-destructive opacity-0 transition-opacity hover:text-destructive group-hover:opacity-100 group-focus-within:opacity-100"
                              title={t("delete")}
                              disabled={isDeleting}
                            />
                          }
                        >
                          {isDeleting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Trash2 className="h-4 w-4" />}
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="start">
                          <DropdownMenuItem onClick={() => handleDelete(item.name)} className="text-destructive focus:text-destructive">{t("delete")}</DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
                    )}
                  </div></TableCell>
                  <TableCell className="text-right text-xs tabular-nums">
                    {isFolder ? "-" : formatSize(item.size)}
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    {formatDate(item.created)}
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </div>
      {cwd && (
        <div data-testid="browser-directory" className="px-2 py-1 text-xs text-muted-foreground border-t shrink-0">
          {cwd}
        </div>
      )}
      {folderDialog}
    </div>
  );
}
