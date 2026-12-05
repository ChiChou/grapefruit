import { Opening } from "../shared/Opening";
import { useFileOpen } from "../files/FileActions";
import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { IDockviewPanelProps } from "dockview";
import { toast } from "sonner";
import { useMutation } from "@tanstack/react-query";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  ResizablePanelGroup,
  ResizablePanel,
  ResizableHandle,
} from "@/components/ui/resizable";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Progress } from "@/components/ui/progress";
import { Checkbox } from "@/components/ui/checkbox";
import { Button } from "@/components/ui/button";
import { ArrowUp } from "lucide-react";
import { Mode, Platform, Status, useSession } from "@/context/SessionContext";
import { useDock } from "@/context/DockContext";
import { useFruityMutation, useDroidMutation } from "@/lib/queries";
import { DirectoryTree } from "./DirectoryTree";
import { FileTable } from "./FileTable";
import { FinderAddressBar } from "./FinderAddressBar";
import { FILE_DRAG, type FileDrag, type FilesTabParams, type UploadFile } from "@/lib/explorer.ts";

export type { FilesTabParams };

// Recursively read all files from a FileSystemDirectoryEntry
function readAllEntries(
  dirEntry: FileSystemDirectoryEntry,
  basePath: string,
): Promise<{ file: File; relativePath: string }[]> {
  return new Promise((resolve, reject) => {
    const reader = dirEntry.createReader();
    const results: Promise<{ file: File; relativePath: string }[]>[] = [];

    function readBatch() {
      reader.readEntries((entries) => {
        if (entries.length === 0) {
          Promise.all(results)
            .then((arrays) => resolve(arrays.flat()))
            .catch(reject);
          return;
        }
        for (const entry of entries) {
          const entryPath = basePath ? `${basePath}/${entry.name}` : entry.name;
          if (entry.isDirectory) {
            results.push(
              readAllEntries(entry as FileSystemDirectoryEntry, entryPath),
            );
          } else if (entry.isFile) {
            results.push(
              new Promise((res, rej) => {
                (entry as FileSystemFileEntry).file(
                  (file) => res([{ file, relativePath: entryPath }]),
                  rej,
                );
              }),
            );
          }
        }
        readBatch();
      }, reject);
    }
    readBatch();
  });
}

function clean(path: string) {
  const parts: string[] = [];
  for (const part of path.split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") parts.pop();
    else parts.push(part);
  }
  return `/${parts.join("/")}`;
}

function inside(path: string, root: string) {
  const target = clean(path);
  const boundary = clean(root);
  return boundary === "/" || target === boundary || target.startsWith(`${boundary}/`);
}

export function FilesTab({ params }: IDockviewPanelProps<FilesTabParams>) {
  const { fruity, droid, status, pid, device, platform, mode, identifier } =
    useSession();
  const { t } = useTranslation();
  const { openSingletonPanel } = useDock();
  const isDroid = platform === Platform.Droid;
  const isDaemon = mode === Mode.Daemon;

  const storageKey =
    device && identifier ? `files-state:${device}:${identifier}` : null;

  const initialPath = params?.path || "~";
  const defaultTab = initialPath === "!" ? "bundle" : "home";

  // Restore saved state from localStorage (scoped to device + app)
  const [savedState] = useState(() => {
    if (!storageKey) return null;
    try {
      return JSON.parse(localStorage.getItem(storageKey) || "{}");
    } catch {
      return null;
    }
  });
  const [activeTab, setActiveTab] = useState<"home" | "bundle">(() => {
    if (savedState?.activeTab === "home" || savedState?.activeTab === "bundle")
      return savedState.activeTab;
    return defaultTab;
  });
  const [showHidden, setShowHidden] = useState(
    () => savedState?.showHidden === true,
  );
  const [initialSavedCwd] = useState<string | null>(
    () => savedState?.fullCwd || null,
  );
  const restoredRef = useRef(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const uploadAbortRef = useRef(false);

  const [items, setItems] = useState<
    import("@agent/fruity/modules/fs").MetaData[]
  >([]);
  const [isLoading, setIsLoading] = useState(false);

  const [fullCwd, setFullCwd] = useState<string | null>(null);
  const [cwdWritable, setCwdWritable] = useState(false);
  const [uploadOpen, setUploadOpen] = useState(false);
  const [uploadFiles, setUploadFiles] = useState<UploadFile[]>([]);
  const [isDragOver, setIsDragOver] = useState(false);
  const [treeRevision, setTreeRevision] = useState(0);
  const fsApi = isDroid ? droid : fruity;
  const apiReady = status === Status.Ready && !!fsApi;

  const [roots, setRoots] = useState<{
    home: string;
    bundle: string;
  } | null>(null);

  const loadDirectory = useCallback(
    async (
      path: string,
    ): Promise<import("@agent/fruity/modules/fs").DirectoryListing> => {
      if (!fsApi) return { cwd: "", writable: false, context: { path: "", permissions: { read: false, write: false, execute: false, mode: null } }, list: [] };
      return fsApi.fs.ls(path);
    },
    [fsApi],
  );

  const fruityRenameMutation = useFruityMutation<
    boolean,
    { src: string; dst: string }
  >((api, { src, dst }) => api.fs.mv(src, dst));

  const fruityDeleteMutation = useFruityMutation<boolean, { path: string }>(
    (api, { path }) => api.fs.rm(path),
  );

  const droidRenameMutation = useDroidMutation<
    boolean,
    { src: string; dst: string }
  >((api, { src, dst }) => api.fs.mv(src, dst));

  const droidDeleteMutation = useDroidMutation<boolean, { path: string }>(
    (api, { path }) => api.fs.rm(path),
  );

  const fruityMkdirMutation = useFruityMutation<boolean, { path: string }>((api, { path }) => api.fs.mkdirp(path));
  const droidMkdirMutation = useDroidMutation<boolean, { path: string }>((api, { path }) => api.fs.mkdirp(path));

  const renameMutation = isDroid ? droidRenameMutation : fruityRenameMutation;
  const deleteMutation = isDroid ? droidDeleteMutation : fruityDeleteMutation;
  const mkdirMutation = isDroid ? droidMkdirMutation : fruityMkdirMutation;

  const directoryRequest = useRef(0);
  const handleDirectorySelect = useCallback(
    (path: string, boundary = roots?.[activeTab]) => {
      if (boundary && !inside(path, boundary)) {
        toast.error(t("path_outside_finder_root"));
        return Promise.resolve(false);
      }
      const request = ++directoryRequest.current;
      setIsLoading(true);
      return loadDirectory(clean(path))
        .then(({ context, list }) => {
          if (request !== directoryRequest.current) return false;
          const data = [...list].sort((a, b) => {
            if (a.dir !== b.dir) return a.dir ? -1 : 1;
            return a.name.localeCompare(b.name);
          });
          // Keep the tree's logical path: Android may resolve it through a symlink.
          setFullCwd(clean(path));
          setCwdWritable(context.permissions.write);
          setItems(data);
          return true;
        })
        .catch((error) => {
          if (request === directoryRequest.current) { setItems([]); toast.error(String(error)); }
          return false;
        })
        .finally(() => { if (request === directoryRequest.current) setIsLoading(false); });
    },
    [activeTab, loadDirectory, roots, t],
  );

  const handleDownload = useCallback(
    (fileName: string) => {
      if (!device || pid === undefined || fullCwd === null) return;

      const url = new URL(`/api/download/${encodeURIComponent(device)}/${pid}`, window.location.origin);
      url.searchParams.set("path", `${fullCwd}/${fileName}`);
      const link = document.createElement("a");
      link.href = url.toString();
      link.download = fileName;
      link.click();
    },
    [pid, device, fullCwd],
  );

  const { open: openAnalysis, busy: opening } = useFileOpen();
  const handlePreview = useCallback(
    (fileName: string, type: string) => {
      const fullPath = `${fullCwd}/${fileName}`;
      if (isDroid && activeTab === "bundle" && ["native", "hermes"].includes(type)) {
        void openAnalysis(fileName, { path: fullPath });
        return;
      }
      const panelId = `preview-${type}-${fullPath}`;

      const componentMap: Record<string, string> = {
        hex: "hexPreview",
        text: "textEditor",
        sqlite: "sqliteEditor",
        image: "imagePreview",
        ktx: "ktxPreview",
        audio: "audioPreview",
        plist: "plistPreview",
        archive: "plistPreview",
        nib: "nibPreview",
        xcprivacy: "xcprivacy",
        font: "fontPreview",
        car: "assetCatalog",
        dex: "dexViewer",
        hermes: "hermesFile",
        native: "nativeFile",
      };

      const component = componentMap[type];
      if (!component) return;

      openSingletonPanel({
        id: panelId,
        component,
        title: fileName,
        params: { path: fullPath, writable: cwdWritable, archive: type === "archive" },
      });
    },
    [cwdWritable, fullCwd, openSingletonPanel, isDroid, activeTab, openAnalysis],
  );

  const handleRename = useCallback(
    async (oldName: string, newName: string) => {
      if (!fullCwd) return;

      const src = `${fullCwd}/${oldName}`;
      const dst = `${fullCwd}/${newName}`;

      await renameMutation.mutateAsync({ src, dst });
      toast.success(t("file_renamed"));
      // Refresh directory listing
      handleDirectorySelect(fullCwd);
    },
    [fullCwd, renameMutation, t, handleDirectorySelect],
  );

  const handleDelete = useCallback(
    async (fileName: string) => {
      if (!fullCwd) return;

      const path = `${fullCwd}/${fileName}`;

      await deleteMutation.mutateAsync({ path });
      toast.success(t("file_deleted"));
      // Refresh directory listing
      handleDirectorySelect(fullCwd);
    },
    [fullCwd, deleteMutation, t, handleDirectorySelect],
  );

  const handleCreateFolder = useCallback(async (name: string) => {
    if (!fullCwd) return;
    if (name === "." || name === ".." || name.includes("/")) throw new Error(t("invalid_folder_name"));
    if (items.some((item) => item.name === name)) throw new Error(t("file_exists"));
    await mkdirMutation.mutateAsync({ path: `${fullCwd}/${name}` });
    toast.success(t("folder_created"));
    setTreeRevision((value) => value + 1);
    handleDirectorySelect(fullCwd);
  }, [fullCwd, handleDirectorySelect, items, mkdirMutation, t]);

  const handleMove = useCallback(async (item: FileDrag, directory: string) => {
    const source = item.path.replace(/\/$/, "");
    const targetDirectory = directory.replace(/\/$/, "");
    const target = `${targetDirectory}/${item.name}`;
    if (source === target) return;
    if (item.dir && (targetDirectory === source || targetDirectory.startsWith(source + "/"))) {
      toast.error(t("folder_move_into_self"));
      return;
    }
    try {
      const listing = await loadDirectory(targetDirectory);
      if (!listing.context.permissions.write) throw new Error(t("folder_read_only"));
      if (listing.list.some((entry) => entry.name === item.name)) throw new Error(t("file_exists"));
      await renameMutation.mutateAsync({ src: source, dst: target });
      toast.success(t("file_moved"));
      setTreeRevision((value) => value + 1);
      if (fullCwd) handleDirectorySelect(fullCwd);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : String(error));
    }
  }, [fullCwd, handleDirectorySelect, loadDirectory, renameMutation, t]);

  const uploadFileMutation = useMutation({
    mutationFn: async ({
      file,
      targetPath,
    }: {
      file: File;
      targetPath: string;
    }) => {
      const formData = new FormData();
      formData.append("path", targetPath);
      formData.append("file", file);

      const url = new URL(window.location.href);
      url.pathname = `/api/upload/${device}/${pid}`;
      const response = await fetch(url.toString(), {
        method: "POST",
        body: formData,
      });

      if (!response.ok) {
        throw new Error(await response.text());
      }
    },
  });

  const uploadFileList = useCallback(
    async (entries: { file: File; targetPath: string }[]) => {
      if (entries.length === 0 || !fullCwd) return;

      const newFiles: UploadFile[] = entries.map((e) => ({
        name: e.targetPath.replace(`${fullCwd}/`, ""),
        progress: 0,
      }));
      setUploadFiles(newFiles);
      setUploadOpen(true);
      uploadAbortRef.current = false;

      for (let i = 0; i < entries.length; i++) {
        if (uploadAbortRef.current) break;
        const { file, targetPath } = entries[i];
        try {
          await uploadFileMutation.mutateAsync({ file, targetPath });
          setUploadFiles((prev) =>
            prev.map((f, idx) => (idx === i ? { ...f, progress: 100 } : f)),
          );
        } catch (err) {
          setUploadFiles((prev) =>
            prev.map((f, idx) =>
              idx === i
                ? { ...f, progress: 0, error: (err as Error).message }
                : f,
            ),
          );
        }
      }

      setTimeout(() => {
        setUploadOpen(false);
        handleDirectorySelect(fullCwd);
      }, 500);
    },
    [fullCwd, handleDirectorySelect, uploadFileMutation],
  );

  const handleDrop = useCallback(
    async (e: React.DragEvent) => {
      e.preventDefault();
      setIsDragOver(false);
      if (!cwdWritable || !pid || !device || !fullCwd) return;

      const internal = e.dataTransfer.getData(FILE_DRAG);
      if (internal) {
        await handleMove(JSON.parse(internal) as FileDrag, fullCwd);
        return;
      }

      // Try webkitGetAsEntry for folder support
      const dataItems = Array.from(e.dataTransfer.items);
      const allEntries: { file: File; targetPath: string }[] = [];
      let usedEntryApi = false;

      for (const item of dataItems) {
        const entry = item.webkitGetAsEntry?.();
        if (entry) {
          usedEntryApi = true;
          if (entry.isDirectory) {
            const dirFiles = await readAllEntries(
              entry as FileSystemDirectoryEntry,
              entry.name,
            );
            for (const { file, relativePath } of dirFiles) {
              allEntries.push({
                file,
                targetPath: `${fullCwd}/${relativePath}`,
              });
            }
          } else if (entry.isFile) {
            const file = await new Promise<File>((resolve, reject) => {
              (entry as FileSystemFileEntry).file(resolve, reject);
            });
            allEntries.push({
              file,
              targetPath: `${fullCwd}/${file.name}`,
            });
          }
        }
      }

      // Fallback to plain files if webkitGetAsEntry not available
      if (!usedEntryApi) {
        const files = Array.from(e.dataTransfer.files);
        for (const file of files) {
          allEntries.push({
            file,
            targetPath: `${fullCwd}/${file.name}`,
          });
        }
      }

      if (allEntries.length === 0) return;
      await uploadFileList(allEntries);
    },
    [cwdWritable, pid, device, fullCwd, handleMove, uploadFileList],
  );

  const handleBatchDelete = useCallback(
    async (fileNames: string[]) => {
      if (!fullCwd) return;

      for (const fileName of fileNames) {
        const path = `${fullCwd}/${fileName}`;
        await deleteMutation.mutateAsync({ path });
      }
      toast.success(t("file_deleted"));
      handleDirectorySelect(fullCwd);
    },
    [fullCwd, deleteMutation, t, handleDirectorySelect],
  );

  const handleNavigate = useCallback(
    (folderName: string) => {
      if (!fullCwd) return;
      handleDirectorySelect(`${fullCwd}/${folderName}`);
    },
    [fullCwd, handleDirectorySelect],
  );

  const handleUpload = useCallback(() => {
    fileInputRef.current?.click();
  }, []);

  const handleFileInputChange = useCallback(
    async (e: React.ChangeEvent<HTMLInputElement>) => {
      const files = e.target.files;
      if (!files || files.length === 0 || !fullCwd) return;

      const entries = Array.from(files).map((file) => ({
        file,
        targetPath: `${fullCwd}/${file.name}`,
      }));
      await uploadFileList(entries);

      // Reset input so the same files can be re-selected
      e.target.value = "";
    },
    [fullCwd, uploadFileList],
  );

  useEffect(() => {
    if (!apiReady) return;
    fsApi.fs.roots().then(setRoots);
  }, [apiReady, fsApi]);

  useEffect(() => {
    if (!apiReady || !roots || restoredRef.current || params?.path?.startsWith("/")) return;
    restoredRef.current = true;
    const root = activeTab === "bundle" ? roots.bundle : roots.home;
    const path = initialSavedCwd && inside(initialSavedCwd, root) ? initialSavedCwd : root;
    handleDirectorySelect(path, root);
  }, [apiReady, roots, activeTab, handleDirectorySelect, initialSavedCwd, params?.path]);

  const handledParamsRef = useRef<string | null>(null);
  useEffect(() => {
    if (!apiReady || !roots || !params?.path?.startsWith("/")) return;
    const key = `${params.path}:${params.request ?? ""}`;
    if (handledParamsRef.current === key) return;
    handledParamsRef.current = key;
    restoredRef.current = true;
    const inBundle = inside(params.path, roots.bundle);
    const inHome = inside(params.path, roots.home);
    const tab = inBundle ? "bundle" : "home";
    const root = tab === "bundle" ? roots.bundle : roots.home;
    setActiveTab(tab);
    if (params.reveal?.startsWith(".")) setShowHidden(true);
    handleDirectorySelect(inBundle || inHome ? params.path : root, root);
  }, [apiReady, roots, params?.path, params?.request, params?.reveal, handleDirectorySelect]);

  // Persist files state to localStorage
  useEffect(() => {
    if (!storageKey || !fullCwd) return;
    try {
      localStorage.setItem(
        storageKey,
        JSON.stringify({ activeTab, fullCwd, showHidden }),
      );
    } catch {
      localStorage.removeItem(storageKey);
    }
  }, [storageKey, activeTab, fullCwd, showHidden]);

  const isReadOnly = !cwdWritable;
  const activeRoot = roots?.[activeTab] ?? null;
  const canGoUp = !!fullCwd && !!activeRoot && fullCwd !== activeRoot && fullCwd.startsWith(`${activeRoot}/`);
  const goUp = () => { if (canGoUp && fullCwd) void handleDirectorySelect(fullCwd.slice(0, fullCwd.lastIndexOf("/"))); };
  const visibleItems = showHidden
    ? items
    : items.filter((item) => !item.name.startsWith("."));

  return (
    <Opening busy={opening}>
      <input
        ref={fileInputRef}
        type="file"
        multiple
        className="hidden"
        onChange={handleFileInputChange}
      />
      <ResizablePanelGroup orientation="horizontal" autoSaveId="files-split">
        {params.tree !== false && <ResizablePanel defaultSize="15%" minSize="5%" maxSize="80%">
          <Tabs
            value={activeTab}
            onValueChange={(v) => {
              const tab = v as "bundle" | "home";
              setActiveTab(tab);
              if (roots) {
                const root = tab === "bundle" ? roots.bundle : roots.home;
                handleDirectorySelect(root, root);
              }
            }}
            className="h-full flex flex-col gap-0"
          >
            <TabsList variant="line" className="h-9 w-full shrink-0 border-b">
              <TabsTrigger value="home" className="flex-1">
                {t("home")}
              </TabsTrigger>
              {!isDaemon && (
                <TabsTrigger value="bundle" className="flex-1">
                  {isDroid ? "App install" : t("bundle")}
                </TabsTrigger>
              )}
            </TabsList>
            {!isDaemon && (
              <TabsContent
                value="bundle"
                className="flex-1 overflow-hidden mt-0"
              >
                {roots && (
                  <DirectoryTree
                    key={`bundle:${treeRevision}`}
                    root="!"
                    rootPath={roots.bundle}
                    apiReady={apiReady}
                    showHidden={showHidden}
                    loadDirectory={loadDirectory}
                    onDirectorySelect={handleDirectorySelect}
                    currentPath={activeTab === "bundle" ? fullCwd : null}
                    onMove={handleMove}
                  />
                )}
              </TabsContent>
            )}
            <TabsContent value="home" className="flex-1 overflow-hidden mt-0">
              {roots && (
                <DirectoryTree
                  key={`home:${treeRevision}`}
                  root="~"
                  rootPath={roots.home}
                  apiReady={apiReady}
                  showHidden={showHidden}
                  loadDirectory={loadDirectory}
                  onDirectorySelect={handleDirectorySelect}
                  currentPath={activeTab === "home" ? fullCwd : null}
                  onMove={handleMove}
                />
              )}
            </TabsContent>
          </Tabs>
        </ResizablePanel>}
        {params.tree !== false && <ResizableHandle withHandle />}
        <ResizablePanel defaultSize={params.tree === false ? "100%" : "85%"}>
          <div
            data-finder
            className="h-full relative flex flex-col"
            onDragOver={(e) => {
              e.preventDefault();
              if (cwdWritable && !e.dataTransfer.types.includes(FILE_DRAG)) setIsDragOver(true);
            }}
            onDragLeave={() => setIsDragOver(false)}
            onDrop={handleDrop}
          >
            {isDragOver && (
              <div className="absolute inset-0 bg-primary/10 flex items-center justify-center z-10 border-2 border-dashed border-primary">
                <span className="text-primary font-medium">
                  {t("drop_files_here")}
                </span>
              </div>
            )}
            <div className="flex-1 min-h-0">
              <FileTable
                controls={<>
                  {canGoUp && <Button variant="ghost" size="icon-sm" onClick={goUp} aria-label={t("go_up")} title={t("go_up")}><ArrowUp className="h-3.5 w-3.5" /></Button>}
                  {fullCwd && <FinderAddressBar
                    path={fullCwd}
                    root={activeRoot}
                    rootLabel={activeTab === "home" ? t("home") : isDroid ? "App install" : t("bundle")}
                    onNavigate={(path) => handleDirectorySelect(path, activeRoot ?? undefined)}
                  />}
                  <label className="flex shrink-0 items-center gap-2 text-xs text-muted-foreground">
                    <Checkbox
                      checked={showHidden}
                      onCheckedChange={(checked) => setShowHidden(checked === true)}
                    />
                    {t("show_hidden_files")}
                  </label>
                </>}
                reveal={fullCwd === params.path ? params.reveal : undefined}
                request={params.request}
                items={visibleItems}
                isLoading={isLoading}
                cwd={fullCwd!}
                onDownload={handleDownload}
                onPreview={handlePreview}
                onNavigate={handleNavigate}
                onRename={handleRename}
                onDelete={handleDelete}
                onBatchDelete={handleBatchDelete}
                onUpload={!isReadOnly ? handleUpload : undefined}
                onCreateFolder={!isReadOnly ? handleCreateFolder : undefined}
                onRefresh={
                  fullCwd ? () => handleDirectorySelect(fullCwd) : undefined
                }
                isReadOnly={isReadOnly}
              />
            </div>
          </div>
        </ResizablePanel>
      </ResizablePanelGroup>
      <Dialog
        open={uploadOpen}
        onOpenChange={(open) => {
          if (!open) uploadAbortRef.current = true;
          setUploadOpen(open);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("uploading")}</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 max-h-80 overflow-auto">
            {uploadFiles.map((file) => (
              <div key={file.name} className="space-y-1">
                <div className="flex justify-between text-sm">
                  <span className="truncate max-w-[200px]">{file.name}</span>
                  {file.error ? (
                    <span className="text-destructive text-xs">
                      {file.error}
                    </span>
                  ) : (
                    <span className="text-xs text-muted-foreground">
                      {file.progress === 100
                        ? t("completed")
                        : `${file.progress}%`}
                    </span>
                  )}
                </div>
                <Progress value={file.progress} />
              </div>
            ))}
          </div>
        </DialogContent>
      </Dialog>
    </Opening>
  );
}
