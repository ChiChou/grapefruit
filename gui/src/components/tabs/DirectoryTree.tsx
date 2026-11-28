import { useEffect, useRef, useState } from "react";
import { ChevronRight, ChevronDown, Folder, FolderOpen } from "lucide-react";
import { Tree } from "@/components/shared/Tree";
import { Spinner } from "@/components/ui/spinner";
import type {
  FileDrag,
  TreeNode,
  RootType,
  LoadDirectoryFn,
  DirectorySelectFn,
} from "@/lib/explorer.ts";
import { FILE_DRAG } from "@/lib/explorer.ts";
import type { MetaData } from "@agent/fruity/modules/fs";

interface DirectoryTreeProps {
  root: RootType;
  rootPath: string;
  apiReady: boolean;
  showHidden: boolean;
  loadDirectory: LoadDirectoryFn;
  onDirectorySelect: DirectorySelectFn;
  currentPath?: string | null;
  onMove?: (item: FileDrag, directory: string) => Promise<void>;
}

function createRootNode(root: RootType): TreeNode {
  return {
    meta: {
      name: root,
      dir: true,
      protection: null,
      size: null,
      alias: false,
      created: new Date(),
      symlink: false,
    },
    context: null,
    children: null,
    isLoading: true,
    isExpanded: true,
  };
}

function buildDirectoryNodes(list: MetaData[]): TreeNode[] {
  return list
    .filter((item) => item.dir)
    .map((meta) => ({
      meta,
      context: null,
      children: null,
      isLoading: false,
      isExpanded: false,
    }));
}

function updateNodeAtPath(
  nodes: TreeNode[],
  path: string[],
  pathIndex: number,
  updater: (node: TreeNode) => TreeNode,
): TreeNode[] {
  return nodes.map((node) => {
    if (node.meta.name !== path[pathIndex]) {
      return node;
    }
    if (pathIndex === path.length - 1) {
      return updater(node);
    }
    if (node.children) {
      return {
        ...node,
        children: updateNodeAtPath(node.children, path, pathIndex + 1, updater),
      };
    }
    return node;
  });
}

function getNodeAtPath(
  nodes: TreeNode[],
  path: string[],
  pathIndex: number,
): TreeNode | null {
  const node = nodes.find((n) => n.meta.name === path[pathIndex]);
  if (!node) return null;
  if (pathIndex === path.length - 1) return node;
  if (!node.children) return null;
  return getNodeAtPath(node.children, path, pathIndex + 1);
}

function absoluteToTreePath(
  absolutePath: string,
  rootPath: string,
  root: RootType,
): string[] | null {
  if (absolutePath === rootPath) return [root];
  if (!absolutePath.startsWith(rootPath + "/")) return null;
  const relative = absolutePath.slice(rootPath.length + 1);
  return [root, ...relative.split("/")];
}

export function DirectoryTree({
  root,
  rootPath,
  apiReady,
  showHidden,
  loadDirectory,
  onDirectorySelect,
  currentPath,
  onMove,
}: DirectoryTreeProps) {
  const [nodes, setNodes] = useState<TreeNode[]>([]);
  const [activePath, setActivePath] = useState<string | null>(null);
  const [dropPath, setDropPath] = useState<string | null>(null);
  const nodesRef = useRef(nodes);
  nodesRef.current = nodes;
  const lastInternalNavRef = useRef<string | null>(null);

  useEffect(() => {
    if (!apiReady) return;
    setNodes([createRootNode(root)]);
    loadDirectory(rootPath)
      .then(({ list, context }) => {
        setNodes([
          {
            ...createRootNode(root),
            context,
            children: buildDirectoryNodes(list),
            isLoading: false,
            isExpanded: true,
          },
        ]);
      })
      .catch(() => {
        setNodes([
          {
            ...createRootNode(root),
            children: [],
            isLoading: false,
            isExpanded: true,
          },
        ]);
      });
  }, [apiReady, root, rootPath, loadDirectory]);

  // Sync tree expansion/highlight when currentPath changes externally
  // (e.g. navigating into a folder from the file list)
  useEffect(() => {
    if (!currentPath) return;

    // Skip if this navigation originated from the tree itself
    if (lastInternalNavRef.current === currentPath) {
      lastInternalNavRef.current = null;
      return;
    }
    lastInternalNavRef.current = null;

    const segments = absoluteToTreePath(currentPath, rootPath, root);
    if (!segments) return;

    // Set highlight immediately
    setActivePath(segments.join("/"));

    let cancelled = false;

    // Walk depth-by-depth, loading children as needed and expanding
    (async () => {
      for (let i = 0; i < segments.length; i++) {
        if (cancelled) return;
        const pathSoFar = segments.slice(0, i + 1);
        const node = getNodeAtPath(nodesRef.current, pathSoFar, 0);
        if (!node) return;

        // Expand this node
        setNodes((prev) =>
          updateNodeAtPath(prev, pathSoFar, 0, (n) => ({
            ...n,
            isExpanded: true,
          })),
        );

        // If children not loaded, load them
        if (node.children === null && i < segments.length - 1) {
          const isRootNode = pathSoFar.length === 1 && pathSoFar[0] === root;
          const fullPath = isRootNode
            ? rootPath
            : `${rootPath}/${pathSoFar.slice(1).join("/")}`;

          try {
            const { list, context } = await loadDirectory(fullPath);
            if (cancelled) return;
            setNodes((prev) =>
              updateNodeAtPath(prev, pathSoFar, 0, (n) => ({
                ...n,
                context,
                children: buildDirectoryNodes(list),
                isLoading: false,
                isExpanded: true,
              })),
            );
            // Allow state to settle so nodesRef picks up new children
            await new Promise((r) => setTimeout(r, 0));
          } catch {
            return;
          }
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [currentPath, rootPath, root, loadDirectory]);

  const handleNodeClick = (path: string[]) => {
    const pathStr = path.join("/");
    setActivePath(pathStr);
    const targetNode = getNodeAtPath(nodes, path, 0);
    if (!targetNode) return;

    const isRootNode = path.length === 1 && path[0] === root;
    const fullPath = isRootNode
      ? rootPath
      : `${rootPath}/${path.slice(1).join("/")}`;

    lastInternalNavRef.current = fullPath;
    onDirectorySelect(fullPath);

    if (targetNode.isExpanded) {
      setNodes((prev) =>
        updateNodeAtPath(prev, path, 0, (n) => ({
          ...n,
          isExpanded: false,
        })),
      );
      return;
    }

    if (targetNode.children !== null) {
      setNodes((prev) =>
        updateNodeAtPath(prev, path, 0, (n) => ({
          ...n,
          isExpanded: true,
        })),
      );
      return;
    }

    setNodes((prev) =>
      updateNodeAtPath(prev, path, 0, (n) => ({
        ...n,
        isLoading: true,
      })),
    );

    loadDirectory(fullPath)
      .then(({ list, context }) => {
        setNodes((prev) =>
          updateNodeAtPath(prev, path, 0, (n) => ({
            ...n,
            context,
            children: buildDirectoryNodes(list),
            isLoading: false,
            isExpanded: true,
          })),
        );
      })
      .catch(() => {
        setNodes((prev) =>
          updateNodeAtPath(prev, path, 0, (n) => ({
            ...n,
            children: [],
            isLoading: false,
            isExpanded: true,
          })),
        );
      });
  };

  const renderNode = (node: TreeNode, path: string[], depth: number) => {
    const currentPath = [...path, node.meta.name];
    const pathStr = currentPath.join("/");
    const isActive = activePath === pathStr;
    const isDrop = dropPath === pathStr;
    const isRoot = currentPath.length === 1;
    const fullPath = isRoot ? rootPath : `${rootPath}/${currentPath.slice(1).join("/")}`;

    return (
      <div key={node.meta.name}>
        <button
          role="treeitem" tabIndex={-1} aria-level={depth + 1} aria-selected={isActive} aria-expanded={node.children?.length === 0 ? undefined : node.isExpanded}
          type="button"
          draggable={!!onMove && !isRoot}
          className={`tree-row flex h-7 w-full items-center px-2 text-left ${
            isDrop ? "bg-primary/15 text-foreground ring-1 ring-inset ring-primary" : isActive ? "bg-accent text-foreground shadow-[inset_2px_0_var(--primary)]" : "text-foreground/80 hover:bg-accent/60"
          }`}
          style={{ paddingLeft: `${depth * 16 + 8}px` }}
          data-tree-toggle
          onDragStart={(event) => { event.dataTransfer.effectAllowed = "move"; event.dataTransfer.setData(FILE_DRAG, JSON.stringify({ path: fullPath, name: node.meta.name, dir: true } satisfies FileDrag)); }}
          onDragEnd={() => setDropPath(null)}
          onDragOver={(event) => { if (!onMove || !event.dataTransfer.types.includes(FILE_DRAG)) return; event.preventDefault(); event.stopPropagation(); event.dataTransfer.dropEffect = "move"; setDropPath(pathStr); }}
          onDragLeave={(event) => { if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setDropPath((value) => value === pathStr ? null : value); }}
          onDrop={(event) => { const raw = event.dataTransfer.getData(FILE_DRAG); if (!onMove || !raw) return; event.preventDefault(); event.stopPropagation(); setDropPath(null); void onMove(JSON.parse(raw) as FileDrag, fullPath); }}
          onClick={() => handleNodeClick(currentPath)}
        >
          <span className="w-4 h-4 mr-1 shrink-0 flex items-center justify-center">
            {node.isLoading ? (
              <Spinner className="size-3" />
            ) : node.isExpanded ? (
              <ChevronDown className="w-3 h-3 text-muted-foreground" />
            ) : (
              <ChevronRight className="w-3 h-3 text-muted-foreground" />
            )}
          </span>
          {node.isExpanded ? (
            <FolderOpen className="w-4 h-4 mr-2 shrink-0 text-muted-foreground" />
          ) : (
            <Folder className="w-4 h-4 mr-2 shrink-0 text-muted-foreground" />
          )}
          <span className="text-[13px] truncate">{node.meta.name}</span>
        </button>
        {node.isExpanded && node.children && (
          <div>
            {node.children
              .filter((child) => showHidden || !child.meta.name.startsWith("."))
              .map((child) => renderNode(child, currentPath, depth + 1))}
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="overflow-auto h-full py-1">
      <Tree label={root} shortcuts={false}>{nodes.map((node) => renderNode(node, [], 0))}</Tree>
    </div>
  );
}
