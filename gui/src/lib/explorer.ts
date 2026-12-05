import type {
  MetaData,
  DirectoryListing,
} from "@agent/fruity/modules/fs";
import type { FolderContext } from "@agent/common/fs";

export interface TreeNode {
  meta: MetaData;
  context: FolderContext | null;
  children: TreeNode[] | null;
  isLoading: boolean;
  isExpanded: boolean;
}

export type RootType = "!" | "~";

export interface FilesTabParams {
  tree?: boolean;
  path: string;
  reveal?: string;
  request?: string;
}

export interface UploadFile {
  name: string;
  progress: number;
  error?: string;
}

export const FILE_DRAG = "application/x-igf-file";

export interface FileDrag {
  path: string;
  name: string;
  dir: boolean;
}

export interface LoadDirectoryFn {
  (path: string): Promise<DirectoryListing>;
}

export interface DirectorySelectFn {
  (path: string): void;
}

export function formatSize(size: number | null): string {
  if (size === null) return "-";
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  if (size < 1024 * 1024 * 1024)
    return `${(size / (1024 * 1024)).toFixed(1)} MB`;
  return `${(size / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}

export function formatDate(date: Date): string {
  return new Date(date).toLocaleString();
}

export function typeFor(filename: string): string {
  if (/\.(?:elf|so(?:\.\d+)*)$/i.test(filename)) return "native";
  const ext = filename.split(".").pop()?.toLowerCase();
  if (!ext) return "hex";
  switch (ext) {
    case "txt":
    case "md":
    case "js":
    case "css":
    case "xml":
    case "intentdefinition":
    case "html":
    case "htm":
    case "xhtml":
    case "pem":
    case "json":
    case "ini":
      return "text";

    case "sqlite":
    case "db":
      return "sqlite";

    case "jpeg":
    case "jpg":
    case "png":
    case "gif":
    case "tiff":
    case "tif":
    case "svg":
    case "avif":
    case "webp":
      return "image";

    case "ktx":
    case "atx":
      return "ktx";

    case "strings":
    case "loctable":
    case "plist":
      return "plist";

    case "nib":
      return "nib";

    case "mom":
    case "archive":
    case "archiver":
      return "archive";

    case "xcprivacy":
      return "xcprivacy";

    case "ttf":
    case "otf":
    case "woff":
    case "woff2":
      return "font";

    case "car":
      return "car";

    case "dex":
      return "dex";

    case "jsbundle":
    case "hbc":
      return "hermes";

    case "mp3":
    case "wav":
    case "aac":
    case "m4a":
    case "flac":
    case "ogg":
    case "opus":
    case "webm":
    case "weba":
      return "audio";

    default:
      return "hex";
  }
}
