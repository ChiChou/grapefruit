import { readdirSync, lstatSync } from "frida-fs";

export type Kind = "intents" | "privacy" | "snapshots" | "settings" | "preferences" | "localization" | "interface" | "assets" | "bundle";
export type Viewer = "text" | "plist" | "xcprivacy" | "ktx" | "image" | "nib" | "car";
export interface Resource {
  path: string;
  relative: string;
  origin: "Bundle" | "Data";
  kind: Kind;
  viewer: Viewer;
  size: number;
  modified: number;
}
export interface Discovery {
  items: Resource[];
  issues: { path: string; message: string }[];
  truncated: boolean;
}

const containers = /\.(app|appex|framework|bundle|lproj|storyboardc|appintents)$/i;
const directories = new Set(["Frameworks", "PlugIns", "AppClips", "Watch", "Resources"]);

function classify(relative: string, area: "bundle" | "snapshots" | "preferences"): { kind: Kind; viewer: Viewer } | undefined {
  const name = relative.split("/").pop()!.toLowerCase();
  if (area === "snapshots") {
    if (/\.ktx$/.test(name)) return { kind: "snapshots", viewer: "ktx" };
    if (/\.(png|jpe?g)$/.test(name)) return { kind: "snapshots", viewer: "image" };
    if (name.endsWith(".plist")) return { kind: "snapshots", viewer: "plist" };
    return;
  }
  if (area === "preferences") return name.endsWith(".plist") ? { kind: "preferences", viewer: "plist" } : undefined;
  if (name.endsWith(".xcprivacy")) return { kind: "privacy", viewer: "xcprivacy" };
  if (name.endsWith(".intentdefinition")) return { kind: "intents", viewer: "plist" };
  if (name.endsWith(".actionsdata") || (/\.appintents\//i.test(relative) && /\.(json|ya?ml)$/.test(name))) return { kind: "intents", viewer: "text" };
  if (name.endsWith(".car")) return { kind: "assets", viewer: "car" };
  if (name.endsWith(".nib")) return { kind: "interface", viewer: "nib" };
  if (/(^|\/)Settings\.bundle\//i.test(relative) && name.endsWith(".plist")) return { kind: "settings", viewer: "plist" };
  if (/\.(strings|stringsdict)$/.test(name)) return { kind: "localization", viewer: "plist" };
  if (name === "info.plist") return { kind: "bundle", viewer: "plist" };
}

/** Inspect known resource directories without reading file contents or following symlinks. */
export function discover(bundle: string, home: string, limits = { directories: 512, entries: 20000, files: 3000 }): Discovery {
  const result: Discovery = { items: [], issues: [], truncated: false };
  let directoriesRead = 0;
  let entries = 0;
  const visited = new Set<string>();
  function failure(path: string, error: unknown) {
    // frida-fs reports strerror text without Node's error.code.
    if ((error as { code?: string }).code === "ENOENT" || (error instanceof Error && error.message === "No such file or directory")) return;
    result.issues.push({ path, message: error instanceof Error ? error.message : String(error) });
  }
  function walk(path: string, root: string, area: "bundle" | "snapshots" | "preferences", depth: number) {
    if (visited.has(path)) return;
    if (directoriesRead >= limits.directories || entries >= limits.entries || result.items.length >= limits.files) { result.truncated = true; return; }
    visited.add(path);
    try {
      const stat = lstatSync(path);
      if (stat.isSymbolicLink() || !stat.isDirectory()) return;
      directoriesRead++;
      for (const name of readdirSync(path).sort()) {
        if (entries >= limits.entries || result.items.length >= limits.files) { result.truncated = true; break; }
        entries++;
        if (name === "." || name === "..") continue;
        const full = `${path}/${name}`;
        const relative = full.slice(root.length + 1);
        const match = classify(relative, area);
        const descend = area === "snapshots" || (area === "bundle" && (containers.test(name) || directories.has(name)));
        if (!match && !descend) continue;
        try {
          const stat = lstatSync(full);
          if (stat.isSymbolicLink()) continue;
          if (stat.isDirectory() && descend) {
            if (depth > 0) walk(full, root, area, depth - 1);
            else result.truncated = true;
          } else if (stat.isFile() && match) {
            result.items.push({ path: full, relative, origin: area === "bundle" ? "Bundle" : "Data", ...match, size: Number(stat.size), modified: stat.mtime.getTime() });
          }
        } catch (error) { failure(full, error); }
      }
    } catch (error) { failure(path, error); }
  }
  function data(relative: string, area: "snapshots" | "preferences", depth: number) {
    let path = home;
    try {
      for (const part of relative.split("/")) {
        path += `/${part}`;
        const stat = lstatSync(path);
        if (stat.isSymbolicLink() || !stat.isDirectory()) return;
      }
      walk(path, home, area, depth);
    } catch (error) { failure(path, error); }
  }
  // Give the small, mutable data locations their own turn before scanning bundle resources.
  data("Library/SplashBoard/Snapshots", "snapshots", 4);
  data("Library/Caches/Snapshots", "snapshots", 4);
  data("Library/Preferences", "preferences", 0);
  walk(bundle, bundle, "bundle", 8);
  result.items.sort((a, b) => a.kind.localeCompare(b.kind) || a.relative.localeCompare(b.relative));
  return result;
}
