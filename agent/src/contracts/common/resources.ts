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
  issues: {
    path: string;
    message: string;
  }[];
  truncated: boolean;
}
