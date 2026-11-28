export interface Roots {
  home: string;
  bundle: string;
}

export interface Permissions {
  read: boolean;
  write: boolean;
  execute: boolean;
  mode: number | null;
}

export interface FolderContext {
  path: string;
  permissions: Permissions;
}
