import type { ByteSource } from "./hex";
import type { Patch } from "./hex-edit";

export interface Source {
  id: string;
  name: string;
  read(signal?: AbortSignal, limit?: number): Promise<ArrayBuffer>;
  url?: string;
  bytes?(): Promise<ByteSource>;
  saveText?(text: string): Promise<void>;
  patch?(patches: Patch[]): Promise<void>;
}
