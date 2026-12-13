import type { Frame } from "../lib/geometry.js";
interface UIDelegate {
  name?: string;
  description?: string;
}
export interface UIDumpNode {
  id: string;
  clazz: string;
  description?: string;
  children?: UIDumpNode[];
  frame: Frame | null;
  bounds: Frame;
  localFrame: Frame;
  hidden: boolean;
  alpha: number;
  text?: string;
  visible: boolean;
  clip: Frame | null;
  image?: string;
  screenshot?: string;
  selected?: string;
  preview?: {
    captured: number;
    skipped: number;
    errors: number;
  };
  delegate?: UIDelegate;
}
export interface UIChanges {
  hidden?: boolean;
  alpha?: number;
  frame?: Frame;
  text?: string;
}
export declare function dump(options?: {
  preview?: boolean;
  selected?: string;
}): Promise<UIDumpNode | null>;
export declare function update(id: string, changes: UIChanges): Promise<void>;
export declare function highlight(frame: Frame): Promise<void>;
export declare function dismissHighlight(): Promise<void>;
export interface Handler {
  event: string;
  target?: string;
  method?: string;
  address?: string;
  module?: string;
  note?: string;
}
export declare function handlers(id: string): Promise<{
  capturedAt: number;
  view: string;
  items: Handler[];
  truncated: boolean;
  issues: string[];
}>;
