import { catalog } from "@/common/hooks/catalog.js";
import { methods } from "@/common/hooks/targets.js";
import * as native from "@/common/hooks/native.js";
import * as classloader from "./classloader.js";
import * as clipboard from "./clipboard.js";
import * as broadcast from "./broadcast.js";
import * as intent from "./intent.js";
import * as sharedpref from "./sharedpref.js";
import * as pendingintent from "./pendingintent.js";
import * as sslpinning from "./sslpinning.js";
import * as webview from "./webview.js";

export const templates = Object.entries({ classloader, clipboard, broadcast, intent, sharedpref, pendingintent, sslpinning, webview }).map(([id, module]) => methods(id, module.targets));
const registry = catalog(templates);
export const { start, stop } = registry;
export const list = () => templates.map((node) => node.id);
export const status = () => Object.fromEntries(templates.map((node) => [node.id, registry.active(node.id)]));

export interface UserHook {
  active: boolean;
  type: "native";
  module?: string | null;
  name: string;
  sig?: { args: string[]; returns: string };
}
export function userHooks(): UserHook[] {
  return native.list(true).map(({ module, name, sig, active }) => ({ type: "native", module, name, sig, active }));
}
