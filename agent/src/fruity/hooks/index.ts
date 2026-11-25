import { catalog } from "@/common/hooks/catalog.js";
import { methods } from "@/common/hooks/targets.js";
import * as sqlite from "./sqlite.js";
import * as pasteboard from "./pasteboard.js";
import * as deviceid from "./deviceid.js";
import * as biometric from "./biometric.js";
import * as firebase from "./firebase.js";
import * as fileops from "./fileops.js";
import * as native from "@/common/hooks/native.js";
import * as objc from "./objc.js";

export const templates = [
  methods("sqlite", () => [...sqlite.open(), ...sqlite.prepare(), ...sqlite.exec(), ...sqlite.bind()]),
  methods("pasteboard", pasteboard.monitor),
  methods("fileops", fileops.monitor),
  methods("biometric", biometric.bypass),
  methods("deviceid", deviceid.targets),
  methods("firebase", () => [...firebase.query(), ...firebase.write()]),
];
const registry = catalog(templates);
export const { start, stop } = registry;
export const list = () => templates.map((node) => node.id);
export const status = () => Object.fromEntries(templates.map((node) => [node.id, registry.active(node.id)]));

export interface UserHook {
  active: boolean;
  type: "objc" | "native";
  module?: string | null;
  cls?: string;
  name: string;
  sig?: { args: string[]; returns: string };
}
export function userHooks(): UserHook[] {
  return [
    ...objc.list(true).map(({ cls, sel, active }) => ({ type: "objc" as const, cls, name: sel, active })),
    ...native.list(true).map(({ module, name, sig, active }) => ({ type: "native" as const, module, name, sig, active })),
  ];
}
