import { open as hermes } from "../hermes/analysis";
import { open as native } from "./native";
import { open as dex, matches } from "./dex";
import { open as flutter } from "../flutter/analysis";
import { archive } from "./archive";
import type { Analysis, File, Kind } from "./types";

export async function open(file: File, kind: Kind, signal: AbortSignal, names: Record<string, string> = {}): Promise<Analysis> {
  signal.throwIfAborted();
  if (kind === "hex") return { info: { format: "Raw data" }, lists: {}, disassemble: async () => { throw new Error("Code analysis is unavailable for raw data"); }, dispose() {} };
  if (kind === "archive") return archive(file.data);
  if (kind === "hermes") return hermes(file, signal);
  if (kind === "flutter") return flutter(file, signal, names);
  return matches(file.data) ? dex(file, signal, names) : native(file, signal, names);
}
