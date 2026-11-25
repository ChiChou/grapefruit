import * as store from "./store.ts";
import type { Source, Session } from "./types.ts";

export function sessionPath(session: Session) {
  return `/workspace/${session.platform}/${encodeURIComponent(session.device)}/${session.mode}/${encodeURIComponent(session.target)}`;
}

export function url(source: Source): string {
  const session = source.session;
  if (source.type !== "session" || !session) throw new Error("This file has no live source");
  if (source.capture !== undefined) {
    if (!session.identifier || !Number.isSafeInteger(source.capture) || source.capture < 1) throw new Error("Invalid capture source");
    return `/api/hermes/${encodeURIComponent(session.device)}/${encodeURIComponent(session.identifier)}/download/${source.capture}`;
  }
  if (!source.path || !Number.isSafeInteger(session.pid) || session.pid < 1) throw new Error("Invalid file source");
  if (source.entry) return `/api/apk-entry/${encodeURIComponent(session.device)}/${session.pid}?apk=${encodeURIComponent(source.path)}&entry=${encodeURIComponent(source.entry)}`;
  return `/api/download/${encodeURIComponent(session.device)}/${session.pid}?path=${encodeURIComponent(source.path)}`;
}

export async function fetchFile(name: string, source: Source, signal?: AbortSignal) {
  const response = await fetch(url(source), { signal });
  if (!response.ok) throw new Error(`Could not fetch ${name} (${response.status})`);
  const data = await response.arrayBuffer();
  signal?.throwIfAborted();
  return store.save(name, data, source);
}
