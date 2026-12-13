import type { Backend, AsyncFruityRPC, AsyncDroidRPC, UI } from "./rpc";
import type { DirectoryListing } from "@agent/fruity/modules/fs";

// Compiled with the GUI, without a running server or emitted agent declarations.
export function check(server: Backend, fruity: AsyncFruityRPC, droid: AsyncDroidRPC) {
  const cleared: Promise<boolean> = server.logs.clear("agent");
  const files: Promise<DirectoryListing> = fruity.fs.ls("/");
  const android = droid.fs.ls("/");

  // @ts-expect-error Unknown namespace.
  server.files.clear("agent");
  // @ts-expect-error Unknown method.
  server.logs.delete("agent");
  // @ts-expect-error Only the two supported log kinds are accepted.
  server.logs.clear("other");
  // @ts-expect-error The agent path must be a string.
  fruity.fs.ls(1);
  // @ts-expect-error The GUI must implement every declared method.
  const missing: UI = { workspace: {} };
  // @ts-expect-error Panel IDs are strings or null.
  const wrong: UI = { workspace: { activePanel: () => 1 } };
  return { cleared, files, android, missing, wrong };
}
