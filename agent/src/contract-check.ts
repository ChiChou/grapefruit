import type { RPCRoute as Fruity } from "./contracts/fruity/registry.js";
import type { RPCRoute as Droid } from "./contracts/droid/registry.js";
import type { RemoteRPC } from "./contracts/common/registry.js";
import type ios from "./fruity/router.js";
import type android from "./droid/router.js";

type Wire<T> = T extends NativePointer ? string
  : T extends string ? `${T}`
  : T extends (...args: infer A) => infer R ? (...args: A) => Wire<R>
  : T extends Promise<infer R> ? Promise<Wire<R>>
  : T extends ArrayBuffer | Date ? T
  : T extends object ? { [K in keyof T]: Wire<T[K]> }
  : T;

type API<T> = Wire<RemoteRPC<T>>;
type Check<T, U extends T> = U;

export type Checks = [
  Check<API<Fruity>, API<typeof ios>>,
  Check<API<typeof ios>, API<Fruity>>,
  Check<API<Droid>, API<typeof android>>,
  Check<API<typeof android>, API<Droid>>,
];
