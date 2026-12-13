import type { RPCRoute as Fruity } from "./contracts/fruity/registry.js";
import type { RPCRoute as Droid } from "./contracts/droid/registry.js";
import type { RemoteRPC } from "./contracts/common/registry.js";
import type { RPCRoute as IOS } from "./fruity/registry.js";
import type { RPCRoute as Android } from "./droid/registry.js";

type Wire<T> = T extends NativePointer ? string
  : T extends string ? `${T}`
  : T extends (...args: infer A) => infer R ? (...args: A) => Wire<R>
  : T extends Promise<infer R> ? Promise<Wire<R>>
  : T extends ArrayBuffer | Date ? T
  : T extends object ? { [K in keyof T]: Wire<T[K]> }
  : T;

type Check<T, U extends T> = U;

export type Checks = [
  Check<Wire<RemoteRPC<Fruity>>, Wire<RemoteRPC<IOS>>>,
  Check<Wire<RemoteRPC<IOS>>, Wire<RemoteRPC<Fruity>>>,
  Check<Wire<RemoteRPC<Droid>>, Wire<RemoteRPC<Android>>>,
  Check<Wire<RemoteRPC<Android>>, Wire<RemoteRPC<Droid>>>,
];
