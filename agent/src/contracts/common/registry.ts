export type Common = {
  il2cpp: typeof import("./il2cpp.js");
  info: typeof import("./info.js");
  memory: typeof import("./memory.js");
  native: typeof import("./hooks/native.js");
  sqlite: typeof import("./sqlite.js");
  symbol: typeof import("./symbol.js");
  script: typeof import("./script.js");
  syslog: typeof import("./syslog.js");
  crypto: typeof import("./hooks/crypto-data.js");
  rn: typeof import("./rn.js");
  flutter: typeof import("./flutter.js");
  pins: typeof import("./pins.js");
  hierarchy: typeof import("./hierarchy.js");
};

type Async<F> = F extends (...args: infer A) => infer R
  ? (...args: A) => Promise<Awaited<R>>
  : never;

export type RemoteRPC<T> = {
  [N in keyof T]: {
    [M in keyof T[N] as Async<T[N][M]> extends never ? never : M]: Async<T[N][M]>;
  };
};
