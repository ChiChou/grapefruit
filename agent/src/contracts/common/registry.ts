export type RemoteRPC<T extends Record<string, Record<string, unknown>>> = {
  [K in keyof T]: {
    [M in keyof T[K] as T[K][M] extends (...args: never[]) => unknown ? M : never]: T[K][M] extends (...args: infer A) => infer R
      ? (...args: A) => Promise<Awaited<R>>
      : never;
  };
};
