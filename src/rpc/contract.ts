import { z } from "zod";

type Method = { args: z.ZodType<unknown[]>; result: z.ZodType };
type Contract = Record<string, Record<string, Method>>;

export const version = "call-v1";
export const backend = {
  logs: {
    clear: {
      args: z.tuple([z.enum(["agent", "syslog"])]),
      result: z.boolean(),
    },
  },
} satisfies Contract;

export const ui = {
  workspace: {
    activePanel: { args: z.tuple([]), result: z.string().nullable() },
  },
} satisfies Contract;

type Methods<C extends Contract, Async extends boolean> = {
  [N in keyof C]: {
    [M in keyof C[N]]: (
      ...args: z.infer<C[N][M]["args"]>
    ) => Async extends true
      ? Promise<z.infer<C[N][M]["result"]>>
      : z.infer<C[N][M]["result"]> | Promise<z.infer<C[N][M]["result"]>>;
  };
};

export type Remote<C extends Contract> = Methods<C, true>;
export type Handlers<C extends Contract> = Methods<C, false>;

const request = z.object({
  namespace: z.string(),
  method: z.string(),
  args: z.array(z.unknown()),
});
const reply = z.discriminatedUnion("ok", [
  z.object({ ok: z.literal(true), value: z.unknown() }),
  z.object({
    ok: z.literal(false),
    code: z.enum(["INVALID", "UNKNOWN", "FAILED"]),
    message: z.string(),
  }),
]);

export type Request = z.infer<typeof request>;
export type Reply = z.infer<typeof reply>;
export type Call = (input: Request, ack: (response: Reply) => void) => void;

function own<T>(table: Record<string, T>, key: string) {
  return key !== "then" && Object.hasOwn(table, key) ? table[key] : undefined;
}

export function listener<C extends Contract>(contract: C, handlers: Handlers<C>): Call {
  async function dispatch(input: unknown): Promise<Reply> {
    const parsed = request.safeParse(input);
    if (!parsed.success) return { ok: false, code: "INVALID", message: "Invalid request" };
    const { namespace, method, args } = parsed.data;
    const methods = own(contract, namespace);
    const group = own(handlers as Handlers<Contract>, namespace);
    const schema = methods && own(methods, method);
    const run = group && own(group, method);
    if (!schema || typeof run !== "function") {
      return { ok: false, code: "UNKNOWN", message: "Unknown method" };
    }
    const params = schema.args.safeParse(args);
    if (!params.success) return { ok: false, code: "INVALID", message: "Invalid arguments" };
    const value = await run(...params.data);
    return { ok: true, value: schema.result.parse(value) };
  }

  return async (input, ack) => {
    if (typeof ack !== "function") return;
    const response = await dispatch(input).catch(() => ({
      ok: false, code: "FAILED", message: "Call failed",
    } as const));
    ack(response);
  };
}

export function remote<C extends Contract>(
  contract: C,
  send: (input: Request) => Promise<unknown>,
): Remote<C> {
  const api = Object.create(null);
  for (const [namespace, methods] of Object.entries(contract)) {
    if (namespace === "then") throw new Error("Reserved namespace");
    const group = api[namespace] = Object.create(null);
    for (const [method, schema] of Object.entries(methods)) {
      if (method === "then") throw new Error("Reserved method");
      group[method] = async (...args: unknown[]) => {
        const response = reply.parse(await send({
          namespace, method, args: schema.args.parse(args),
        }));
        if (!response.ok) {
          throw Object.assign(new Error(response.message), { code: response.code });
        }
        return schema.result.parse(response.value);
      };
    }
  }
  return api as Remote<C>;
}
