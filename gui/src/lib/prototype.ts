export interface CType { c: string; type: string; name: string }
export interface Prototype { name: string; returns: CType; args: CType[]; variadic: boolean; source: string }
export interface Diagnostic { message: string; start: number; end: number }
export type Aliases = Record<string, string>;

export const types: Aliases = {
  void: "void", char: "char", "signed char": "int8", "unsigned char": "uint8",
  short: "int16", "short int": "int16", "signed short": "int16", "signed short int": "int16",
  "unsigned short": "uint16", "unsigned short int": "uint16", int: "int", signed: "int", "signed int": "int",
  unsigned: "uint", "unsigned int": "uint", long: "long", "long int": "long", "signed long": "long", "signed long int": "long",
  "unsigned long": "ulong", "unsigned long int": "ulong", "long long": "int64", "long long int": "int64",
  "signed long long": "int64", "signed long long int": "int64", "unsigned long long": "uint64", "unsigned long long int": "uint64",
  float: "float", double: "double", _Bool: "bool", bool: "bool",
  int8_t: "int8", uint8_t: "uint8", int16_t: "int16", uint16_t: "uint16", int32_t: "int32", uint32_t: "uint32", int64_t: "int64", uint64_t: "uint64",
  size_t: "size_t", ssize_t: "ssize_t", intptr_t: "ssize_t", uintptr_t: "size_t", ptrdiff_t: "ssize_t",
  pid_t: "int", uid_t: "uint", gid_t: "uint", id: "id", SEL: "pointer", Class: "pointer",
};

export const cTypes: Aliases = {
  pointer: "void *", uint: "unsigned int", ulong: "unsigned long", int8: "int8_t", uint8: "uint8_t",
  int16: "int16_t", uint16: "uint16_t", int32: "int32_t", uint32: "uint32_t", int64: "int64_t", uint64: "uint64_t",
};

const normalize = (text: string) => text.replace(/\b(const|volatile|restrict|__restrict|__restrict__)\b/g, "").replace(/\s*\*\s*/g, " * ").trim().replace(/\s+/g, " ");
const keywords = new Set("auto break case char const continue default do double else enum extern float for goto if inline int long register restrict return short signed sizeof static struct switch typedef union unsigned void volatile while _Bool _Atomic _Complex".split(" "));
interface Token { value: string; start: number; end: number }

export function parse(source: string, aliases: Aliases = {}, expected?: string): { value?: Prototype; error?: Diagnostic } {
  const known = { ...types, ...Object.fromEntries(Object.entries(aliases).map(([c, type]) => [normalize(c), type])) };
  const fail = (message: string, tokens: Token[]): never => { throw { message, start: tokens[0]?.start ?? source.length, end: tokens.at(-1)?.end ?? source.length + 1 } satisfies Diagnostic; };
  const text = (tokens: Token[]) => source.slice(tokens[0]?.start ?? 0, tokens.at(-1)?.end ?? 0).trim();
  try {
    const tokens: Token[] = [];
    const lex = /\s+|\/\*[\s\S]*?\*\/|\/\/[^\n]*|[A-Za-z_]\w*|\d+|\.\.\.|[*,();[\]]/gy;
    let offset = 0;
    while (offset < source.length) {
      lex.lastIndex = offset;
      const match = lex.exec(source);
      if (!match) fail("Unexpected character", [{ value: source[offset], start: offset, end: offset + 1 }]);
      const value = match![0];
      if (!/^\s|^\//.test(value)) tokens.push({ value, start: offset, end: offset + value.length });
      offset += value.length;
    }
    const words = (items: Token[]) => items.map((token) => token.value).join(" ");
    const split = (items: Token[]): Token[][] => {
      if (!items.length) return [];
      const groups: Token[][] = [[]];
      const stack: string[] = [];
      for (const token of items) {
        if (token.value === "(" || token.value === "[") stack.push(token.value);
        if (token.value === ")" || token.value === "]") {
          if (stack.pop() !== (token.value === ")" ? "(" : "[")) fail("Unmatched delimiter", [token]);
        }
        if (token.value === "," && !stack.length) { if (!groups.at(-1)!.length) fail("Expected a parameter", [token]); groups.push([]); }
        else groups.at(-1)!.push(token);
      }
      if (stack.length) fail("Unclosed delimiter", items);
      if (!groups.at(-1)!.length) fail("Expected a parameter after comma", items.slice(-1));
      return groups;
    };
    const type = (items: Token[], named: boolean): CType => {
      if (!items.length) fail("Expected a C type", items);
      let part = [...items], name = "", array = false;
      const callback = part.findIndex((token) => token.value === "(");
      if (callback >= 0) {
        const tail = part.slice(callback);
        const close = tail.findIndex((token) => token.value === ")");
        if (!named || tail[1]?.value !== "*" || ![2, 3].includes(close) || close === 3 && !/^[A-Za-z_]\w*$/.test(tail[2].value) || tail[close + 1]?.value !== "(" || tail.at(-1)?.value !== ")") fail("Expected a function pointer: return_type (*name)(parameters)", tail);
        if (close === 3 && keywords.has(tail[2].value)) fail("Expected a callback name, not a C keyword", [tail[2]]);
        type(part.slice(0, callback), false);
        parameters(tail.slice(close + 2, -1));
        return { c: text(items), type: "pointer", name: close === 3 ? tail[2].value : "" };
      }
      const bracket = part.findIndex((token) => token.value === "[");
      if (bracket >= 0) {
        const suffix = words(part.slice(bracket));
        if (!named || !/^\[\s*(?:\d+\s*)?\]$/.test(suffix)) fail("Only one-dimensional array parameters are supported", part.slice(bracket));
        part = part.slice(0, bracket); array = true;
      }
      let key = normalize(words(part));
      const recognized = (value: string) => value in known || /^(struct|union|enum) [A-Za-z_]\w*(?: \*)+$/.test(value) || / \*$/.test(value) && value.replace(/(?: \*)+$/, "") in known;
      if (named && !recognized(key) && /^[A-Za-z_]\w*$/.test(part.at(-1)!.value)) {
        name = part.pop()!.value;
        if (keywords.has(name)) fail("Expected a parameter name, not a C keyword", items.slice(-1));
        key = normalize(words(part));
      }
      const base = key.replace(/(?: \*)+$/, "");
      const pointer = base !== key || array;
      if (!recognized(key) && !(pointer && /^(struct|union|enum) [A-Za-z_]\w*$/.test(base))) fail(key ? `Unknown or unsupported C type: ${key}` : "Expected a C type", part.length ? part : items);
      let mapped = known[key];
      if (pointer && (!mapped || array)) mapped = base === "char" && (array && key === "char" || !array && key === "char *") ? "char *" : "pointer";
      if (!mapped) fail(`Unsupported by-value type: ${key}`, part);
      return { c: text(part) + (array ? " *" : ""), type: mapped, name };
    };
    const parameters = (items: Token[]) => {
      const parts = split(items);
      if (parts.length === 1 && words(parts[0]) === "void") return { args: [], variadic: false };
      let variadic = false;
      const args: CType[] = [];
      parts.forEach((part, index) => {
        if (words(part) === "...") {
          if (index === 0 || index !== parts.length - 1) fail("Ellipsis must follow the last fixed parameter", part);
          variadic = true; return;
        }
        const arg = type(part, true);
        if (arg.type === "void") fail("void must be the only parameter", part);
        if (arg.name && args.some((other) => other.name === arg.name)) fail(`Duplicate parameter: ${arg.name}`, part);
        args.push(arg);
      });
      return { args, variadic };
    };
    if (tokens.at(-1)?.value === ";") tokens.pop();
    const open = tokens.findIndex((token) => token.value === "(");
    if (open < 2 || tokens.at(-1)?.value !== ")") fail("Expected return_type function_name(parameters);", tokens);
    const name = tokens[open - 1];
    if (!/^[A-Za-z_]\w*$/.test(name.value)) fail("Expected a function name", [name]);
    if (keywords.has(name.value)) fail("Expected a function name, not a C keyword", [name]);
    if (expected && name.value !== expected) fail(`Expected function name ${expected}`, [name]);
    const returns = type(tokens.slice(0, open - 1), false);
    const result = parameters(tokens.slice(open + 1, -1));
    return { value: { name: name.value, returns, ...result, source } };
  } catch (error) { return { error: error as Diagnostic }; }
}
