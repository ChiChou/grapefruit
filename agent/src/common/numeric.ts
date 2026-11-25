export function parse(text: string, boolean = false) {
  const value = text.trim();
  if (boolean) {
    if (!["0", "1", "true", "false"].includes(value)) throw new Error("Enter true, false, 0 or 1 for a boolean value");
    return { kind: "boolean", value: value === "1" || value === "true" } as const;
  }
  if (/^[+-]?\d+$/.test(value)) {
    const negative = value.startsWith("-");
    const digits = value.replace(/^[+-]?0*/, "") || "0";
    const exceeds = (bound: string) => digits.length > bound.length || (digits.length === bound.length && digits > bound);
    if (exceeds(negative ? "9223372036854775808" : "18446744073709551615")) throw new Error("Integer is outside the 64-bit range");
    return { kind: !negative && exceeds("9223372036854775807") ? "unsigned" : "integer", value: negative && digits !== "0" ? `-${digits}` : digits } as const;
  }
  if (!/^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(value) || !Number.isFinite(Number(value)))
    throw new Error("Enter a finite decimal number");
  return { kind: "real", value: Number(value) } as const;
}
