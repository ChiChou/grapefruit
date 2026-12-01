export interface DexClass {
  addr: string;
  name: string;
  superclass: string;
  size: number;
  methods: DexMethod[];
  fields: DexField[];
}

export interface DexMethod {
  addr: string;
  index: number;
  flags: string;
  signature: string;
  name: string;
}

export interface DexField {
  addr: string;
  flags: string;
  signature: string;
  name: string;
}

export function parseIc(text: string): DexClass[] {
  const classes: DexClass[] = [];
  let current: DexClass | null = null;

  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    if (trimmed.includes(" class ") && trimmed.includes(" :: ")) {
      const classMatch = trimmed.match(
        /^(0x[0-9a-f]+)\s+\[.*?\]\s+(\d+)\s+java\s+class\s+\d+\s+(\S+)\s+::\s+(\S+)/,
      );
      if (classMatch) {
        current = {
          addr: classMatch[1],
          size: parseInt(classMatch[2], 10),
          name: classMatch[3],
          superclass: classMatch[4],
          methods: [],
          fields: [],
        };
        classes.push(current);
      }
      continue;
    }

    if (!current) continue;

    const methodMatch = trimmed.match(
      /^(0x[0-9a-f]+)\s+java\s+method\s+(\d+)\s+(\S+)\s+(\S+)/,
    );
    if (methodMatch) {
      const signature = methodMatch[4];
      const nameMatch = signature.match(/\.method\.([^(]+)/);
      current.methods.push({
        addr: methodMatch[1],
        index: parseInt(methodMatch[2], 10),
        flags: methodMatch[3],
        signature,
        name: nameMatch ? nameMatch[1] : signature,
      });
      continue;
    }

    const fieldMatch = trimmed.match(
      /^(0x[0-9a-f]+)\s+java\s+var\s+\d+\s+(\S+)\s+(\S+)/,
    );
    if (fieldMatch) {
      const sig = fieldMatch[3];
      const nameMatch = sig.match(/\.sfield_(.+?):|\.ifield_(.+?):/);
      current.fields.push({
        addr: fieldMatch[1],
        flags: fieldMatch[2],
        signature: sig,
        name: nameMatch ? (nameMatch[1] ?? nameMatch[2]) : sig,
      });
    }
  }

  return classes;
}

