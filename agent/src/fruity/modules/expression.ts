import ObjC from "frida-objc-bridge";

export type Family = "predicate" | "expression";
export type Detail = "compact" | "standard" | "deep";
export type NodeKind = Family | "value" | "reference";
export interface Node {
  id: number;
  edge: string;
  kind: NodeKind;
  type: string;
  label: string;
  detail?: string;
  behavior?: "key-path" | "function" | "block";
  children: Node[];
  omitted?: number;
}
export interface Tree {
  source: string;
  family: Family;
  root: Node;
  nodes: number;
  truncated: boolean;
  limits: { depth: number; nodes: number; children: number; text: number };
}

const presets: Record<Detail, Tree["limits"]> = {
  compact: { depth: 4, nodes: 100, children: 12, text: 160 },
  standard: { depth: 7, nodes: 300, children: 40, text: 320 },
  deep: { depth: 10, nodes: 800, children: 100, text: 640 },
};
const expressionTypes: Record<number, string> = {
  0: "Constant", 1: "Evaluated object", 2: "Variable", 3: "Key path", 4: "Function",
  5: "Union set", 6: "Intersect set", 7: "Minus set", 13: "Subquery", 14: "Aggregate",
  15: "Any key", 19: "Block", 20: "Conditional",
};
const compoundTypes = ["NOT", "AND", "OR"];
const modifiers = ["direct", "ALL", "ANY"];
const operators: Record<number, string> = {
  0: "<", 1: "<=", 2: ">", 3: ">=", 4: "==", 5: "!=", 6: "MATCHES", 7: "LIKE", 8: "BEGINSWITH",
  9: "ENDSWITH", 10: "IN", 11: "custom selector", 99: "CONTAINS", 100: "BETWEEN",
};
let owned = 0;
export const internal = () => owned > 0;

function cls(value: ObjC.Object, name: string) {
  for (let current: ObjC.Object | null = value.$class; current; current = current.$superClass) {
    if (current.$className === name) return true;
  }
  return false;
}

function method(value: ObjC.Object, selector: string, ...args: unknown[]) {
  const fn = value[`${value.$kind === "class" ? "+" : "-"} ${selector}`];
  if (typeof fn !== "function") throw new Error(`${value.$className} does not respond to ${selector}`);
  return fn(...args) as unknown;
}

function optional(value: ObjC.Object, selector: string) {
  try { return method(value, selector); } catch { return undefined; }
}

function object(value: unknown): ObjC.Object | undefined {
  if (!value || typeof value !== "object" || !("handle" in value)) return;
  const result = value as ObjC.Object;
  return result.handle.isNull() ? undefined : result;
}

function build(root: ObjC.Object, source: string, family: Family, detail: Detail): Tree {
  const limits = presets[detail];
  const seen = new Map<string, number>();
  let serial = 0, truncated = false;
  const clip = (value: unknown) => {
    let text: string;
    try { text = String(value); } catch { text = "<unavailable>"; }
    return text.length > limits.text ? `${text.slice(0, limits.text)}…` : text;
  };
  const summary = (value: unknown) => {
    const item = object(value);
    if (!item) return clip(value ?? "nil");
    return `${item.$className}: ${clip(item)}`;
  };
  const reserve = (value: ObjC.Object, edge: string, kind: NodeKind, label: string, depth: number): Node => {
    const key = value.handle.toString();
    const previous = seen.get(key);
    if (previous !== undefined) return { id: ++serial, edge, kind: "reference", type: value.$className, label: `Reference to #${previous}`, children: [] };
    const node: Node = { id: ++serial, edge, kind, type: value.$className, label, children: [] };
    seen.set(key, node.id);
    if (depth >= limits.depth) { node.omitted = 1; truncated = true; }
    return node;
  };
  const leaf = (edge: string, value: unknown, type = "value"): Node => ({ id: ++serial, edge, kind: "value", type, label: summary(value), children: [] });
  const add = (parent: Node, child: Node | undefined) => {
    if (!child) return;
    if (serial > limits.nodes) { truncated = true; parent.omitted = (parent.omitted ?? 0) + 1; return; }
    parent.children.push(child);
  };
  const array = (parent: Node, value: unknown, edge: string, depth: number, visit: (value: ObjC.Object, edge: string, depth: number) => Node) => {
    let list = object(value);
    if (!list) return;
    if (!list.$methods.includes("- objectAtIndex:")) list = object(optional(list, "allObjects")) ?? object(optional(list, "allValues"));
    if (!list) { add(parent, leaf(edge, value)); return; }
    let count = 0;
    try { count = Number(method(list, "count")); } catch { add(parent, leaf(edge, list)); return; }
    const shown = Math.min(count, limits.children);
    for (let index = 0; index < shown && serial < limits.nodes; index++) {
      let item: ObjC.Object | undefined;
      try { item = object(method(list, "objectAtIndex:", index)); } catch { add(parent, leaf(edge, list)); return; }
      if (item) add(parent, visit(item, `${edge}[${index}]`, depth));
    }
    if (shown < count) { parent.omitted = (parent.omitted ?? 0) + count - shown; truncated = true; }
  };
  const expression = (value: ObjC.Object, edge: string, depth: number): Node => {
    const raw = Number(optional(value, "expressionType"));
    const type = Number.isFinite(raw) ? raw : -1;
    const label = expressionTypes[type] ?? `Expression type ${type}`;
    const node = reserve(value, edge, "expression", label, depth);
    if (node.kind === "reference" || depth >= limits.depth || serial >= limits.nodes) return node;
    const child = (selector: string, name: string) => {
      const next = object(optional(value, selector));
      if (next) add(node, cls(next, "NSPredicate") ? predicate(next, name, depth + 1) : cls(next, "NSExpression") ? expression(next, name, depth + 1) : leaf(name, next));
    };
    switch (type) {
      case 0: add(node, leaf("value", optional(value, "constantValue"))); break;
      case 2: node.detail = clip(optional(value, "variable")); break;
      case 3: node.detail = clip(optional(value, "keyPath")); node.behavior = "key-path"; break;
      case 4:
        node.behavior = "function";
        node.detail = clip(optional(value, "function"));
        child("operand", "receiver");
        array(node, optional(value, "arguments"), "argument", depth + 1, expression);
        break;
      case 5: case 6: case 7:
        child("leftExpression", "left"); child("rightExpression", "right"); break;
      case 13:
        child("collection", "collection"); child("predicate", "predicate"); break;
      case 14:
        array(node, optional(value, "collection"), "item", depth + 1, expression); break;
      case 19: node.behavior = "block"; break;
      case 20:
        child("predicate", "condition"); child("trueExpression", "true"); child("falseExpression", "false"); break;
    }
    return node;
  };
  const predicate = (value: ObjC.Object, edge: string, depth: number): Node => {
    const format = clip(optional(value, "predicateFormat") ?? value);
    let label = "Predicate";
    if (cls(value, "NSCompoundPredicate")) {
      const type = Number(optional(value, "compoundPredicateType"));
      label = compoundTypes[type] ?? `Compound ${type}`;
    } else if (cls(value, "NSComparisonPredicate")) {
      const op = Number(optional(value, "predicateOperatorType"));
      const modifier = Number(optional(value, "comparisonPredicateModifier"));
      label = `${modifiers[modifier] ?? modifier} ${operators[op] ?? op}`;
    }
    const node = reserve(value, edge, "predicate", label, depth);
    node.detail = format;
    if (node.kind === "reference" || depth >= limits.depth || serial >= limits.nodes) return node;
    if (cls(value, "NSCompoundPredicate")) {
      array(node, optional(value, "subpredicates"), "predicate", depth + 1, predicate);
    } else if (cls(value, "NSComparisonPredicate")) {
      const left = object(optional(value, "leftExpression"));
      const right = object(optional(value, "rightExpression"));
      if (left) add(node, expression(left, "left", depth + 1));
      if (right) add(node, expression(right, "right", depth + 1));
      const selector = optional(value, "customSelector");
      if (selector) add(node, leaf("selector", ObjC.selectorAsString(selector as NativePointer)));
    }
    return node;
  };
  const tree = family === "predicate" ? predicate(root, "root", 0) : expression(root, "root", 0);
  return { source, family, root: tree, nodes: Math.min(serial, limits.nodes), truncated, limits };
}

export function parse(source: string, family: Family, detail: Detail = "standard"): Tree {
  if (!ObjC.available) throw new Error("Objective-C runtime is unavailable");
  const text = source.trim();
  if (!text) throw new Error("Enter a predicate or expression");
  if (text.length > 4096) throw new Error("Input exceeds the 4,096 character limit");
  if (!(family in { predicate: true, expression: true })) throw new Error("Unsupported Foundation expression family");
  if (!(detail in presets)) throw new Error("Unsupported detail level");
  owned++;
  try {
    const value = ObjC.classes.NSString.stringWithString_(text);
    const args = ObjC.classes.NSArray.array();
    const cls = ObjC.classes[family === "predicate" ? "NSPredicate" : "NSExpression"];
    const selector = family === "predicate" ? "+ predicateWithFormat:argumentArray:" : "+ expressionWithFormat:argumentArray:";
    const root = object(cls[selector](value, args));
    if (!root) throw new Error("Foundation returned no object");
    return build(root, text, family, detail);
  } catch (error) {
    throw new Error(`Could not parse ${family}: ${String(error)}`);
  } finally {
    owned--;
  }
}
