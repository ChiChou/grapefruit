import ObjC from "frida-objc-bridge";
import type { Definition, Target } from "@/common/hooks/targets.js";
import { methods } from "@/common/hooks/targets.js";
import { bt } from "@/common/hooks/context.js";
import { target } from "./target.js";
import { internal } from "../modules/expression.js";

type State = InvocationContext & { expressionSkip?: boolean; expressionClass?: string; expressionFormat?: string; expressionStack?: string[] };
const clip = (value: string) => value.length > 512 ? `${value.slice(0, 512)}…` : value;
const text = (pointer: NativePointer) => {
  try { return pointer.isNull() ? undefined : clip(new ObjC.Object(pointer).toString()); } catch { return undefined; }
};

function creation(): Target[] {
  const selectors: [string, string, number?][] = [
    ["NSPredicate", "+ predicateWithFormat:argumentArray:", 2],
    ["NSPredicate", "+ predicateWithValue:"],
    ["NSPredicate", "+ predicateWithBlock:"],
    ["NSPredicate", "- initWithCoder:"],
    ["NSPredicate", "- predicateWithSubstitutionVariables:"],
    ["NSExpression", "+ expressionWithFormat:argumentArray:", 2],
    ["NSExpression", "+ expressionForConstantValue:"],
    ["NSExpression", "+ expressionForEvaluatedObject"],
    ["NSExpression", "+ expressionForVariable:"],
    ["NSExpression", "+ expressionForKeyPath:"],
    ["NSExpression", "+ expressionForFunction:arguments:"],
    ["NSExpression", "+ expressionForAggregate:"],
    ["NSExpression", "+ expressionForUnionSet:with:"],
    ["NSExpression", "+ expressionForIntersectSet:with:"],
    ["NSExpression", "+ expressionForMinusSet:with:"],
    ["NSExpression", "+ expressionForSubquery:usingIteratorVariable:predicate:"],
    ["NSExpression", "+ expressionForFunction:selectorName:arguments:"],
    ["NSExpression", "+ expressionForAnyKey"],
    ["NSExpression", "+ expressionForBlock:arguments:"],
    ["NSExpression", "+ expressionForConditional:trueExpression:falseExpression:"],
    ["NSExpression", "- initWithCoder:"],
    ["NSComparisonPredicate", "+ predicateWithLeftExpression:rightExpression:modifier:type:options:"],
    ["NSComparisonPredicate", "+ predicateWithLeftExpression:rightExpression:customSelector:"],
    ["NSCompoundPredicate", "+ andPredicateWithSubpredicates:"],
    ["NSCompoundPredicate", "+ orPredicateWithSubpredicates:"],
    ["NSCompoundPredicate", "+ notPredicateWithSubpredicate:"],
  ];
  return selectors.flatMap(([name, selector, formatArg]): Target[] => {
    const cls = ObjC.classes[name], method = cls?.[selector];
    if (!method) return [];
    const symbol = `${selector[0]}[${name} ${selector.slice(2)}]`;
    return [target(symbol, method.implementation, {
      onEnter(args) {
        const state = this as State;
        state.expressionSkip = internal();
        if (state.expressionSkip) return;
        state.expressionFormat = formatArg === undefined ? undefined : text(args[formatArg]);
        state.expressionStack = bt(this.context);
      },
      onLeave(retval) {
        const state = this as State;
        if (state.expressionSkip) return;
        let result: string | undefined;
        const family = name.includes("Predicate") ? "predicate" : "expression";
        try {
          const value = new ObjC.Object(retval);
          result = retval.isNull() ? "nil" : `${value.$className} ${retval}`;
          state.expressionFormat ??= family === "predicate" ? text(value.predicateFormat().handle) : clip(value.toString());
        } catch { result = retval.toString(); }
        send({ subject: "hook", category: "expression", symbol, dir: "leave", line: state.expressionFormat ?? result, backtrace: state.expressionStack, extra: { phase: "create", family, className: name, result, source: state.expressionFormat } });
      },
    })];
  });
}

function subclass(name: string, base: string) {
  for (let current: ObjC.Object | null = ObjC.classes[name]; current; current = current.$superClass) if (current.$className === base) return true;
  return false;
}

function evaluation(): Definition[] {
  const specs = [
    { base: "NSPredicate", selector: "- evaluateWithObject:", family: "predicate" },
    { base: "NSPredicate", selector: "- evaluateWithObject:substitutionVariables:", family: "predicate" },
    { base: "NSExpression", selector: "- expressionValueWithObject:context:", family: "expression" },
  ];
  const classes = Object.values(ObjC.enumerateLoadedClassesSync()).flat();
  const seen = new Set<string>();
  return specs.flatMap(({ base, selector, family }): Definition[] => classes.flatMap((name): Definition[] => {
    if (!subclass(name, base)) return [];
    const method = ObjC.classes[name]?.[selector];
    if (!method) return [];
    const key = `${selector}:${method.implementation}`;
    if (seen.has(key)) return [];
    seen.add(key);
    const symbol = `${selector[0]}[${name} ${selector.slice(2)}]`;
    return [target(symbol, method.implementation, {
      onEnter(args) {
        const state = this as State;
        state.expressionSkip = internal();
        if (state.expressionSkip) return;
        try {
          const value = new ObjC.Object(args[0]);
          state.expressionClass = value.$className;
          state.expressionFormat = family === "predicate" ? text(value.predicateFormat().handle) : clip(value.toString());
        } catch { state.expressionClass = name; }
        state.expressionStack = bt(this.context);
      },
      onLeave(retval) {
        const state = this as State;
        if (state.expressionSkip) return;
        const result = family === "predicate" ? String(retval.toInt32() !== 0) : (() => { try { return retval.isNull() ? "nil" : `${new ObjC.Object(retval).$className} ${retval}`; } catch { return retval.toString(); } })();
        send({ subject: "hook", category: "expression", symbol, dir: "leave", line: `${state.expressionClass ?? name} evaluated to ${result}`, backtrace: state.expressionStack, extra: { phase: "evaluate", family, className: state.expressionClass ?? name, result, source: state.expressionFormat } });
      },
    })];
  }));
}

export const entries = [methods("expression/create", creation), methods("expression/evaluate", evaluation)];
