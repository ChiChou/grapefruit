import Java from "frida-java-bridge";
import { hook, type HookCallback } from "@/common/hooks/java.js";
import type { Definition } from "@/common/hooks/targets.js";

export function target(method: Java.Method | Java.MethodDispatcher, fn: HookCallback): Definition[] {
  const overloads = "overloads" in method ? method.overloads : [method];
  return overloads.map((method) => {
    const label = `${method.holder.$className}.${method.methodName}(${method.argumentTypes.map((arg) => arg.className).join(", ")})`;
    return { id: label, label, install: () => {
      let listener!: InvocationListener;
      Java.performNow(() => { listener = hook(method, fn); });
      return [{ detach() { Java.performNow(() => listener.detach()); } }];
    } };
  });
}
