import type { Definition } from "@/common/hooks/targets.js";

export function target(address: NativePointer, callbacks: InvocationListenerCallbacks): Definition;
export function target(label: string, address: NativePointer, callbacks: InvocationListenerCallbacks): Definition;
export function target(first: string | NativePointer, second: NativePointer | InvocationListenerCallbacks, third?: InvocationListenerCallbacks): Definition {
  const address = typeof first === "string" ? second as NativePointer : first;
  const callbacks = (typeof first === "string" ? third : second) as InvocationListenerCallbacks;
  const label = typeof first === "string" ? first : DebugSymbol.fromAddress(address).name ?? address.toString();
  return { id: label, label, install: () => [Interceptor.attach(address, callbacks)] };
}
