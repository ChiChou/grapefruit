import Java from "frida-java-bridge";

export function field(
  value: Java.Wrapper,
  ...names: string[]
): Java.Wrapper | null {
  for (const name of names) {
    for (let cls = value.getClass(); cls; cls = cls.getSuperclass()) {
      try {
        const member = cls.getDeclaredField(name);
        member.setAccessible(true);
        return cast(member.get(value));
      } catch {}
    }
  }
  return null;
}

export function cast(value: Java.Wrapper | null): Java.Wrapper | null {
  return value ? Java.cast(value, Java.use(value.$className)) : null;
}

export function items(value: Java.Wrapper): Java.Wrapper[] {
  const result: Java.Wrapper[] = [];
  const iterator = value.iterator();
  while (iterator.hasNext() && result.length < 4096)
    result.push(cast(iterator.next())!);
  return result;
}

export function id(value: Java.Wrapper): string {
  return String(Java.use("java.lang.System").identityHashCode(value));
}
