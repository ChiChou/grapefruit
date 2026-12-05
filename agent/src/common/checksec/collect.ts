// A failed optional observation must not discard the readable module header.
export function collect(errors: string[]) {
  return <T>(label: string, read: () => T): T | undefined => {
    try { return read(); }
    catch (error) { errors.push(`${label}: ${String(error)}`); return undefined; }
  };
}
