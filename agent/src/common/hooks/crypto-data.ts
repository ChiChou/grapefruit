export interface CryptoCaptureConfig {
  raw: boolean;
}

let raw = false;

export function config(next?: Partial<CryptoCaptureConfig>): CryptoCaptureConfig {
  if (next?.raw !== undefined) raw = next.raw;
  return { raw };
}

export function emit(
  message: unknown,
  read: () => ArrayBuffer | null,
): void {
  if (!raw) {
    send(message);
    return;
  }

  const value = read();
  if (value) send(message, value);
  else send(message);
}
