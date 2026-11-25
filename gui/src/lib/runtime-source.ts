export function bundlePath(value: string | null | undefined): string | undefined {
  if (!value) return;
  if (value.startsWith("/")) return value;
  try {
    const url = new URL(value);
    if (url.protocol === "file:" && (!url.hostname || url.hostname === "localhost"))
      return decodeURIComponent(url.pathname);
  } catch { /* The runtime may report an asset or development-server URL. */ }
}
