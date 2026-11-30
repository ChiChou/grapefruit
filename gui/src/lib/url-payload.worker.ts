export {};

self.onmessage = async ({ data }: MessageEvent<{ code: string; scheme: string }>) => {
  try {
    const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
    const value = await new AsyncFunction("scheme", `"use strict";\n${data.code}`)(data.scheme);
    if (typeof value !== "string") throw new Error("Return a URL string.");
    if (value.length > 1024 * 1024) throw new Error("Generated URL exceeds 1 MiB.");
    self.postMessage({ value });
  } catch (error) {
    self.postMessage({ error: error instanceof Error ? error.message : String(error) });
  }
};
