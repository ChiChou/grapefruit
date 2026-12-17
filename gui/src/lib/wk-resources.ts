const types = ["fetch", "xmlhttprequest", "script", "img", "link", "css", "other"] as const;

export const script = `(() => {
  const types = ${JSON.stringify(types)};
  const groups = types.map(() => [0, 0, 0]);
  for (const entry of performance.getEntriesByType("resource")) {
    const index = types.indexOf(entry.initiatorType);
    const group = groups[index < 0 ? types.length - 1 : index];
    group[0]++;
    group[1] += entry.duration;
    group[2] = Math.max(group[2], entry.duration);
  }
  return JSON.stringify(groups);
})()`;

export function timings(result: unknown) {
  const invalid = new Error("Invalid resource timing response");
  if (typeof result !== "string" || result.length > 2048) throw invalid;
  const groups = JSON.parse(result);
  if (!Array.isArray(groups) || groups.length !== types.length) throw invalid;
  return types.flatMap((type, i) => {
    const row = groups[i];
    if (!Array.isArray(row) || row.length !== 3 || !Number.isSafeInteger(row[0]) ||
      row.some(n => !Number.isFinite(n) || n < 0)) throw invalid;
    const [count, total, max] = row;
    return count ? [{ type, count, mean: total / count, max }] : [];
  });
}
