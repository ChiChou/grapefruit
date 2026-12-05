import { archive } from "../analysis/archive";
import { analyze } from "./engine";
import { format, type Progress, type Row } from "./types";
self.onmessage = async ({ data }: MessageEvent<{ data: ArrayBuffer; archive: boolean; name: string }>) => {
  let done = 0;
  let total = 1;
  const send = (value: Partial<Progress>) => self.postMessage({ done, total, ...value });
  try {
    const zip = data.archive ? archive(data.data) : undefined;
    const entries = zip?.lists.contents?.filter((item) => !item.directory) ?? [{ id: "file", name: data.name }];
    total = entries.length;
    for (const entry of entries) {
      send({ current: entry.name });
      let row: Row | undefined;
      try {
        const bytes = zip ? await zip.extract!(entry) : data.data;
        const kind = format(bytes);
        if (kind) {
          row = { id: entry.id, name: entry.name, format: kind };
          row.report = await analyze(bytes);
        } else if (!zip) row = { id: entry.id, name: entry.name, format: "Unknown", unsupported: true };
      } catch (error) {
        row = { ...(row ?? { id: entry.id, name: entry.name, format: "Unknown" }), error: String(error) };
      }
      done++;
      send({ row });
    }
    send({ complete: true });
  } catch (error) { send({ error: String(error), complete: true }); }
};
