import { writeFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { Evidence, integer } from "./lib/evidence.ts";

export async function run(argv: string[]) {
  const { values, positionals } = parseArgs({ args: argv, allowPositionals: true, options: {
    project: { type: "string" }, device: { type: "string", short: "d" },
    identifier: { type: "string" }, bundle: { type: "string", short: "b" },
    offset: { type: "string" }, limit: { type: "string" }, before: { type: "string" }, after: { type: "string" },
    id: { type: "string" }, output: { type: "string" }, format: { type: "string" },
    json: { type: "boolean" }, help: { type: "boolean", short: "h" },
  } });
  if (values.help) {
    console.log(`Read saved evidence without a server, daemon, or connected device.

  igf evidence list [KIND] [--device ID] [--identifier ID] [--limit 50] [--offset N] [--output FILE]
  igf evidence query KIND --device ID --identifier ID [--limit 50] [--before ID] [--after ID]
  igf evidence export KIND --device ID --identifier ID --output FILE [--format json|har]
  igf evidence attachment KIND --device ID --identifier ID --id ID --output FILE

Kinds: hooks, crypto, http, nsurl, jni, flutter, xpc, privacy, hermes.
--bundle is an alias for --identifier. --project defaults to PROJECT_DIR or .igf.
Query returns previews capped at 256 KiB; export preserves full text and JSON.
Binary data is exported separately with attachment. Existing files are never overwritten.
Query and export default to 50 records (maximum 1000), newest first.
Pass nextBefore as --before to continue paging. HTTP rows may update in place;
re-query after capture stop to retrieve their final state. HAR supports http and nsurl.
`);
    return;
  }
  const [command, action = "list", kind, ...extra] = positionals;
  if (command !== "evidence" || extra.length || !["list", "ls", "query", "export", "attachment"].includes(action)) throw new Error("Invalid evidence command; run igf evidence --help");
  if (action !== "list" && action !== "ls" && values.offset !== undefined) throw new Error("--offset requires evidence list");
  if (action !== "list" && action !== "ls" && !kind) throw new Error("An evidence kind is required");
  if (values.bundle && values.identifier && values.bundle !== values.identifier) throw new Error("--bundle and --identifier disagree");
  const query = {
    device: values.device ?? "", identifier: values.identifier ?? values.bundle ?? "",
    limit: values.limit === undefined ? undefined : integer(values.limit, "--limit", 1000),
    before: values.before === undefined ? undefined : integer(values.before, "--before"),
    after: values.after === undefined ? undefined : integer(values.after, "--after"),
  };
  const evidence = new Evidence(values.project ?? process.env.PROJECT_DIR ?? ".igf");
  try {
    let result: unknown;
    switch (action) {
      case "ls": case "list": {
        const page = evidence.list(query.limit, {
          kind, device: query.device, identifier: query.identifier,
          offset: values.offset === undefined || values.offset === "0" ? 0 : integer(values.offset, "--offset"),
        });
        if (values.output !== undefined) {
          await writeFile(values.output, JSON.stringify(page, null, 2) + "\n", { flag: "wx" });
        }
        result = page;
        break;
      }
      case "query": result = evidence.query(kind, query); break;
      case "export": result = await evidence.export(kind, query, values.output ?? "", values.format); break;
      case "attachment": result = await evidence.attachment(kind, query, integer(values.id, "--id"), values.output ?? ""); break;
    }
    console.log(JSON.stringify(result, null, 2));
  } finally { evidence.close(); }
}
