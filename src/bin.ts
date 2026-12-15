import { help, run } from "./ctl.ts";

const argv = process.argv.slice(2);
const valueOpts = new Set([
  "-L", "--label", "-s", "--session", "-d", "--device", "--platform",
  "-b", "--bundle", "--pid", "-n", "--name", "--frida", "--host",
  "--socket", "--origin", "--port", "--project", "--identifier", "--limit", "--before", "--after",
  "--output", "--format", "--id",
]);
let command: string | undefined;
let commandIndex = -1;
for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (!arg.startsWith("-")) { command = arg; commandIndex = i; break; }
  if (valueOpts.has(arg)) i++;
}

async function main() {
  if (command === "mcp") {
    const { run } = await import("./mcp.ts");
    await run(argv.filter((_, index) => index !== commandIndex));
  } else if (command === "serve" && (argv.includes("--help") || argv.includes("-h"))) {
    console.log(`igf serve [--host HOST] [--port PORT] [--socket PATH] [--origin URL] [--project PATH] [--frida 16|17] [--no-open]

Start the web interface (default http://127.0.0.1:31337).
--socket PATH listens on a Unix socket instead of TCP and requires --origin URL.
--origin URL sets the exact browser origin behind a reverse proxy.

Warning: non-loopback hosts expose unauthenticated device and project access.`);
  } else if (command === "serve") {
    // The web server parses its options separately.
    process.argv.splice(commandIndex + 2, 1);
    await import("./index.ts");
  } else if (!command && (argv.length === 0 || argv.includes("--help") || argv.includes("-h"))) {
    help();
  } else {
    await run(argv, command);
  }
}

main().catch((error) => {
  console.error(JSON.stringify({ error: error instanceof Error ? error.message : String(error) }));
  process.exitCode = 1;
});
