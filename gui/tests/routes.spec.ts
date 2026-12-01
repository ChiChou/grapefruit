import type { Discovery } from "../../agent/src/common/resources.ts";
import { globalNames } from "../src/lib/javascript.ts";
import { inspector } from "../../agent/src/common/console.ts";
import { createContext, runInContext } from "node:vm";
import { expect, type Locator, type Page, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { Server, type Socket } from "socket.io";
import { methods } from "../../agent/src/common/hooks/targets.ts";
import { catalog } from "../../agent/src/common/hooks/catalog.ts";

let io: Server;
let sessions: Socket[];
let calls: string[];
let modules: { name: string; path: string; base: string; size: number }[];
let requests: { key: string; args: unknown[] }[];
let processId: number;
let branchDelay = 0;
let branchError = false;
let il2cppError = false;
let il2cppVersionError = false;
let elfRows: unknown[] | undefined;
let handleRows: unknown[] = [];
let runtimeUnavailable = false;
let assetError = false;
let delays: Record<string, number> = {};
const nibFixture = readFileSync(
  new URL("./fixtures/inspection.nib", import.meta.url),
);
const controlsNibFixture = readFileSync(
  new URL("./fixtures/controls.nib", import.meta.url),
);
let nibBytes = nibFixture;
const archiveFixture = readFileSync(
  new URL("./fixtures/keyed-archive.plist", import.meta.url),
  "utf8",
);
let archiveXml = archiveFixture;
let rnArch = "bridgeless";
let resources: Discovery | undefined;
test.setTimeout(45_000);

const base = "/workspace/fruity/fixture/app/test.fixture";

async function edit(page: Page, editor: Locator, value: string) {
  await editor.focus();
  await editor.press("ControlOrMeta+KeyA");
  await page.keyboard.insertText(value);
}
async function text(editor: Locator, value: string) {
  await expect.poll(() =>
    editor.evaluate((element) =>
      element.closest(".monaco-editor")?.querySelector(".view-lines")
        ?.textContent?.replace(/\u00a0/g, " ")
    )
  ).toBe(value);
}

test.beforeEach(async ({ page }) => {
  resources = undefined;
  rnArch = "bridgeless";
  assetError = false;
  nibBytes = nibFixture;
  const uiChanges: Record<string, Record<string, unknown>> = {};
  elfRows = undefined;
  handleRows = [];
  runtimeUnavailable = false;
  let rnRecording = false;
  delays = {};
  archiveXml = archiveFixture;
  sessions = [];
  calls = [];
  requests = [];
  processId = 42;
  branchDelay = 0;
  branchError = false;
  il2cppError = false;
  il2cppVersionError = false;
  modules = [{
    name: "Fixture",
    path: "/app/Fixture",
    base: "0x1000",
    size: 4096,
  }];
  let secret = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
  let preference = Buffer.from([0, 1, 2, 3]);
  const values: Record<
    string,
    { type: string; readable: string; value: string | number }
  > = {
    Rating: { type: "number", readable: "100", value: 100 },
    Greeting: { type: "string", readable: "hello", value: "hello" },
  };
  const active = new Set<string>();
  const catalogFixture = catalog([
    {
      id: "privacy",
      children: ["location", "camera"].map((name) => ({
        id: `privacy/${name}`,
        entry: {
          start: () => {
            active.add(`privacy/${name}`);
          },
          stop: () => {
            active.delete(`privacy/${name}`);
          },
          status: () => active.has(`privacy/${name}`),
          available: () => true,
        },
      })),
    },
    {
      id: "expression",
      capture: true,
      children: ["create", "evaluate"].map((name) => ({
        id: `expression/${name}`,
        entry: {
          start: () => { active.add(`expression/${name}`); },
          stop: () => { active.delete(`expression/${name}`); },
          status: () => active.has(`expression/${name}`),
          available: () => true,
        },
      })),
    },
    methods(
      "sqlite",
      () =>
        ["sqlite3_open", "sqlite3_open_v2", "sqlite3_prepare_v2"].map((
          name,
        ) => ({
          id: name,
          label: name,
          install: () => {
            active.add(`sqlite/${name}`);
            return [{
              detach: () => {
                active.delete(`sqlite/${name}`);
              },
            }];
          },
        })),
    ),
    ...["nsurl", "flutter"].map((id) => ({
      id,
      capture: true,
      entry: {
        start: () => {
          active.add(id);
        },
        stop: () => {
          active.delete(id);
        },
        status: () => active.has(id),
        available: () => true,
      },
    })),
  ]);
  const custom = new Map<
    string,
    {
      type: string;
      module: string | null;
      name: string;
      active: boolean;
      sig: unknown;
    }
  >();
  const inspectable = new Set<string>();
  const consoles = new Map<
    string,
    {
      capture: ReturnType<typeof inspector>;
      context: ReturnType<typeof createContext>;
    }
  >();
  function consoleFor(handle: string) {
    let value = consoles.get(handle);
    if (!value) {
      value = { capture: inspector(), context: createContext({}) };
      consoles.set(handle, value);
    }
    return value;
  }
  const http = createServer();
  io = new Server(http, { transports: ["polling"], pingInterval: 5000 });
  io.of("/session").on("connection", (socket) => {
    sessions.push(socket);
    const script = createContext({});
    const scriptInspect = inspector();
    socket.on("eval", (source, name, ack) => {
      calls.push("script.evaluate");
      requests.push({ key: "script.evaluate", args: [source, name] });
      try {
        ack(null, runInContext(source, script, { timeout: 1000 }));
      } catch (error) {
        ack(error instanceof Error ? error.message : String(error));
      }
    });
    socket.on("rpc", async (ns, method, args, ack) => {
      const key = `${ns}.${method}`;
      calls.push(key);
      requests.push({ key, args });
      if (key === "fs.preview" && String(args[0]).endsWith(".actionsdata")) {
        ack(null, Buffer.from('{"actions":[{"name":"SearchIntent"}]}'));
        return;
      }
      if (key === "assetcatalog.variants" && assetError) {
        ack("CoreUI variant lookup failed");
        return;
      }
      if (key === "il2cpp.info" && il2cppVersionError) {
        ack("couldn't determine the Unity version, please specify it manually");
        return;
      }
      if (key === "ui.update") {
        const epoch = calls.filter((key) => key === "ui.dump").length;
        if (!args[0].startsWith(`ui:${epoch}:`)) {
          ack("This UI snapshot is stale");
          return;
        }
        uiChanges[args[0].split(":")[2]] = args[1];
        ack(null, null);
        return;
      }
      if (key === "jsc.list") {
        ack(null, [{
          handle: "0x111",
          description: "Fixture JavaScript context",
          inspectable: inspectable.has("0x111"),
        }, {
          handle: "0x222",
          description: "Second context",
          inspectable: inspectable.has("0x222"),
        }]);
        return;
      }
      if (ns === "jsc") {
        if (method === "setInspectable") {
          if (args[1]) inspectable.add(args[0]);
          else inspectable.delete(args[0]);
          ack(null);
          return;
        }
        const runtime = consoleFor(args[0]);
        let response;
        if (method === "globals") { ack(null, args[0] === "0x111" ? ["FixtureContextOne"] : ["FixtureContextTwo"]); return; }
        if (method === "evaluate") {
          let result, exception = false;
          try {
            result = runInContext(args[1], runtime.context, { timeout: 1000 });
          } catch (error) {
            result = error;
            exception = true;
          }
          response = {
            ...JSON.parse(runtime.capture("capture", result)),
            exception,
          };
        } else if (method === "clearValues") {
          runtime.capture("clear", "");
          response = null;
        } else {
          response = JSON.parse(
            runtime.capture(
              method === "valueText" ? "text" : method,
              args[1],
              method === "getter"
                ? JSON.stringify({ key: args[2], symbol: args[3] })
                : args[2],
            ),
          );
        }
        if (delays[key]) {
          await new Promise((resolve) => setTimeout(resolve, delays[key]));
        }
        if (response?.error) ack(response.error);
        else ack(null, response);
        return;
      }
      if (ns === "script") {
        let response;
        if (method === "evaluate") {
          let result, exception = false;
          try { result = runInContext(args[0], script, { timeout: 1000 }); }
          catch (error) { result = error; exception = true; }
          response = { ...JSON.parse(scriptInspect("capture", result)), exception };
        } else if (method === "clearValues") {
          scriptInspect("clear", "");
          response = null;
        } else {
          response = JSON.parse(scriptInspect(method === "valueText" ? "text" : method, args[0], method === "getter" ? JSON.stringify({ key: args[1], symbol: args[2] }) : args[1]));
        }
        if (response?.error) ack(response.error);
        else ack(null, response);
        return;
      }
      if (key === "hierarchy.capture") {
        ack(null, {
          capturedAt: Date.now(),
          partial: false,
          issues: [],
          matches: ["Child"],
          nodes: [{
            id: "Child",
            name: "Child",
            owner: "/app/Fixture",
            kind: "class",
            parent: "Parent",
            contracts: ["Protocol"],
          }, {
            id: "Parent",
            name: "Parent",
            owner: "/system",
            kind: "class",
            contracts: [],
          }, {
            id: "Protocol",
            name: "Protocol",
            kind: "protocol",
            owner: "",
            contracts: [],
          }],
        });
        return;
      }
      if (key === "expression.parse") {
        ack(null, {
          source: args[0],
          family: args[1],
          nodes: 4,
          truncated: false,
          limits: { depth: 7, nodes: 300, children: 40, text: 320 },
          root: {
            id: 1,
            edge: "root",
            kind: "predicate",
            type: "NSCompoundPredicate",
            label: "AND",
            detail: args[0],
            children: [{
              id: 2,
              edge: "predicate[0]",
              kind: "predicate",
              type: "NSComparisonPredicate",
              label: "direct BEGINSWITH",
              children: [
                { id: 3, edge: "left", kind: "expression", type: "NSKeyPathExpression", label: "Key path", detail: "name", children: [] },
                { id: 4, edge: "right", kind: "value", type: "NSConstantValueExpression", label: "Constant", detail: "80", children: [] },
              ],
            }],
          },
        });
        return;
      }
      if (key === "classdump.inheritance") {
        ack(null, {
          names: ["NSObject", "Parent", "Child", "Sibling"],
          parents: [-1, 0, 1, 0],
        });
        return;
      }
      if (key === "hierarchy.inspect") {
        if (delays[key]) {
          await new Promise((resolve) => setTimeout(resolve, delays[key]));
        }
        const parent = args[0] === "Child"
          ? "Parent"
          : args[0] === "Parent"
          ? "NSObject"
          : undefined;
        ack(null, {
          node: {
            id: args[0],
            name: args[0],
            kind: "class",
            owner: "/Fixture",
            parent,
            contracts: args[1] ? ["Protocol"] : [],
          },
          partial: false,
        });
        return;
      }
      if (key === "hierarchy.methods") {
        ack(null, [{
          name: "- update",
          signature: "v16@0:8",
          address: "0x1000",
          overrides: true,
        }]);
        return;
      }
      if (key === "symbol.layout") {
        ack(null, {
          capturedAt: Date.now(),
          path: args[0],
          base: "0x1000",
          size: 16384,
          partial: false,
          issues: [],
          segments: [{
            name: "__TEXT",
            address: "0x1000",
            offset: "0x0",
            size: 8192,
            fileSize: 4096,
            protection: "r-x",
          }],
          sections: [{
            id: "elf.symtab",
            name: ".symtab",
            addr: "0x0",
            size: 1024,
            fileSize: 0,
            protection: "---",
          }, {
            id: "0.__TEXT.__text",
            name: "__text",
            addr: "0x1000",
            offset: "0x0",
            size: 4096,
            fileSize: 4096,
            protection: "r-x",
          }, {
            id: "1.__DATA.__bss",
            name: "__bss",
            addr: "0x3000",
            size: 4096,
            fileSize: 0,
            protection: "rw-",
          }],
        });
        return;
      }
      if (key === "symbol.points") {
        ack(null, {
          total: 1,
          items: [{ name: "entry", address: "0x1100", type: "function" }],
        });
        return;
      }
      if (key === "symbol.links") {
        if (delays[key]) {
          await new Promise((resolve) => setTimeout(resolve, delays[key]));
        }
        if (args[0] === "/facade" && branchError) {
          ack("Branch unavailable");
          return;
        }
        const dependencies = args[0] === "/facade"
          ? [{ name: "provider", path: "/provider", type: "regular" }]
          : args[0] === "/provider"
          ? [{ name: "Fixture", path: "/app/Fixture", type: "regular" }]
          : [{ name: "Facade", path: "/facade", type: "regular" }];
        ack(null, {
          path: args[0],
          name: args[0].split("/").at(-1),
          capturedAt: Date.now(),
          partial: false,
          issues: [],
          dependencies,
          imports: [{
            name: "call",
            declared: "Facade",
            provider: "/provider",
            address: "0x1100",
            type: "function",
          }, { name: "optional", declared: "Missing", type: "function" }],
        });
        return;
      }
      if (key === "memory.codeInfo") {
        ack(null, {
          capturedAt: Date.now(),
          base: args[0],
          size: 4096,
          protection: "r-x",
          module: { name: "Fixture", path: "/app/Fixture", base: args[0] },
          partial: false,
          sections: [{ name: "__text", address: args[0], size: 4096 }],
        });
        return;
      }
      if (key === "native.locations") {
        ack(null, {
          capturedAt: Date.now(),
          partial: false,
          items: [{
            name: "fixtureHook",
            address: "0xfffffff000000100",
            module: "/app/Fixture",
          }],
        });
        return;
      }
      if (key === "dyld.capture") {
        ack(null, {
          capturedAt: Date.now(),
          base: "0x1000",
          size: 65536,
          total: 2,
          partial: false,
          issues: [],
          images: [{
            path: "/System/Loaded",
            loaded: true,
            address: "0x1000",
            size: 8192,
          }, { path: "/System/Unused", loaded: false }],
          mappings: [{
            address: "0x1000",
            size: 65536,
            protection: "r-x",
            file: "/System/cache",
          }],
        });
        return;
      }
      if (key === "dyld.inspect") {
        ack(null, {
          path: args[0],
          capturedAt: Date.now(),
          partial: false,
          issues: [],
          segments: [{
            name: "__TEXT",
            address: "0x1000",
            size: 8192,
            protection: "r-x",
          }],
          sections: [{
            name: "__text",
            segment: "__TEXT",
            address: "0x1000",
            size: 4096,
            protection: "r-x",
          }, {
            name: "__cstring",
            segment: "__TEXT",
            address: "0x2000",
            size: 4096,
            protection: "r--",
          }],
        });
        return;
      }
      if (key === "dyld.symbols") {
        ack(null, {
          capturedAt: Date.now(),
          available: true,
          partial: false,
          total: 1,
          issues: [],
          items: [{
            name: "_local_entry",
            value: "0x100",
            address: args[0] === "/System/Loaded" ? "0x1100" : undefined,
          }],
        });
        return;
      }
      if (delays[key]) {
        await new Promise((resolve) => setTimeout(resolve, delays[key]));
      }
      if (key === "il2cpp.classes" && args[0] === "Optional" && il2cppError) {
        ack("Assembly unavailable");
        return;
      }
      if (key === "native.hook") {
        custom.set(args[1], {
          type: "native",
          module: args[0],
          name: args[1],
          sig: args[2],
          active: true,
        });
        ack(null, true);
        return;
      }
      if (key === "native.enable") {
        custom.get(args[1])!.active = args[2];
        ack(null, true);
        return;
      }
      if (key === "native.unhook") {
        custom.delete(args[1]);
        ack(null, true);
        return;
      }
      if (key === "hook.userHooks") {
        ack(null, [...custom.values()]);
        return;
      }
      if (key === "pins.branch") {
        setTimeout(() => {
          if (branchError) ack("Discovery failed");
          else ack(null, catalogFixture.branch(args[0]));
        }, branchDelay);
        return;
      }
      if (key === "pins.apply") {
        ack(null, catalogFixture.apply(args[0]));
        return;
      }
      if (key === "pins.enable") {
        ack(null, catalogFixture.enable(args[0], args[1]));
        return;
      }
      if (key === "pins.stop") {
        catalogFixture.stop(args[0]);
        ack(null, true);
        return;
      }
      if (key === "pins.set") {
        ack(null, catalogFixture.set(args[0], args[1]));
        return;
      }
      if (key === "userdefaults.update") {
        const previous = values[args[0]];
        if (previous.type === "number" && !/^[+-]?\d+$/.test(args[1])) {
          ack("Enter a finite decimal number");
          return;
        }
        if (args[2]?.readable !== previous.readable) {
          ack("Value changed since editing began");
          return;
        }
        values[args[0]] = { ...previous, readable: args[1], value: args[1] };
        ack(null, null);
        return;
      }
      if (key === "keychain.patch" || key === "userdefaults.patch") {
        const input = key === "keychain.patch" ? secret : preference;
        const patchList = args[key === "keychain.patch" ? 3 : 2] as {
          offset: number;
          before: number[];
          after: number[];
        }[];
        if (
          patchList.some((patch) =>
            patch.before.some((byte, index) =>
              byte !== input[patch.offset + index]
            )
          )
        ) {
          ack("Conflict");
          return;
        }
        const next = Buffer.from(input);
        for (const patch of patchList) next.set(patch.after, patch.offset);
        if (key === "keychain.patch") secret = next;
        else preference = next;
        ack(null, null);
        return;
      }
      if (key === "memory.patch") {
        ack(
          null,
          args[2].reduce(
            (count: number, item: { after: number[] }) =>
              count + item.after.length,
            0,
          ),
        );
        return;
      }
      if (key === "url.open" && args[0].includes("fail")) {
        ack("Handler unavailable");
        return;
      }
      if (key === "rn.traffic") {
        if (args[1] !== "legacy") {
          ack(null, {
            available: false,
            active: false,
            expires: 0,
            dropped: 0,
            items: [],
            reason:
              "Bridgeless/JSI capture is not supported by the legacy bridge observer.",
          });
          return;
        }
        if (args[2] === "start") rnRecording = true;
        if (args[2] === "stop") rnRecording = false;
        ack(null, {
          available: true,
          active: rnRecording,
          expires: Date.now() + 60000,
          dropped: 0,
          items: calls.filter((key) => key === "rn.traffic").length > 1
            ? [{
              id: 1,
              capturedAt: Date.now(),
              channel: "FixtureStorage",
              method: "read",
              direction: "js",
              args: ["account"],
            }, {
              id: 2,
              capturedAt: Date.now() + 10,
              channel: "Events",
              method: "updated",
              direction: "native",
              args: [true],
            }]
            : [],
        });
        return;
      }
      if (key === "ui.snapshot") {
        ack(null, {
          capturedAt: 1000,
          views: [{
            id: "dui:1:0",
            name: "android.widget.FrameLayout",
            bounds: [0, 0, 400, 800],
            visible: true,
          }, {
            id: "dui:1:1",
            parent: 0,
            name: "android.widget.Button",
            text: "Continue",
            resource: "fixture:id/continue",
            bounds: [10, 20, 100, 50],
            visible: true,
          }],
          truncated: false,
          issues: [],
        });
        return;
      }
      if (key === "ui.handlers" && String(args[0]).startsWith("dui:")) {
        ack(null, {
          items: [{
            event: "Click",
            target: "test.fixture.ClickListener",
            method: "onClick",
            argumentTypes: ["android.view.View"],
            returnType: "void",
          }],
          issues: [],
        });
        return;
      }
      if (key === "sqlite.schema") {
        ack(null, [{
          name: "records",
          kind: "table",
          sql:
            "CREATE TABLE records(id INTEGER PRIMARY KEY, name TEXT, parent INTEGER REFERENCES parents(id))",
          columns: [{ name: "id", type: "INTEGER", pk: 1 }, {
            name: "name",
            type: "TEXT",
          }, { name: "parent", type: "INTEGER" }],
          keys: [{
            id: 0,
            table: "parents",
            from: "parent",
            to: "id",
            onDelete: "CASCADE",
            onUpdate: "NO ACTION",
          }],
          indexes: [],
        }, {
          name: "parents",
          kind: "table",
          sql: "CREATE TABLE parents(id INTEGER PRIMARY KEY)",
          columns: [{ name: "id", type: "INTEGER", pk: 1 }],
          keys: [],
          indexes: [],
        }]);
        return;
      }
      if (key === "sqlite.page") {
        ack(null, {
          columns: ["id", "name", "parent"],
          types: ["INTEGER", "TEXT", "INTEGER"],
          rows: [[{ kind: "integer", value: "1" }, {
            kind: "text",
            value: calls.includes("sqlite.commit") ? "updated" : "original",
          }, { kind: "integer", value: "2" }]],
          editable: true,
          offset: args[2]?.offset ?? 0,
          more: true,
          elapsed: 2,
        });
        return;
      }
      if (key === "sqlite.commit") {
        ack(null, { updated: 1 });
        return;
      }
      if (key === "sqlite.execute") {
        ack(null, {
          columns: ["name"],
          types: ["TEXT"],
          rows: [[{ kind: "text", value: "records" }]],
          more: false,
          elapsed: 1,
        });
        return;
      }
      const result = key === "lsof.fds" ? handleRows : key === "info.basics"
        ? {
          home: "/home",
          path: "/app",
          main: "Fixture",
          tmp: "/home/tmp",
          label: socket.handshake.query.bundle === "other.app"
            ? "other.app"
            : "Fixture",
          semVer: "1.0",
          version: "1",
          languages: ["en", "it", "zh-Hans"],
          developmentLanguage: "en",
        }
        : key === "fs.plist"
        ? { xml: archiveXml, value: { $archiver: "NSKeyedArchiver" } }
        : key === "ui.handlers"
        ? {
          capturedAt: Date.now(),
          view: "UIButton",
          items: [{
            event: "Touch up inside",
            target: "FixtureController",
            method: "- tap:",
            address: "0x1000",
            module: "Fixture",
          }, {
            event: "Primary action",
            note: "UIAction: block handler is not exposed as a selector",
          }],
          truncated: false,
          issues: [],
        }
        : key === "ui.dump"
        ? (() => {
          const epoch = calls.filter((key) => key === "ui.dump").length;
          const image = epoch === 1
            ? "iVBORw0KGgoAAAANSUhEUgAAAUAAAAKACAIAAABi8jbUAAAHUklEQVR4nO3TQQ0AIBDAsJODCETgXw0e+JAlTSpgn83aB4ia7wXAMwNDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIuZvOg79Pnd94AAAAASUVORK5CYII="
            : "iVBORw0KGgoAAAANSUhEUgAAAUAAAAKACAIAAABi8jbUAAAHUklEQVR4nO3TQQ0AIBDAsBOGCETgXwMe+JAlTSpgn83aB4ia7wXAMwNDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIMDGEGhjADQ5iBIczAEGZgCDMwhBkYwgwMYQaGMANDmIEhzMAQZmAIMzCEGRjCDAxhBoYwA0OYgSHMwBBmYAgzMIQZGMIuwAMr8+EJSI4AAAAASUVORK5CYII=";
          const node = (
            index: number,
            clazz: string,
            x: number,
            children: unknown[] = [],
          ) => ({
            id: `ui:${epoch}:${index}`,
            clazz,
            frame: [[x, 20], [100, 100]],
            bounds: [[0, 0], [100, 100]],
            localFrame: [[x, 20], [100, 100]],
            clip: [[x, 20], [100, 100]],
            hidden: false,
            visible: true,
            alpha: 1,
            image,
            children,
            ...uiChanges[String(index)],
          });
          return {
            ...node(0, "UIWindow", 0, [
              node(1, "UIView", 0, [node(2, "UIButton", 0)]),
              node(3, "UILabel", 150),
            ]),
            frame: [[0, 0], [320, 640]],
            bounds: [[0, 0], [320, 640]],
            screenshot: image,
            selected: args[0]?.selected
              ? `ui:${epoch}:${args[0].selected.split(":")[2]}`
              : undefined,
          };
        })()
        : key === "info.urls"
        ? [{
          name: "Account",
          role: "Editor",
          schemes: ["fixture", "fixture-auth"],
        }, { name: "Support", role: "Viewer", schemes: ["fixture-support"] }]
        : key === "activities.list"
        ? [{
          name: "test.fixture.LinkActivity",
          exported: true,
          permission: "test.permission.OPEN",
          targetActivity: null,
        }]
        : key === "services.list" || key === "receivers.list" ||
            key === "provider.list"
        ? []
        : key === "manifest.xml"
        ? '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application><activity android:name="test.fixture.LinkActivity"><intent-filter><action android:name="android.intent.action.VIEW"/><category android:name="android.intent.category.BROWSABLE"/><data android:scheme="https" android:host="links.fixture.test"/><data android:host="*.fixture.test"/></intent-filter></activity><activity name="test.fixture.LegacyActivity"><intent-filter><data scheme="fixture" host="legacy"/></intent-filter></activity></application></manifest>'
        : key === "plugins.list"
        ? [{
          identifier: "test.fixture.share",
          displayName: "Share",
          extensionPoint: "com.apple.share-services",
          path: "/app/PlugIns/Share.appex",
        }]
        : key === "info.processInfo"
        ? { platform: "darwin", arch: "arm64", pointerSize: 8 }
        : key === "info.plist"
        ? {
          xml: "<plist><dict><key>UILaunchScreen</key><dict/></dict></plist>",
          value: {
            UILaunchScreen: {},
            UIFileSharingEnabled: true,
            NSCameraUsageDescription: "Scan a test code",
            Nested: { enabled: false, count: 0, items: ["first", "needle"] },
          },
        }
        : key === "checksec.all"
        ? elfRows ?? modules.map((module, index) => ({
          ...module,
          isMain: index === 0,
          pie: true,
          nx: true,
          canary: true,
          arc: true,
          codesign: true,
          encryption: false,
          stripped: false,
          fortify: { fortified: 2, fortifiable: 3 },
          pac: false,
          secureMalloc: false,
          relro: "full",
          safeStack: false,
          cfi: { clang: "none" },
          rpath: false,
          runpath: false,
        }))
        : key === "checksec.securityConfig"
        ? runtimeUnavailable ? null : {
          raw: "0x0",
          hardenedHeap: false,
          tpro: false,
          mte: false,
          scriptRestrictions: false,
          guardObjects: false,
        }
        : key === "entitlements.plist"
        ? {
          xml: "<plist><dict><key>get-task-allow</key><false/></dict></plist>",
          value: {
            "get-task-allow": false,
            "application-identifier": "TEAM.test.fixture",
            "com.apple.security.application-groups": [
              "group.fixture",
              "group.shared",
            ],
          },
        }
        : key === "resources.list"
        ? resources ?? { string: [{ name: "app_name", id: "0x1" }], empty: [] }
        : key === "resources.get"
        ? "Fixture resource"
        : key === "assetcatalog.open"
        ? { names: ["Fixture asset", "Empty asset"] }
        : key === "assetcatalog.variants"
        ? args[1] === "Empty asset"
          ? []
          : [{ index: 0, scale: 1, width: 10, height: 10 }]
        : key === "assetcatalog.image"
        ? null
        : key === "symbol.modules"
        ? modules
        : key === "classdump.classesForModule"
        ? Array.from(
          { length: 12000 },
          (_, i) => `UIFixtureClass${String(i).padStart(5, "0")}`,
        )
        : key === "classdump.inspect"
        ? {
          name: args[0],
          proto: ["NSObject"],
          module: "/app/Fixture",
          protocols: ["NSCopying"],
          ivars: [{ name: "_title", offset: 8, type: '@"NSString"' }],
          properties: { title: { T: '@"NSString"', C: "", N: "" } },
          ownMethods: ["- first", "- second"],
          methods: ["- first", "- second"].map((name) => ({
            name,
            types: "v16@0:8",
            impl: "0x1000",
          })),
        }
        : key === "objc.batchSwizzle"
        ? {
          hooked: [args[1][0]],
          errors: Object.fromEntries(
            args[1].slice(1).map((name: string) => [name, "Fixture failure"]),
          ),
        }
        : key === "classdump.list"
        ? Array.from(
          { length: 2000 },
          (_, i) => `FixtureClass${String(i).padStart(4, "0")}`,
        )
        : key === "symbol.exports"
        ? [{ name: "entry", addr: "0x1000", type: "f" }]
        : key === "pins.tree" || key === "pins.refresh"
        ? catalogFixture.tree()
        : key === "pins.list"
        ? ["nsurl", "flutter"].map((id) => ({
          id,
          active: active.has(id),
          available: true,
        }))
        : key === "pins.available"
        ? true
        : key === "pins.active"
        ? active.has(args[0])
        : key === "pins.start"
        ? active.add(args[0]) && true
        : key === "pins.stop"
        ? active.delete(args[0])
        : key === "rn.arch"
        ? { legacy: false, bridgeless: true }
        : key === "rn.list"
        ? [{ handle: "0x1234", arch: rnArch, className: "RCTInstance" }]
        : key === "rn.inspect"
        ? {
          bundle: "file:///app/main.jsbundle",
          engine: "hermes",
          issues: [],
          modules: [{
            name: "FixtureStorage",
            className: "FixtureStorage",
            initialized: true,
          }, {
            name: "Networking",
            className: "RCTNetworking",
            initialized: false,
          }],
        }
        : key === "rn.methods"
        ? [{ name: "- read:resolve:reject:", signature: "v40@0:8@16@?24@?32" }]
        : key === "flutter.inspect"
        ? {
          engines: [{
            id: "0x4567",
            className: "FlutterEngine",
            isolate: "isolates/42",
            running: true,
            view: "FlutterViewController",
            plugins: [{ name: "FixturePlugin", className: "FixturePlugin" }],
          }],
          channels: [{
            id: "0x5678",
            name: "fixture/storage",
            type: "method",
            codec: "FlutterStandardMethodCodec",
            messenger: "0x4567",
          }],
          libraries: [{
            name: "Flutter",
            path: "/app/Flutter",
            base: "0x1000",
            size: 4096,
          }],
          issues: [],
        }
        : key === "rn.inject"
        ? args[2] === globalNames ? JSON.stringify(["FixtureNativeBridge"]) : "2"
        : key === "il2cpp.assemblies"
        ? [{ name: "Assembly-CSharp", classCount: 1 }, {
          name: "mscorlib",
          classCount: 2000,
        }, { name: "Optional", classCount: 1 }]
        : key === "il2cpp.classes"
        ? args[0] === "Assembly-CSharp"
          ? ["Fixture.GameState"]
          : args[0] === "Optional"
          ? ["Optional.GameState"]
          : Array.from({ length: 2000 }, (_, i) =>
            `System.FixtureType${String(i).padStart(4, "0")}`)
        : key === "il2cpp.info"
        ? {
          unityVersion: "2022.3",
          moduleName: "UnityFramework",
          moduleBase: "0x1000",
          appIdentifier: "test.fixture",
          appVersion: "1.0",
          appDataPath: "/app/Data",
          assemblyCount: 3,
          gc: {
            heapSize: "1048576",
            usedHeapSize: "4096",
            isEnabled: true,
            isIncremental: true,
          },
        }
        : key === "il2cpp.available"
        ? true
        : key === "il2cpp.classDetail"
        ? {
          info: {
            fullName: "Fixture.GameState",
            assemblyName: "Assembly-CSharp",
            instanceSize: 24,
          },
          parent: "System.Object",
          interfaces: [],
          nestedClasses: [],
          fields: [],
          methods: [{
            name: "Update",
            returnType: "System.Void",
            parameters: [],
            rva: "0x00001000",
            address: "0x1234000",
          }],
        }
        : key === "il2cpp.statics"
        ? [{
          name: "Score",
          type: "System.Int64",
          value: "9223372036854775807",
        }]
        : key === "il2cpp.instances"
        ? {
          total: 3,
          objects: [{ address: "0x4321", className: "Fixture.GameState" }],
          truncated: true,
          capturedAt: Date.now(),
        }
        : key === "keychain.list"
        ? [
          {
            service: "Fixture secret",
            account: "tester",
            clazz: "generic",
            persistentRef: "fixture-ref",
            modification: "2026-11-25T12:00:00Z",
            entitlementGroup: "test.fixture",
            prot: "WhenUnlocked",
            raw: secret.toString("base64"),
          },
          {
            service: "Invalid secret",
            account: "tester",
            clazz: "genp",
            raw: "!!!!",
          },
          {
            label: "Fixture certificate",
            clazz: "cert",
            persistentRef: "cert-ref",
            raw: "AQIDBA==",
          },
        ]
        : key === "cookies.list"
        ? [{
          version: 1,
          name: "Fixture cookie",
          value: "test",
          domain: "fixture.test",
          path: "/",
          expiresDate: null,
          isSecure: true,
          isHTTPOnly: false,
          portList: [],
          isSessionOnly: true,
        }]
        : key === "userdefaults.enumerate"
        ? {
          ...values,
          BinaryPreference: {
            type: "data",
            readable: "<00010203>",
            value: preference.toString("base64"),
            raw: preference.toString("base64"),
          },
        }
        : key === "memory.regions"
        ? {
          startedAt: 1795651200000,
          capturedAt: 1795651200010,
          total: 1200,
          truncated: false,
          items: Array.from({ length: 1200 }, (_, i) => ({
            base: `0x${
              (0xfffffff000000000n + BigInt(i) * 0x1000n).toString(16)
            }`,
            size: 4096,
            protection: i % 3 === 0 ? "r-x" : i % 3 === 1 ? "rw-" : "r--",
            module: i < 10 ? "Fixture" : undefined,
            file: i < 10
              ? { path: "/app/Fixture", offset: i * 4096, size: 4096 }
              : undefined,
          })),
        }
        : key === "memory.dump"
        ? Buffer.alloc(Number(args[1]), 0x41)
        : key === "uidevice.info"
        ? {
          name: "Fixture Phone",
          model: "iPhone",
          systemName: "iOS",
          systemVersion: "18.0",
        }
        : key === "fs.roots"
        ? { home: "/home", bundle: "/app" }
        : key === "fs.ls"
        ? {
          cwd: args[0] === "!" ? "/app" : args[0] === "~" ? "/home" : args[0],
          writable: true,
          list: [
            { name: ".cache", dir: true, size: 0, mtime: Date.now() },
            { name: ".secret", dir: false, size: 1, mtime: Date.now() },
            { name: "Fixture", dir: false, size: 4096, mtime: Date.now() },
            { name: "Documents", dir: true, size: 0, mtime: Date.now() },
            { name: "Music.plist", dir: false, size: 64, mtime: Date.now() },
            {
              name: "Inspection.nib",
              dir: false,
              size: nibFixture.length,
              mtime: Date.now(),
            },
          ],
        }
        : key === "fs.access"
        ? true
        : key === "fs.size"
        ? String(args[0]).endsWith(".nib") ? nibBytes.length : 2 ** 31 + 3
        : key === "fs.plist"
        ? { xml: "<plist><dict/></plist>", value: {} }
        : [];
      ack(null, result);
    });
    socket.emit("ready", processId);
  });
  io.of("/r2").on("connection", (socket) => {
    socket.on("open", (_options, ack) => ack(null, true));
    socket.on("cmd", (_command, _output, ack) => ack(null, "[]"));
    socket.on(
      "disassemble",
      (_address, _output, ack) => ack(null, "<span>ret</span>"),
    );
    socket.on("graph", (_address, ack) => ack(null, { blocks: [] }));
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${
    (http.address() as { port: number }).port
  }`;
  await page.route("**/socket.io/**", async (route) => {
    const url = new URL(route.request().url());
    try {
      await route.fulfill({
        response: await route.fetch({
          url: `${origin}${url.pathname}${url.search}`,
        }),
      });
    } catch {
      await route.abort().catch(() => {});
    }
  });
  await page.route(
    "**/api/version",
    (route) => route.fulfill({ json: { frida: "17.0" } }),
  );
  await page.route("**/api/d.ts/pack", (route) => route.fulfill({ json: { "gum.d.ts": "declare namespace Process { function enumerateModules(): { name: string }[]; }" } }));
  await page.route("**/api/logs/**", (route) => route.fulfill({ body: "" }));
  await page.route(
    "**/api/history/**",
    (route) =>
      route.fulfill({
        json: { requests: [], events: [], messages: [], logs: [] },
      }),
  );
  await page.route(
    "**/api/hermes/**",
    (route) => route.fulfill({ json: { logs: [], total: 0 } }),
  );
  await page.route("**/api/devices", (route) => route.fulfill({ json: [] }));
  await page.goto(`${base}/home`);
  await expect(page.getByRole("heading", { name: "Fixture" })).toBeVisible();
});

test.afterEach(async () => {
  await new Promise<void>((resolve) => io.close(() => resolve()));
});

async function tool(page: Page, name: string) {
  const rail = page.getByRole("navigation", {
    name: "Navigation",
    exact: true,
  });
  const entry = rail.getByRole("button", { name, exact: true });
  if (await entry.count()) {
    if (await entry.getAttribute("aria-pressed") !== "true") await entry.click();
  }
  else {
    const inspect = rail.getByRole("button", { name: "Inspect", exact: true });
    if (await inspect.getAttribute("aria-pressed") !== "true") await inspect.click();
    await page.getByRole("complementary", { name: "Inspect", exact: true })
      .getByRole("button", { name, exact: true }).click();
  }
}
async function moduleAction(page: Page, action: string, name = "Fixture") {
  const panel = page.getByRole("complementary", {
    name: "Loaded Modules",
    exact: true,
  });
  await panel.getByRole("button", {
    name: `Actions: ${name}`,
    exact: true,
  }).click();
  await page.getByRole("menuitem", { name: action, exact: true }).click();
}
const tab = (page: Page, name: string) =>
  page.locator(".dv-tab").filter({
    has: page.locator(".dv-default-tab-content").getByText(name, {
      exact: true,
    }),
  });
async function files(page: Page) {
  await tool(page, "Files");
  await page.getByRole("treeitem", { name: "~", exact: true }).click();
}

test(
  "one document stage retains module results, memory, disassembly and file state",
  async ({ page }, info) => {
    await tool(page, "Loaded Modules");
    const search = page.getByRole("textbox", {
      name: "Search modules or paths",
      exact: true,
    });
    await search.fill("Fixture");
    await moduleAction(page, "Exports");
    await expect(tab(page, "Fixture: Exports")).toBeVisible();
    await expect(page).toHaveURL(base);
    await page.getByRole("button", { name: "0x1000", exact: true }).click();
    await expect(page.getByRole("tab", { name: "Linear", exact: true }))
      .toBeVisible();
    await expect(tab(page, "Fixture: Exports")).toBeVisible();
    await page.getByRole("button", { name: "Split right", exact: true })
      .click();
    await expect(page.locator(".dv-tabs-and-actions-container")).toHaveCount(2);
    await expect(page.getByText("entry", { exact: true }).first())
      .toBeVisible();
    await page.getByRole("complementary", { name: "Loaded Modules" }).getByRole(
      "button",
      { name: "0x1000–0x2000", exact: true },
    ).click();
    await expect(
      page.getByRole("gridcell", {
        name: "Hex byte 00001000: 41",
        exact: true,
      }),
    ).toBeVisible();
    const loads =
      calls.filter((key) =>
        key === "symbol.modules" || key === "symbol.exports" ||
        key === "memory.dump"
      ).length;
    await tool(page, "Home");
    await tool(page, "Loaded Modules");
    await expect(search).toHaveValue("Fixture");
    await tab(page, "Fixture: 0x1000").click();
    await expect(
      page.getByRole("gridcell", {
        name: "Hex byte 00001000: 41",
        exact: true,
      }),
    ).toBeVisible();
    expect(
      calls.filter((key) =>
        key === "symbol.modules" || key === "symbol.exports" ||
        key === "memory.dump"
      ).length,
    ).toBe(loads);
    await page.setViewportSize({ width: 2560, height: 1440 });
    await page.screenshot({ path: info.outputPath("workbench-desktop.png") });
    await page.setViewportSize({ width: 1024, height: 768 });
    await expect(page.getByRole("complementary", { name: "Loaded Modules" }))
      .toBeInViewport();
    await expect(tab(page, "Fixture: 0x1000")).toBeInViewport();
    await page.locator(".dv-tabs-and-actions-container").filter({
      has: tab(page, "Fixture: 0x1000"),
    }).getByRole("button", { name: "Maximize group", exact: true }).click();
    await expect(
      page.getByRole("button", { name: "Restore groups", exact: true }),
    ).toBeVisible();
    await page.screenshot({ path: info.outputPath("workbench-tablet.png") });
    await page.setViewportSize({ width: 768, height: 1024 });
    await expect(
      page.getByRole("navigation", { name: "Navigation", exact: true })
        .getByRole("button", { name: "Loaded Modules", exact: true }),
    ).toBeInViewport();
    const stage = await page.getByRole("region", {
      name: "Documents",
      exact: true,
    }).boundingBox();
    expect(stage!.width).toBeGreaterThanOrEqual(300);
    expect(stage!.x + stage!.width).toBeLessThanOrEqual(768);
    await page.screenshot({
      path: info.outputPath("workbench-tablet-portrait.png"),
    });
    await page.setViewportSize({ width: 1024, height: 768 });
    await page.getByRole("button", { name: "Restore groups", exact: true })
      .click();
    await page.keyboard.press("ControlOrMeta+Alt+KeyW");
    await expect(tab(page, "Fixture: 0x1000")).toHaveCount(0);
    await expect(tab(page, "Fixture: Exports")).toBeVisible();
    expect(sessions).toHaveLength(1);
  },
);

test(
  "rail selects panels and the device/app layout survives reload and process restart",
  async ({ page }, info) => {
    const rail = page.getByRole("navigation", {
      name: "Navigation",
      exact: true,
    });
    const initialTabs = await page.locator(".dv-tab").count();
    for (const name of ["Files", "Loaded Modules", "Inspect"]) {
      await rail.getByRole("button", { name, exact: true }).click();
      await expect(page.getByRole("complementary", { name, exact: true }))
        .toBeVisible();
      await expect(page.locator(".dv-tab")).toHaveCount(initialTabs);
    }
    const inspect = rail.getByRole("button", { name: "Inspect", exact: true });
    await inspect.click();
    await expect(page.getByRole("complementary", { name: "Inspect", exact: true }))
      .toBeHidden();
    await expect(inspect).toHaveAttribute("aria-pressed", "false");
    await inspect.click();
    await expect(page.getByRole("complementary", { name: "Inspect", exact: true }))
      .toBeVisible();
    await rail.getByRole("button", { name: "Loaded Modules", exact: true }).hover();
    await expect(page.locator('[data-slot="tooltip-content"]')).toHaveText(
      "Loaded Modules",
    );
    await tool(page, "Info.plist");
    await expect(tab(page, "Info.plist")).toBeVisible();
    await page.getByRole("button", { name: "Split right", exact: true })
      .click();
    await tool(page, "Loaded Modules");
    await page.getByRole("complementary", { name: "Loaded Modules" }).getByRole(
      "button",
      { name: "0x1000–0x2000", exact: true },
    ).click();
    await expect(
      page.getByRole("gridcell", {
        name: "Hex byte 00001000: 41",
        exact: true,
      }),
    ).toBeVisible();
    await tool(page, "Inspect");
    const groups = await page.locator(".dv-tabs-and-actions-container").count();
    const panel = page.getByRole("complementary", {
      name: "Inspect",
      exact: true,
    });
    const before = (await panel.boundingBox())!.width;
    await page.getByRole("separator").first().press("ArrowRight");
    await expect.poll(async () => (await panel.boundingBox())!.width)
      .toBeGreaterThan(before);
    const resized = (await panel.boundingBox())!.width;
    await page.reload();
    await expect(tab(page, "Fixture: 0x1000")).toBeVisible();
    await expect.poll(async () =>
      Math.abs((await panel.boundingBox())!.width - resized)
    ).toBeLessThan(2);

    await page.getByRole("button", { name: "Toggle sidebar", exact: true })
      .click();
    await page.reload();
    await expect(tab(page, "Fixture: 0x1000")).toBeVisible();
    await expect(
      page.getByRole("complementary", { name: "Inspect", exact: true }),
    ).toBeHidden();
    await expect(page.locator(".dv-tabs-and-actions-container")).toHaveCount(
      groups,
    );
    await expect(
      page.getByRole("gridcell", {
        name: "Hex byte 00001000: 41",
        exact: true,
      }),
    ).toBeVisible();
    await page.getByRole("button", { name: "Toggle sidebar", exact: true })
      .click();
    await expect(
      page.getByRole("complementary", { name: "Inspect", exact: true }),
    ).toBeVisible();
    const reads = calls.filter((key) => key === "memory.dump").length;
    processId = 43;
    await page.reload();
    await expect(
      page.getByText(
        "The process restarted. Open this address again from the current process.",
      ),
    ).toBeVisible();
    await expect(page.locator(".dv-tabs-and-actions-container")).toHaveCount(
      groups,
    );
    expect(calls.filter((key) => key === "memory.dump")).toHaveLength(reads);
    await tool(page, "Home");
    for (
      const [name, width, height] of [["desktop", 2560, 1440], [
        "ipad",
        1024,
        768,
      ], ["ipad-portrait", 768, 1024]] as const
    ) {
      await page.setViewportSize({ width, height });
      if (
        width < 1200 &&
        await page.locator(".dv-tabs-and-actions-container").filter({
          has: tab(page, "Home"),
        }).getByRole("button", { name: "Maximize group", exact: true }).count()
      ) {
        await page.locator(".dv-tabs-and-actions-container").filter({
          has: tab(page, "Home"),
        }).getByRole("button", { name: "Maximize group", exact: true }).click();
      }
      await expect(
        page.getByRole("complementary", { name: "Inspect", exact: true }),
      ).toBeInViewport();
      await expect(page.getByRole("heading", { name: "Fixture", exact: true }))
        .toBeInViewport();
      await page.screenshot({ path: info.outputPath(`inspect-${name}.png`) });
    }
    await page.getByRole("button", { name: "Restore groups", exact: true })
      .click();
    await page.goto(base.replace("test.fixture", "other.app"));
    await expect(page.getByRole("heading", { name: "other.app" }))
      .toBeVisible();
    await expect(tab(page, "Fixture: 0x1000")).toHaveCount(0);
    await page.goto(base);
    await expect(tab(page, "Fixture: 0x1000")).toBeVisible();
    await expect(page.locator(".dv-tabs-and-actions-container")).toHaveCount(
      groups,
    );
  },
);

test("virtual tool panels retain filters and keyboard position without a route change", async ({ page }) => {
  await tool(page, "Objective-C Classes");
  const first = page.getByRole("button", {
    name: "FixtureClass0000",
    exact: true,
  });
  await first.focus();
  await first.press("End");
  await expect(
    page.getByRole("button", { name: "FixtureClass1999", exact: true }),
  ).toBeFocused();
  await page.keyboard.press("Home");
  await expect(first).toBeFocused();
  await page.keyboard.press("ControlOrMeta+f");
  await expect(page.locator("input[data-search]").filter({ visible: true }))
    .toBeFocused();
  await tool(page, "Loaded Modules");
  await page.getByRole("textbox", { name: "Search modules or paths" }).fill(
    "Fixture",
  );
  await tool(page, "Home");
  await tool(page, "Loaded Modules");
  await expect(page.getByRole("textbox", { name: "Search modules or paths" }))
    .toHaveValue("Fixture");
  await expect(page).toHaveURL(base);
  expect(calls.filter((key) => key === "symbol.modules")).toHaveLength(1);
});

test("app resources discover, filter and open supported viewers without scanning on search", async ({ page }, info) => {
  resources = { items: [
    { path: "/app/Metadata.appintents/extract.actionsdata", relative: "Metadata.appintents/extract.actionsdata", kind: "intents", viewer: "text", origin: "Bundle", size: 1024, modified: 1796000000000 },
    { path: "/app/Frameworks/SDK.framework/PrivacyInfo.xcprivacy", relative: "Frameworks/SDK.framework/PrivacyInfo.xcprivacy", kind: "privacy", viewer: "xcprivacy", origin: "Bundle", size: 500, modified: 1796000000000 },
    { path: "/home/Library/SplashBoard/Snapshots/sceneID:fixture/downscaled/scene@3x.ktx", relative: "Library/SplashBoard/Snapshots/sceneID:fixture/downscaled/scene@3x.ktx", kind: "snapshots", viewer: "ktx", origin: "Data", size: 800, modified: 1796000000000 },
    { path: "/app/Settings.bundle/Root.plist", relative: "Settings.bundle/Root.plist", kind: "settings", viewer: "plist", origin: "Bundle", size: 200, modified: 1796000000000 },
  ], issues: [], truncated: false };
  const le = (value: number) => { const data = Buffer.alloc(4); data.writeUInt32LE(value); return data; };
  const head = Buffer.concat([0, 0, 0, 0, 0x93b0, 0, 4, 4, 0, 0, 1, 0, 0].map(le));
  const block = Buffer.from([0xfc, 0x0d, 0, 0, 0, 0, 0, 0, 0, 10, 0, 20, 0, 30, 0, 255]);
  const texture = Buffer.concat([Buffer.from([0x41, 0x41, 0x50, 0x4c, 0x0d, 0x0a, 0x1a, 0x0a]), le(head.length), Buffer.from("HEAD"), head, le(block.length + 4), Buffer.from("astc"), le(block.length), block]);
  await page.route("**/api/download/**", (route) => route.fulfill({ body: texture }));
  await tool(page, "App Resources");
  const list = page.getByRole("table", { name: "Discovered app resources" });
  await expect(list.getByRole("row")).toHaveCount(5);
  await page.screenshot({ path: info.outputPath("app-resources.png") });
  await page.getByLabel("Resource category").selectOption("privacy");
  await expect(list.getByRole("row")).toHaveCount(2);
  await list.getByRole("button", { name: "PrivacyInfo.xcprivacy", exact: true }).click();
  await expect(tab(page, "PrivacyInfo.xcprivacy")).toBeVisible();
  expect(requests.some((request) => request.key === "fs.plist" && request.args[0] === resources!.items[1].path)).toBe(true);
  await tab(page, "App Resources").click();
  await page.getByLabel("Resource category").selectOption("all");
  await page.getByLabel("Search app resources").fill("metadata.appintents");
  await expect(list.getByRole("row")).toHaveCount(2);
  await list.getByRole("button", { name: "extract.actionsdata", exact: true }).click();
  await expect(tab(page, "extract.actionsdata")).toBeVisible();
  await expect(page.getByTestId("documents").locator(".view-lines")).toContainText("SearchIntent");
  await tab(page, "App Resources").click();
  await page.getByLabel("Search app resources").fill("");
  await page.getByLabel("Resource category").selectOption("snapshots");
  await list.getByRole("button", { name: "scene@3x.ktx", exact: true }).click();
  await expect(page.getByRole("img", { name: "scene@3x.ktx, decoded AAPL texture" })).toBeVisible();
  await tab(page, "App Resources").click();
  await list.getByRole("button", { name: /^Show .* in Files$/ }).click();
  await expect(tab(page, "Browser")).toBeVisible();
  await expect.poll(() => requests.some((request) => request.key === "fs.ls" && request.args[0] === "/home/Library/SplashBoard/Snapshots/sceneID:fixture/downscaled")).toBe(true);
  await tab(page, "App Resources").click();
  expect(calls.filter((key) => key === "resources.list")).toHaveLength(1);
  resources = { items: [], truncated: true, issues: [{ path: "/app/Secret.bundle", message: "Permission denied" }] };
  await page.getByRole("button", { name: "Refresh app resources" }).click();
  await expect(page.getByText("Discovery limit reached.", { exact: false })).toBeVisible();
  await page.getByText("Some locations could not be read", { exact: true }).click();
  await expect(page.getByText("/app/Secret.bundle: Permission denied", { exact: true })).toBeVisible();
  await expect(list.getByRole("row")).toHaveCount(1);
  expect(calls.filter((key) => key === "resources.list")).toHaveLength(2);
});

test("file tree opens a pinned Browser and previews share the document stage", async ({ page }) => {
  await files(page);
  const browser = tab(page, "Browser");
  await expect(browser.locator(".dv-default-tab-action")).toHaveCount(0);
  const row = page.getByRole("row").filter({
    has: page.getByRole("button", { name: "Music.plist", exact: true }),
  });
  await row.focus();
  await row.press("Space");
  await expect(row.getByRole("checkbox")).toBeChecked();
  await row.press("Enter");
  await expect(tab(page, "Music.plist")).toBeVisible();
  await page.keyboard.press("ControlOrMeta+Alt+KeyW");
  await expect(tab(page, "Music.plist")).toHaveCount(0);
  await browser.click({ button: "middle" });
  await expect(browser).toBeVisible();
  await page.keyboard.press("ControlOrMeta+Alt+KeyW");
  await expect(browser).toBeVisible();
  const home = page.getByRole("tab", { name: "Home", exact: true });
  const bundle = page.getByRole("tab", { name: "Bundle", exact: true });
  const a = (await home.boundingBox())!, b = (await bundle.boundingBox())!;
  expect(Math.abs(a.width - b.width)).toBeLessThan(2);
  expect(Math.abs(a.x + a.width - b.x)).toBeLessThan(2);
});

test("URL scheme sidebar retains drafts and history without opening documents", async ({ page }, info) => {
  await tool(page, "URL Schemes");
  const panel = page.getByRole("complementary", { name: "URL Schemes", exact: true });
  const tabs = await page.locator(".dv-tab").count();
  await expect(panel.getByRole("textbox", { name: "URL", exact: true })).toHaveCount(0);
  await expect(panel.getByRole("separator")).toHaveCount(0);
  const first = page.getByRole("button", {
    name: "fixture:// Account",
    exact: true,
  });
  await first.click();
  await expect(page.locator(".dv-tab")).toHaveCount(tabs);
  await expect(panel.getByRole("button", { name: "Info.plist", exact: true })).toHaveCount(0);
  const divider = panel.getByRole("separator", { name: "Resize scheme list and editor" });
  const before = (await divider.boundingBox())!.y;
  await divider.press("ArrowUp");
  await expect.poll(async () => (await divider.boundingBox())!.y).toBeLessThan(before);
  const url = page.getByRole("textbox", { name: "URL", exact: true }).filter({
    visible: true,
  });
  await text(url, "fixture://");
  await edit(page, url, "fixture://account/42?mode=test");
  await first.focus();
  await first.press("ArrowDown");
  await expect(
    page.getByRole("button", { name: "fixture-auth:// Account", exact: true }),
  ).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator(".dv-tab")).toHaveCount(tabs);
  expect(calls.filter((key) => key === "url.open")).toHaveLength(0);
  await text(url, "fixture-auth://");
  await first.click();
  await text(url, "fixture://account/42?mode=test");
  await page.getByRole("button", { name: "Send", exact: true }).click();
  await expect(page.getByText("Dispatched", { exact: true })).toBeVisible();
  expect(
    requests.filter((request) => request.key === "url.open").map((request) =>
      request.args
    ),
  ).toEqual([["fixture://account/42?mode=test"]]);
  await edit(page, url, "fixture://fail");
  await page.getByRole("button", { name: "Send", exact: true }).click();
  await expect(page.getByText(/Handler unavailable/)).toBeVisible();
  await page.getByRole("button", {
    name: "fixture://account/42?mode=test",
    exact: true,
  }).click();
  await text(url, "fixture://account/42?mode=test");
  await tool(page, "Loaded Modules");
  await tool(page, "URL Schemes");
  await first.click();
  await text(url, "fixture://account/42?mode=test");
  expect(calls.filter((key) => key === "info.urls")).toHaveLength(1);
  await panel.getByRole("button", { name: "Expand editor", exact: true }).click();
  await expect(page.locator(".dv-tab")).toHaveCount(tabs + 1);
  const expanded = page.getByTestId("documents").getByRole("textbox", { name: "URL", exact: true });
  await text(expanded, "fixture://account/42?mode=test");
  await edit(page, expanded, "fixture://shared-draft");
  await text(panel.getByRole("textbox", { name: "URL", exact: true }), "fixture://shared-draft");
  await tab(page, "Home").click();
  for (const width of [1440, 1024]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await panel.evaluate((element) => element.scrollWidth <= element.clientWidth)).toBe(true);
    await expect(panel.getByRole("textbox", { name: "URL", exact: true })).toBeInViewport();
  }
  await page.screenshot({ path: info.outputPath("url-sidebar.png") });
});

test("capture events continue away from their route and global controls stay accessible", async ({ page }) => {
  await tool(page, "NSURL");
  await expect.poll(() => calls.includes("pins.active")).toBe(true);
  await tool(page, "Home");
  sessions[0].emit("nsurl", {
    event: "requestWillBeSent",
    requestId: "background",
    timestamp: 1,
    request: {
      method: "GET",
      url: "https://example.test/background",
      headers: {},
    },
  });
  await tool(page, "NSURL");
  await expect(
    page.getByText("https://example.test/background", { exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Hooks / 0", exact: true }).click();
  const hooks = page.getByRole("dialog", { name: "Hooks", exact: true });
  await expect(hooks.getByText("No active hooks", { exact: true }))
    .toBeVisible();
  await expect(hooks.getByRole("switch")).toHaveCount(0);
  await page.keyboard.press("Escape");
  await tool(page, "Built-in Hooks");
  await page.getByRole("button", { name: "Expand SQLite", exact: true })
    .click();
  await page.getByRole("checkbox", { name: "sqlite3_open", exact: true })
    .click();
  await page.getByRole("button", { name: "Apply", exact: true }).click();
  await expect(page.getByRole("button", { name: "Hooks / 1", exact: true }))
    .toBeVisible();
  await page.keyboard.press("Escape");
  await tool(page, "Home");
  await page.getByRole("button", { name: "Simulated Location", exact: true })
    .click();
  const location = page.getByRole("dialog", {
    name: "Simulated Location",
    exact: true,
  });
  await location.getByRole("textbox").fill("48.8584, 2.2945");
  await location.getByRole("button", { name: "Search...", exact: true })
    .click();
  await expect(location.getByText("48.858400, 2.294500", { exact: true }))
    .toBeVisible();
  await page.keyboard.press("Escape");
  await tool(page, "Loaded Modules");
  await page.getByRole("button", { name: "Simulated Location", exact: true })
    .click();
  await expect(location.getByText("48.858400, 2.294500", { exact: true }))
    .toBeVisible();
  await location.getByRole("button", { name: "Stop", exact: true }).click();
  await expect.poll(() => calls.includes("geolocation.dismiss")).toBe(true);
  expect(sessions).toHaveLength(1);
});

test(
  "React Native inspects native modules, exports a snapshot and retains selection",
  async ({ page }, info) => {
    await page.setViewportSize({ width: 2560, height: 1440 });
    await tool(page, "React Native Runtime");
    await page.getByRole("button", { name: /bridgeless RCTInstance 0x1234/ })
      .click();
    const search = page.getByRole("textbox", {
      name: "Search native modules",
      exact: true,
    });
    await search.fill("Storage");
    await page.getByRole("button", { name: "FixtureStorage", exact: true })
      .click();
    await expect(page.getByText("file:///app/main.jsbundle", { exact: true }))
      .toBeVisible();
    await expect(page.getByText("- read:resolve:reject:", { exact: true }))
      .toBeVisible();
    await expect(page.getByText("v40@0:8@16@?24@?32", { exact: true }))
      .toBeVisible();
    const downloads = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export", exact: true }).click();
    expect((await downloads).suggestedFilename()).toBe("react-native.json");
    await page.screenshot({ path: info.outputPath("react-native.png") });
    const reads = calls.filter((key) => key === "rn.inspect").length;
    await tool(page, "Home");
    await tool(page, "React Native Runtime");
    await expect(search).toHaveValue("Storage");
    await page.getByRole("complementary", { name: "React Native Runtime" }).getByRole(
      "button",
      { name: "FixtureStorage", exact: true },
    ).click();
    await expect(page.getByText("- read:resolve:reject:", { exact: true }))
      .toBeVisible();
    expect(calls.filter((key) => key === "rn.inspect").length).toBe(reads);
    expect(calls).not.toContain("rn.inject");
    await page.setViewportSize({ width: 1024, height: 768 });
    const panel = page.getByRole("complementary", {
      name: "React Native Runtime",
      exact: true,
    });
    expect(await panel.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
      true,
    );
    await page.screenshot({ path: info.outputPath("react-native-ipad.png") });
  },
);

test("session hex reads bounded HTTP ranges at large offsets", async ({ page }) => {
  const size = 2 ** 31 + 3;
  const ranges: string[] = [];
  await page.route("**/api/download/**", async (route) => {
    const value = route.request().headers().range;
    ranges.push(value);
    const [, first, last] = /^bytes=(\d+)-(\d+)$/.exec(value)!;
    const start = Number(first), end = Number(last);
    expect(end - start + 1).toBeLessThanOrEqual(65536);
    const bytes = Buffer.from(
      Array.from({ length: end - start + 1 }, (_, i) => (start + i) % 256),
    );
    for (
      const request of requests.filter((request) => request.key === "fs.patch")
    ) {
      for (
        const patch of request.args[2] as { offset: number; after: number[] }[]
      ) {
        patch.after.forEach((byte, index) => {
          if (patch.offset + index >= start && patch.offset + index <= end) {
            bytes[patch.offset + index - start] = byte;
          }
        });
      }
    }
    await route.fulfill({
      status: 206,
      headers: { "Content-Range": `bytes ${start}-${end}/${size}` },
      body: bytes,
    });
  });
  await files(page);
  const file = page.getByRole("row").filter({
    has: page.getByRole("button", { name: "Music.plist", exact: true }),
  });
  await file.getByRole("button", { name: "Open with", exact: true }).click();
  await page.getByRole("menuitem", { name: "Hex View", exact: true }).click();
  await expect(
    page.getByRole("gridcell", { name: "Hex byte 00000000: 00", exact: true }),
  ).toBeVisible();
  await page.getByRole("textbox", { name: "Offset", exact: true }).fill(
    "0x80000000",
  );
  await page.getByRole("button", { name: "Go", exact: true }).click();
  await expect(
    page.getByRole("gridcell", { name: "Hex byte 80000000: 00", exact: true }),
  ).toBeVisible();
  expect(ranges).toContain("bytes=2147483648-2147483650");
  expect(calls).not.toContain("fs.read");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByRole("gridcell", {
    name: "Hex byte 80000000: 00",
    exact: true,
  }).click();
  await page.keyboard.type("FF");
  expect(calls).not.toContain("fs.patch");
  await page.getByRole("button", { name: "Commit", exact: true }).click();
  expect(requests.find((request) => request.key === "fs.patch")?.args).toEqual([
    "/home/Music.plist",
    size,
    [{ offset: 2147483648, before: [0], after: [255] }],
  ]);
  await page.getByRole("textbox", { name: "Offset", exact: true }).fill(
    "0x80000000",
  );
  await page.getByRole("button", { name: "Go", exact: true }).click();
  await expect(
    page.getByRole("gridcell", { name: "Hex byte 80000000: FF", exact: true }),
  ).toBeVisible();
});

test("IL2CPP reads static values, explicitly captures instances and opens native methods", async ({ page }) => {
  await page.goto(
    `${base}/il2cpp/class?assemblyName=Assembly-CSharp&fullName=Fixture.GameState`,
  );
  await page.getByRole("tab", { name: "Static values", exact: true }).click();
  await expect(page.getByText("9223372036854775807", { exact: true }))
    .toBeVisible();
  await page.getByRole("tab", { name: "Instances", exact: true }).click();
  expect(calls).not.toContain("il2cpp.instances");
  await page.getByRole("button", { name: "Capture heap", exact: true }).click();
  await expect(page.getByText("0x4321", { exact: true })).toBeVisible();
  const file = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export", exact: true }).click();
  expect((await file).suggestedFilename()).toBe(
    "Fixture.GameState-instances.json",
  );
  await page.getByRole("tab", { name: "Methods (1)", exact: true }).click();
  await page.getByRole("button", { name: "0x00001000", exact: true }).click();
  await expect(page.getByRole("tab", { name: "Linear", exact: true }))
    .toBeVisible();
});

test("IL2CPP keeps version detection failures inside its panel", async ({ page }) => {
  il2cppVersionError = true;
  await tool(page, "IL2CPP Assemblies");
  const panel = page.getByRole("complementary", {
    name: "IL2CPP Assemblies",
    exact: true,
  });
  await expect(panel.getByRole("alert")).toContainText(
    "couldn't determine the Unity version",
  );
  await expect(panel.getByLabel("Unity version", { exact: true }))
    .toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Apply", exact: true }))
    .toHaveCount(0);
});

test(
  "URL builder completes protocols and previews JavaScript without dispatching",
  async ({ page }, info) => {
    await tool(page, "URL Schemes");
    await page.getByRole("button", { name: "fixture:// Account", exact: true })
      .click();
    await page.getByRole("button", { name: "Expand editor", exact: true }).click();
    await tool(page, "Files");
    const url = page.getByRole("textbox", { name: "URL", exact: true });
    await edit(page, url, "fixture-a");
    await url.press("Control+Space");
    await page.getByRole("option", { name: /fixture-auth/ }).click();
    await text(url, "fixture-auth://");
    await page.getByRole("tab", { name: "JavaScript", exact: true }).click();
    const code = page.getByRole("textbox", {
      name: "URL JavaScript",
      exact: true,
    });
    await expect.poll(() => code.evaluate((element) => element.closest(".monaco-editor")?.querySelector(".view-lines")?.textContent?.replace(/\u00a0/g, " "))).toContain("new URLSearchParams(target.search)");
    const baseURL = page.getByRole("textbox", { name: "Base URL", exact: true });
    await baseURL.fill("fixture-auth://account?keep=a%2Bb");
    await page.getByRole("button", { name: "Generate", exact: true }).click();
    await text(page.getByRole("textbox", { name: "Generated URL", exact: true }), "fixture-auth://account?keep=a%2Bb&message=hello+world&data=%7B%22enabled%22%3Atrue%7D");
    await page.screenshot({ path: info.outputPath("url-template.png") });
    await baseURL.fill("fixture-auth://");
    await edit(
      page,
      code,
      'return scheme + "?data=" + encodeURIComponent(btoa("a+b"));',
    );
    await page.getByRole("button", { name: "Generate", exact: true }).click();
    const preview = page.getByRole("textbox", {
      name: "Generated URL",
      exact: true,
    });
    await text(preview, "fixture-auth://?data=YSti");
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await expect(preview).toBeInViewport();
      await expect(page.getByRole("button", { name: "Send", exact: true })).toBeInViewport();
      expect(await page.getByTestId("documents").evaluate((element) => element.scrollWidth <= element.clientWidth)).toBe(true);
      await page.screenshot({ path: info.outputPath(`url-builder-${width}.png`) });
    }
    await page.setViewportSize({ width: 2560, height: 1440 });
    const actions = page.getByRole("toolbar", { name: "URL actions" });
    const modes = await page.getByRole("tab", { name: "JavaScript", exact: true })
      .boundingBox();
    const send = await actions.getByRole("button", {
      name: "Send",
      exact: true,
    }).boundingBox();
    expect(send!.y).toBeGreaterThan(modes!.y + modes!.height);
    const previewBox = await preview.locator("xpath=ancestor::div[contains(@class, 'monaco-editor')][1]").boundingBox();
    expect(send!.y).toBeGreaterThanOrEqual(previewBox!.y + previewBox!.height);
    await page.screenshot({ path: info.outputPath("url-builder-desktop.png") });
    expect(requests.filter((request) => request.key === "url.open"))
      .toHaveLength(0);
    await page.getByRole("button", { name: "Send", exact: true }).click();
    await expect.poll(() =>
      requests.filter((request) => request.key === "url.open").map((request) =>
        request.args
      )
    ).toEqual([["fixture-auth://?data=YSti"]]);
    await edit(page, code, "return 42;");
    await expect(page.getByRole("button", { name: "Send", exact: true }))
      .toBeDisabled();
    await page.getByRole("button", { name: "Generate", exact: true }).click();
    await expect(page.getByRole("alert").filter({ hasText: "string" }))
      .toBeVisible();
    await edit(page, code, "while (true) {}");
    await page.getByRole("button", { name: "Generate", exact: true }).click();
    await expect(page.getByRole("alert").filter({ hasText: /timed out/i }))
      .toBeVisible({ timeout: 5000 });
    await expect(page.getByRole("button", { name: "Generate", exact: true }))
      .toBeEnabled();
    await expect(page.getByRole("button", { name: "Reload", exact: true }))
      .toHaveCount(0);
  },
);

test("URL sidebar evaluates one-line expressions and expands them into return statements", async ({ page }, info) => {
  await tool(page, "URL Schemes");
  const panel = page.getByRole("complementary", { name: "URL Schemes", exact: true });
  await panel.getByRole("button", { name: "fixture:// Account", exact: true }).click();
  await panel.getByRole("tab", { name: "JavaScript", exact: true }).click();
  const expression = panel.getByRole("textbox", { name: "JavaScript expression", exact: true });
  await edit(page, expression, "JSON.str");
  await expression.press("Control+Space");
  await page.getByRole("option", { name: /^stringify/ }).first().click();
  await text(expression, "JSON.stringify");
  await expression.press("Enter");
  await text(expression, "JSON.stringify");
  await edit(page, expression, 'scheme +\n "account?id=" + (20 + 22)');
  await text(expression, 'scheme +  "account?id=" + (20 + 22)');
  await expect(expression.locator("xpath=ancestor::div[contains(@class, 'monaco-editor')][1]").locator(".view-line")).toHaveCount(1);
  await expression.press("ControlOrMeta+Enter");
  await expect(panel.getByRole("textbox", { name: "Generated URL", exact: true })).toHaveValue("fixture://account?id=42");
  expect(calls.filter((key) => key === "url.open")).toHaveLength(0);
  await panel.getByRole("button", { name: "Expand editor", exact: true }).click();
  const doc = page.getByTestId("documents");
  const code = doc.getByRole("textbox", { name: "URL JavaScript", exact: true });
  await text(code, 'return (scheme +  "account?id=" + (20 + 22));');
  const baseURL = doc.getByRole("textbox", { name: "Base URL", exact: true });
  await baseURL.fill("fixture-auth://");
  await expect(doc.getByRole("button", { name: "Send", exact: true })).toBeDisabled();
  await doc.getByRole("button", { name: "Generate", exact: true }).click();
  await text(doc.getByRole("textbox", { name: "Generated URL", exact: true }), "fixture-auth://account?id=42");
  await expect(panel.getByRole("textbox", { name: "Generated URL", exact: true })).toHaveValue("fixture-auth://account?id=42");
  const divider = doc.getByRole("separator", { name: "Resize code and generated URL", exact: true });
  const before = (await divider.boundingBox())!.y;
  await divider.press("ArrowUp");
  await expect.poll(async () => (await divider.boundingBox())!.y).toBeLessThan(before);
  await panel.getByRole("button", { name: "Send", exact: true }).click();
  await expect.poll(() => requests.filter((request) => request.key === "url.open").map((request) => request.args)).toEqual([["fixture-auth://account?id=42"]]);
  await expect(doc.getByText("Dispatched", { exact: true })).toBeVisible();
  await page.screenshot({ path: info.outputPath("url-expression-expanded.png") });
  await edit(page, expression, "42");
  await panel.getByRole("button", { name: "Generate", exact: true }).click();
  await expect(panel.getByRole("alert")).toContainText("string");
  await expect(panel.getByRole("button", { name: "Send", exact: true })).toBeDisabled();
});

test("Android schemes preserve host metadata and dispatch a VIEW intent", async ({ page }) => {
  await page.goto("/workspace/droid/fixture/app/test.fixture/urls");
  await page.getByRole("button", {
    name: "https:// test.fixture.LinkActivity",
    exact: true,
  }).click();
  const url = page.getByRole("textbox", { name: "URL", exact: true });
  await text(url, "https://links.fixture.test");
  await page.getByText("Details", { exact: true }).click();
  await expect(page.getByText("android.intent.action.VIEW", { exact: true }))
    .toBeVisible();
  await edit(page, url, "https://links.fixture.test/account?id=42");
  await url.press("ControlOrMeta+Enter");
  await expect.poll(() =>
    requests.filter((r) => r.key === "activities.start").map((r) => r.args)
  ).toEqual([[{
    action: "android.intent.action.VIEW",
    data: "https://links.fixture.test/account?id=42",
  }]]);
});

test("device details stay global and unsupported small screens preserve the session", async ({ page }) => {
  await page.getByRole("button", { name: "Device Info", exact: true }).click();
  await expect(
    page.getByRole("dialog").getByText("Fixture Phone", { exact: true }),
  ).toBeVisible();
  await page.keyboard.press("Escape");
  await page.setViewportSize({ width: 767, height: 900 });
  await expect(page.getByRole("alert").filter({ hasText: /desktop|tablet/i }))
    .toBeVisible();
  await page.setViewportSize({ width: 768, height: 1024 });
  await expect(page.getByRole("alert").filter({ hasText: /desktop|tablet/i }))
    .toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Fixture" })).toBeVisible();
  expect(sessions).toHaveLength(1);
});

test(
  "Flutter tools open engine documents and channel-filtered Traffic tabs",
  async ({ page }, info) => {
    await page.setViewportSize({ width: 2560, height: 1440 });
    await tool(page, "Flutter Runtime");
    const panel = page.getByRole("complementary", {
      name: "Flutter Runtime",
      exact: true,
    });
    await expect(panel.getByText("isolates/42", { exact: true })).toBeVisible();
    await panel.getByRole("button", {
      name: "FlutterEngine 0x4567",
      exact: true,
    }).click();
    await expect(
      page.getByRole("button", { name: "FixturePlugin", exact: true }),
    ).toBeVisible();
    const download = page.waitForEvent("download");
    await panel.getByRole("button", { name: "Export", exact: true }).click();
    expect((await download).suggestedFilename()).toBe("flutter.json");
    await panel.getByRole("tab", { name: /Channels/ }).click();
    await expect(panel).toContainText("FlutterStandardMethodCodec");
    await panel.getByRole("button", { name: "fixture/storage", exact: true })
      .click();
    await expect(tab(page, "Traffic / fixture/storage")).toBeVisible();
    await expect(
      page.getByRole("textbox", {
        name: "Search channel traffic",
        exact: true,
      }),
    ).toHaveValue("");
    await expect(
      page.getByRole("button", { name: "All channels", exact: true }),
    ).toBeVisible();
    await page.screenshot({ path: info.outputPath("flutter-desktop.png") });
    await page.getByRole("button", { name: "Start", exact: true }).click();
    await expect(page.getByRole("button", { name: "Hooks / 1", exact: true }))
      .toBeVisible();
    await page.getByRole("button", { name: "Hooks / 1", exact: true }).click();
    await page.getByRole("dialog", { name: "Hooks", exact: true }).getByRole(
      "checkbox",
      { name: "Flutter Channels", exact: true },
    ).click();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("button", { name: "Start", exact: true }))
      .toBeVisible();
    await page.setViewportSize({ width: 1024, height: 768 });
    await panel.getByRole("button", { name: "fixture/storage", exact: true })
      .click();
    await expect(tab(page, "Traffic / fixture/storage")).toHaveCount(1);
    expect(await panel.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
      true,
    );
    await page.screenshot({ path: info.outputPath("flutter-ipad.png") });
    expect(sessions).toHaveLength(1);
  },
);

test("connection indicators follow app suspension and keep the workspace attached", async ({ page }) => {
  const footer = page.getByRole("contentinfo");
  await expect(footer.getByRole("button", { name: "Connected", exact: true }))
    .toBeVisible();
  await expect(page.locator("#workspace-status").locator("..")).not
    .toContainText("Target");
  const loads = calls.filter((key) => key === "info.plist").length;
  for (
    const [event, label] of [
      ["inactive", "Inactive"],
      ["background", "Suspended"],
      ["foreground", "Inactive"],
      ["active", "Connected"],
    ]
  ) {
    sessions[0].emit("lifecycle", event);
    await expect(footer.getByRole("button", { name: label, exact: true }))
      .toBeVisible();
    expect(sessions).toHaveLength(1);
    expect(sessions[0].connected).toBe(true);
  }
  expect(calls.filter((key) => key === "info.plist")).toHaveLength(loads);
  sessions[0].emit("lifecycle", "background");
  await expect(footer.getByRole("button", { name: "Suspended", exact: true }))
    .toBeVisible();
  sessions[0].disconnect(true);
  await expect(
    footer.getByRole("button", { name: "Disconnected", exact: true }),
  ).toBeVisible();
  await expect(footer.getByRole("button", { name: "Suspended", exact: true }))
    .toHaveCount(0);
});

test("Home stays pinned and its directory links reveal folders in the pinned Browser", async ({ page }) => {
  await expect(page.getByRole("region", { name: "App summary" })).toContainText(
    "Fixture",
  );
  await page.getByRole("button", { name: "Languages / 3", exact: true })
    .click();
  await expect(page.getByRole("dialog")).toContainText("Italian");
  await page.keyboard.press("Escape");
  await expect(page.getByText("Bundle container", { exact: true })).toHaveCount(
    0,
  );
  await expect(page.getByRole("region", { name: "App details", exact: true }))
    .toBeVisible();
  await expect(page.getByRole("button", { name: "/home/tmp", exact: true }))
    .toBeVisible();
  await expect(
    page.getByRole("button", { name: "Copy Executable", exact: true }),
  ).toBeVisible();
  const home = tab(page, "Home");
  await expect(home.locator(".dv-default-tab-action")).toHaveCount(0);
  await home.click({ button: "middle" });
  await expect(home).toBeVisible();
  await home.click();
  await page.keyboard.press("ControlOrMeta+Alt+KeyW");
  await expect(home).toBeVisible();
  for (const path of ["/home", "/app"]) {
    await home.click();
    await page.getByRole("region", { name: "Directories", exact: true })
      .getByRole("button", { name: path, exact: true }).click();
    await expect(tab(page, "Browser")).toBeVisible();
    await expect(
      page.getByRole("complementary", { name: "Files", exact: true }),
    ).toBeVisible();
    await expect(page.getByTestId("browser-directory")).toHaveText(path);
    await expect(home).toBeVisible();
  }
  await page.reload();
  await expect(home).toBeVisible();
  await expect(home.locator(".dv-default-tab-action")).toHaveCount(0);
  await expect(tab(page, "Browser")).toBeVisible();
});

test("KeyChain password and inline UserDefaults data commit through their own APIs", async ({ page }) => {
  await tool(page, "KeyChain");
  await page.getByRole("row").filter({ hasText: "Fixture secret" }).click();
  await page.getByRole("region", { name: "Keychain item", exact: true })
    .getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByRole("gridcell", {
    name: "Hex byte 00000000: 00",
    exact: true,
  }).click();
  await page.keyboard.type("42");
  expect(calls).not.toContain("keychain.patch");
  await tab(page, "KeyChain").click({ button: "middle" });
  await expect(tab(page, "KeyChain")).toBeVisible();
  await page.getByRole("button", { name: "Commit", exact: true }).click();
  await expect(
    page.getByRole("gridcell", { name: "Hex byte 00000000: 42", exact: true }),
  ).toBeVisible();
  expect(requests.find((request) => request.key === "keychain.patch")?.args)
    .toEqual(["fixture-ref", "generic", 256, [{
      offset: 0,
      before: [0],
      after: [66],
    }]]);
  await tool(page, "UserDefaults");
  await page.getByRole("button", { name: "Bytes / BinaryPreference" }).click();
  await page.getByRole("row").filter({ has: page.getByRole("grid") }).getByRole(
    "button",
    { name: "Edit", exact: true },
  ).click();
  await page.getByRole("gridcell", {
    name: "Hex byte 00000000: 00",
    exact: true,
  }).click();
  await page.keyboard.type("AB");
  await page.getByRole("button", { name: "Commit", exact: true }).click();
  await expect(
    page.getByRole("gridcell", { name: "Hex byte 00000000: AB", exact: true }),
  ).toBeVisible();
  expect(requests.find((request) => request.key === "userdefaults.patch")?.args)
    .toEqual(["BinaryPreference", 4, [{
      offset: 0,
      before: [0],
      after: [171],
    }]]);
});

test("module menus retain all analysis and download actions in compact panels", async ({ page }) => {
  await tool(page, "Loaded Modules");
  const panel = page.getByRole("complementary", {
    name: "Loaded Modules",
    exact: true,
  });
  await expect(panel.getByRole("button", { name: "/app/Fixture", exact: true }))
    .toBeVisible();
  await panel.getByRole("button", { name: "Actions: Fixture" }).click();
  for (
    const name of [
      "Imports",
      "Exports",
      "Symbols",
      "Sections",
      "Runtime types",
      "Open for analysis",
      "Open in new window",
      "Dump Decrypted",
    ]
  ) {
    await expect(page.getByRole("menuitem", { name, exact: true }))
      .toBeVisible();
  }
});

test("KeyChain raw data uses the interactive hex viewer", async ({ page }) => {
  await tool(page, "KeyChain");
  await page.getByRole("row").filter({ hasText: "Fixture secret" }).click();
  const first = page.getByRole("gridcell", {
    name: "Hex byte 00000000: 00",
    exact: true,
  });
  await first.click();
  await first.press("Shift+ArrowRight");
  await expect(
    page.getByRole("gridcell", { name: "Hex byte 00000001: 01", exact: true }),
  ).toHaveAttribute("aria-selected", "true");
  const inspector = page.getByRole("complementary", {
    name: "Inspector",
    exact: true,
  });
  if (!(await inspector.isVisible())) {
    await page.getByRole("button", { name: "Inspector", exact: true }).click();
  }
  await expect(
    inspector.locator("div").filter({
      has: page.locator("dt", { hasText: /^Uint16$/ }),
    }).last(),
  ).toContainText("256");
  await page.getByRole("textbox", { name: "Offset", exact: true }).fill("0xf0");
  await page.getByRole("button", { name: "Go", exact: true }).click();
  await expect(
    page.getByRole("gridcell", { name: "Hex byte 000000F0: F0", exact: true }),
  ).toBeFocused();
  await page.getByRole("row").filter({ hasText: "Invalid secret" }).click();
  await expect(
    page.getByRole("alert").filter({ hasText: "Invalid Base64 data" }),
  ).toBeVisible();
  await expect(page.getByRole("grid")).toHaveCount(0);
});

test("UserDefaults edits numbers and strings inline without losing focus or large integers", async ({ page }) => {
  await tool(page, "UserDefaults");
  const row = page.getByRole("row").filter({ hasText: "Rating" });
  await row.locator("pre").dblclick();
  const input = row.getByRole("textbox", { name: "Value / Rating" });
  await expect(input).toBeFocused();
  await input.fill("");
  await input.pressSequentially("9223372036854775807");
  await expect(input).toHaveValue("9223372036854775807");
  await expect(input).toBeFocused();
  await input.press("Enter");
  await expect(row.locator("pre")).toHaveText("9223372036854775807");
  expect(
    requests.find((request) => request.key === "userdefaults.update")?.args,
  ).toEqual(["Rating", "9223372036854775807", {
    type: "number",
    readable: "100",
  }]);
  await row.locator("pre").dblclick();
  await input.fill("invalid");
  await input.press("Enter");
  await expect(row.getByRole("alert")).toContainText("finite decimal");
  await expect(input).toHaveValue("invalid");
  await input.press("Escape");
  await expect(row.locator("pre")).toHaveText("9223372036854775807");
  const greeting = page.getByRole("row").filter({ hasText: "Greeting" });
  await greeting.locator("pre").dblclick();
  const text = greeting.getByRole("textbox", { name: "Value / Greeting" });
  await text.fill("updated");
  await text.press("Enter");
  await expect(greeting.locator("pre")).toHaveText("updated");
});

test("Threads and Stalker are not exposed in the GUI", async ({ page }) => {
  await expect(page.getByRole("button", { name: "Threads", exact: true }))
    .toHaveCount(0);
  await tool(page, "Loaded Modules");
  await moduleAction(page, "Exports");
  await expect(
    page.getByRole("button", { name: "Trace next call: entry", exact: true }),
  ).toHaveCount(0);
  await page.getByRole("button", { name: "0x1000", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Trace next call", exact: true }),
  ).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Trace analysis", exact: true }),
  ).toHaveCount(0);
  expect(calls).not.toContain("threads.trace");
  expect(calls).not.toContain("threads.start");
  expect(calls).not.toContain("threads.arm");
  expect(calls).not.toContain("threads.stop");
  expect(calls).not.toContain("threads.code");
  expect(calls).not.toContain("threads.list");
  expect(calls).not.toContain("threads.stack");
});

for (const platform of ["fruity", "droid"]) {
  test(
    `${platform} hook tree controls groups and the popover contains only active leaves`,
    async ({ page }, info) => {
      if (platform === "droid") {
        await page.goto(base.replace("fruity", "droid"));
      }
      await page.setViewportSize({ width: 2560, height: 1440 });
      await tool(page, "Built-in Hooks");
      const panel = page.getByRole("complementary", {
        name: "Built-in Hooks",
        exact: true,
      });
      await expect(panel.getByRole("textbox")).toHaveCount(0);
      const group = panel.getByRole("checkbox", {
        name: "SQLite",
        exact: true,
      });
      await panel.getByRole("button", { name: "Expand SQLite", exact: true })
        .click();
      await panel.getByRole("checkbox", { name: "sqlite3_open", exact: true })
        .click();
      await expect(group).toHaveAttribute("aria-checked", "mixed");
      await group.click();
      await expect(group).toBeChecked();
      expect(calls).not.toContain("pins.apply");
      await expect(page.getByRole("button", { name: "Hooks / 0", exact: true }))
        .toBeVisible();
      await panel.getByRole("button", { name: "Apply", exact: true }).click();
      await page.getByRole("button", { name: "Hooks / 3", exact: true })
        .click();
      const popup = page.getByRole("dialog", { name: "Hooks", exact: true });
      await expect(popup.getByText("Network", { exact: true })).toHaveCount(0);
      await expect(popup.getByText("absent", { exact: true })).toHaveCount(0);
      await popup.getByRole("checkbox", { name: "sqlite3_open", exact: true })
        .click();
      await expect(
        popup.getByRole("checkbox", { name: "sqlite3_open", exact: true }),
      ).not.toBeChecked();
      await popup.getByRole("button", { name: "Disable All", exact: true })
        .click();
      await expect(page.getByRole("button", { name: "Hooks / 0", exact: true }))
        .toBeVisible();
      await expect(popup.getByRole("checkbox")).toHaveCount(3);
      await popup.getByRole("button", { name: "Enable All", exact: true })
        .click();
      await expect(page.getByRole("button", { name: "Hooks / 3", exact: true }))
        .toBeVisible();
      await popup.getByRole("button", {
        name: "Remove sqlite3_open",
        exact: true,
      }).click();
      await expect(popup.getByRole("checkbox")).toHaveCount(2);
      await expect(group).toHaveAttribute("aria-checked", "mixed");
      await page.screenshot({ path: info.outputPath("hooks-desktop.png") });
      await page.keyboard.press("Escape");
      await page.setViewportSize({ width: 1024, height: 768 });
      const row = panel.getByRole("treeitem", { name: "SQLite", exact: true });
      await row.focus();
      await row.press("ArrowLeft");
      await expect(row).toHaveAttribute("aria-expanded", "false");
      await row.press("ArrowRight");
      await row.press("Space");
      await expect(group).toBeChecked();
      await row.press("Space");
      await expect(group).not.toBeChecked();
      await panel.getByRole("button", { name: "Apply", exact: true }).click();
      await expect(page.getByRole("button", { name: "Hooks / 0", exact: true }))
        .toBeVisible();
      expect(await panel.evaluate((el) => el.scrollWidth <= el.clientWidth))
        .toBe(true);
      await page.screenshot({ path: info.outputPath("hooks-ipad.png") });
    },
  );
}

test(
  "KeyChain uses a separate inspector at desktop and tablet sizes and opens dockable items",
  async ({ page }, info) => {
    await page.setViewportSize({ width: 2560, height: 1440 });
    await tool(page, "KeyChain");
    const row = page.getByRole("row").filter({ hasText: "Fixture secret" });
    await row.click();
    const list = page.getByTestId("keychain-list");
    const inspector = page.getByTestId("keychain-inspector");
    const left = (await list.boundingBox())!,
      right = (await inspector.boundingBox())!;
    expect(right.x).toBeGreaterThanOrEqual(left.x + left.width - 1);
    expect(Math.abs(right.y - left.y)).toBeLessThan(2);
    await expect(row.getByRole("grid")).toHaveCount(0);
    await page.screenshot({ path: info.outputPath("keychain-desktop.png") });
    await inspector.getByRole("button", { name: "Edit", exact: true }).click();
    await inspector.getByRole("gridcell", {
      name: "Hex byte 00000000: 00",
      exact: true,
    }).click();
    await page.keyboard.type("42");
    await page.getByRole("row").filter({ hasText: "Invalid secret" }).click();
    await expect(row).toHaveAttribute("aria-selected", "true");
    await page.getByRole("tab", { name: "Certificates", exact: true }).click();
    await expect(page.getByRole("tab", { name: "All Items", exact: true }))
      .toHaveAttribute("aria-selected", "true");
    await page.setViewportSize({ width: 1024, height: 768 });
    await expect.poll(async () =>
      Math.abs(
        (await inspector.boundingBox())!.x - (await list.boundingBox())!.x,
      )
    ).toBeLessThan(2);
    const top = (await list.boundingBox())!,
      bottom = (await inspector.boundingBox())!;
    expect(bottom.y).toBeGreaterThanOrEqual(top.y + top.height - 1);
    await expect(inspector.getByRole("button", { name: "Commit", exact: true }))
      .toBeEnabled();
    await expect(
      inspector.getByRole("gridcell", {
        name: "Hex byte 00000000: 42",
        exact: true,
      }),
    ).toBeVisible();
    await inspector.getByRole("button", { name: "Cancel", exact: true })
      .click();
    await page.screenshot({ path: info.outputPath("keychain-ipad.png") });
    await row.dblclick();
    await expect(tab(page, "Fixture secret")).toBeVisible();
    const saved = await page.evaluate(() =>
      Object.values(localStorage).filter((value) =>
        value.includes('"keychainItem"')
      )
    );
    expect(saved.join("")).not.toContain('"raw"');
    expect(saved.join("")).toContain('"reference":"fixture-ref"');
    await page.reload();
    await expect(tab(page, "Fixture secret")).toBeVisible();
    await expect(
      page.getByRole("gridcell", {
        name: "Hex byte 00000000: 00",
        exact: true,
      }),
    ).toBeVisible();
    await tab(page, "KeyChain").click();
    await page.getByRole("tab", { name: "Certificates", exact: true }).click();
    await page.getByRole("row").filter({ hasText: "Fixture certificate" })
      .click();
    await expect(inspector.getByRole("button", { name: "Edit", exact: true }))
      .toHaveCount(0);
    await inspector.getByRole("tab", { name: "Attributes", exact: true })
      .click();
    await expect(inspector.getByText("Certificate", { exact: true }).last())
      .toBeVisible();
  },
);

test("Alt W closes documents, preserves pinned tabs and guards unsaved edits", async ({ page }) => {
  await page.keyboard.press("Alt+KeyW");
  await expect(tab(page, "Home")).toBeVisible();
  await tool(page, "KeyChain");
  await page.getByRole("row").filter({ hasText: "Fixture secret" }).click();
  const inspector = page.getByRole("region", {
    name: "Keychain item",
    exact: true,
  });
  await inspector.getByRole("button", { name: "Edit", exact: true }).click();
  await inspector.getByRole("gridcell", {
    name: "Hex byte 00000000: 00",
    exact: true,
  }).click();
  await page.keyboard.type("42");
  await page.getByRole("button", { name: "Reset Workspace", exact: true })
    .click();
  await expect(tab(page, "Home")).toBeVisible();
  await page.keyboard.press("Alt+KeyW");
  await expect(tab(page, "KeyChain")).toBeVisible();
  await inspector.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.keyboard.press("Alt+KeyW");
  await expect(tab(page, "KeyChain")).toHaveCount(0);
  await expect(tab(page, "Home")).toBeVisible();
  await tool(page, "KeyChain");
  await page.keyboard.press("ControlOrMeta+KeyK");
  await page.getByRole("dialog").getByRole("combobox").fill("Close");
  await page.getByRole("option").filter({ hasText: "Close" }).click();
  await expect(tab(page, "KeyChain")).toHaveCount(0);
  expect(page.isClosed()).toBe(false);
});

test("hook expansion reports loading and retry, while draft selections can be discarded", async ({ page }) => {
  branchDelay = 700;
  branchError = true;
  await tool(page, "Built-in Hooks");
  const panel = page.getByRole("complementary", {
    name: "Built-in Hooks",
    exact: true,
  });
  await panel.getByRole("button", { name: "Expand SQLite", exact: true })
    .click();
  await expect(panel.getByRole("treeitem", { name: "SQLite", exact: true }))
    .toHaveAttribute("aria-busy", "true");
  await expect(panel.getByRole("status")).toBeVisible();
  await expect(panel.getByRole("alert")).toContainText("Discovery failed");
  branchError = false;
  await panel.getByRole("button", { name: "Retry", exact: true }).click();
  await panel.getByRole("checkbox", { name: "sqlite3_open", exact: true })
    .click();
  await expect(panel.getByRole("button", { name: "Apply", exact: true }))
    .toBeEnabled();
  await panel.getByRole("button", { name: "Discard", exact: true }).click();
  await expect(
    panel.getByRole("checkbox", { name: "sqlite3_open", exact: true }),
  ).not.toBeChecked();
  await expect(panel.getByRole("button", { name: "Apply", exact: true }))
    .toBeDisabled();
  expect(calls).not.toContain("pins.apply");
  expect(calls).not.toContain("pins.set");
});

test(
  "native hook prototypes validate in Monaco, complete types and retain their source when paused",
  async ({ page }, info) => {
    await page.route(
      "**/api/signatures?**",
      (route) => route.fulfill({ json: { match: null } }),
    );
    await tool(page, "Loaded Modules");
    await moduleAction(page, "Exports");
    await page.getByRole("button", { name: "Hook", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "entry", exact: true });
    await dialog.getByRole("tab", { name: "C prototype", exact: true }).click();
    const input = dialog.getByRole("textbox", {
      name: "C prototype",
      exact: true,
    });
    await edit(page, input, "unknown_t entry(void);");
    await expect(dialog.getByRole("alert")).toContainText("Unknown");
    await expect(dialog.getByRole("button", { name: "Add Hook", exact: true }))
      .toBeDisabled();
    await edit(page, input, "int entry(int x,);");
    await expect(dialog.getByRole("alert")).toContainText("parameter");
    await edit(page, input, "uint");
    await input.press("Control+Space");
    await expect(
      dialog.getByRole("option").filter({ hasText: "uint32_t" }).first(),
    ).toBeVisible();
    await input.press("Escape");
    const prototype = "int entry(const char *name, pid_t pid, void *context);";
    await edit(page, input, prototype);
    await expect(dialog.getByRole("alert")).toHaveCount(0);
    await expect(
      dialog.getByText("int (char *, int, pointer)", { exact: true }),
    ).toBeVisible();
    await page.setViewportSize({ width: 1024, height: 768 });
    await page.screenshot({
      path: info.outputPath("native-prototype-ipad.png"),
    });
    await dialog.getByRole("button", { name: "Add Hook", exact: true }).click();
    await expect.poll(() =>
      requests.filter((request) => request.key === "native.hook").length
    ).toBe(1);
    expect(requests.find((request) => request.key === "native.hook")?.args)
      .toEqual(["/app/Fixture", "entry", {
        returns: "int",
        args: ["char *", "int", "pointer"],
        prototype,
      }]);
    const popup = page.getByRole("dialog", { name: "Hooks", exact: true });
    await popup.getByRole("checkbox", { name: "entry", exact: true }).click();
    await expect(popup.getByRole("checkbox", { name: "entry", exact: true }))
      .not.toBeChecked();
    await popup.getByRole("button", { name: "Enable All", exact: true })
      .click();
    await expect(popup.getByRole("checkbox", { name: "entry", exact: true }))
      .toBeChecked();
    await popup.getByRole("button", { name: "Remove entry", exact: true })
      .click();
    await expect(popup.getByRole("checkbox", { name: "entry", exact: true }))
      .toHaveCount(0);
  },
);

test(
  "module details keep compact navigation and virtualize a UIKitCore-sized class catalog",
  async ({ page }, info) => {
    modules = [{
      name: "UIKitCore",
      path: "/System/Library/PrivateFrameworks/UIKitCore.framework/UIKitCore",
      base: "0x1000",
      size: 80000000,
    }];
    await page.setViewportSize({ width: 2560, height: 1440 });
    await tool(page, "Loaded Modules");
    await expect(page.locator('[data-testid="module-header"]:visible'))
      .toHaveCount(0);
    await page.getByRole("button", { name: "Actions: UIKitCore", exact: true })
      .click();
    await page.getByRole("menuitem", { name: "Classes", exact: true }).click();
    const search = page.getByRole("textbox", {
      name: "Search module classes",
      exact: true,
    });
    await expect(page.getByText("12,000 / 12,000", { exact: true }))
      .toBeVisible();
    const list = page.getByLabel("Module classes", { exact: true });
    expect(await list.locator("[data-nav-index]").count()).toBeLessThan(250);
    await list.locator("[data-nav-index]").first().focus();
    await page.keyboard.press("End");
    await expect(list.locator("[data-nav-index='11999']")).toBeFocused();
    await search.fill("Class00042");
    await expect(
      page.getByRole("button", { name: "UIFixtureClass00042", exact: true }),
    ).toBeVisible();
    await page.screenshot({
      path: info.outputPath("module-classes-desktop.png"),
    });
    await page.getByRole("button", { name: "UIFixtureClass00042", exact: true })
      .click();
    await expect(tab(page, "UIFixtureClass00042")).toBeVisible();
    await tab(page, "UIKitCore: Classes").click();
    await expect(search).toHaveValue("Class00042");
    await page.setViewportSize({ width: 1024, height: 768 });
    await search.fill("");
    expect(await list.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
      true,
    );
    await page.screenshot({ path: info.outputPath("module-classes-ipad.png") });
  },
);

test(
  "IL2CPP searches unopened assemblies, reports failed indexing and keeps docked class views",
  async ({ page }, info) => {
    il2cppError = true;
    await page.setViewportSize({ width: 1024, height: 768 });
    await tool(page, "IL2CPP Assemblies");
    const panel = page.getByRole("complementary", {
      name: "IL2CPP Assemblies",
      exact: true,
    });
    await expect(panel.getByRole("button", { name: "Threads", exact: true }))
      .toHaveCount(0);
    const search = panel.getByRole("textbox", {
      name: "Search assemblies and classes",
    });
    await search.fill("GameState");
    await expect(
      panel.getByRole("treeitem", { name: "Fixture.GameState", exact: true }),
    ).toBeVisible();
    await expect(panel.getByRole("alert")).toContainText(
      "Assembly unavailable",
    );
    il2cppError = false;
    await panel.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(
      panel.getByRole("treeitem", { name: "Optional.GameState", exact: true }),
    ).toBeVisible();
    await panel.getByRole("treeitem", {
      name: "Fixture.GameState",
      exact: true,
    }).click();
    await expect(tab(page, "Fixture.GameState")).toBeVisible();
    await page.getByRole("tab", { name: "Static values", exact: true }).click();
    await expect(page.getByText("9223372036854775807", { exact: true }))
      .toBeVisible();
    await expect(panel.getByRole("region", { name: "Unity runtime" }))
      .toContainText("Unity 2022.3");
    await expect(panel.getByRole("button", { name: "Runtime", exact: true }))
      .toHaveCount(0);
    await expect(tab(page, "Fixture.GameState")).toBeVisible();
    await expect(search).toHaveValue("GameState");
    await page.screenshot({ path: info.outputPath("il2cpp-ipad.png") });
    expect(await panel.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
      true,
    );
    await search.fill("");
    await panel.getByRole("treeitem", { name: "mscorlib / 2000", exact: true })
      .focus();
    await page.keyboard.press("ArrowRight");
    await expect(
      panel.getByRole("treeitem", {
        name: "System.FixtureType0000",
        exact: true,
      }),
    ).toBeVisible();
    expect(await panel.locator("[data-nav-index]").count()).toBeLessThan(100);
    await search.fill("mscorlib");
    await expect(
      panel.getByRole("treeitem", {
        name: "System.FixtureType0000",
        exact: true,
      }),
    ).toBeVisible();
    await panel.getByRole("treeitem", { name: "mscorlib", exact: true })
      .focus();
    await page.keyboard.press("ArrowRight");
    await expect(
      panel.getByRole("treeitem", {
        name: "System.FixtureType0000",
        exact: true,
      }),
    ).toBeFocused();
  },
);

test("runtime tools and their documents remain separate across reload", async ({ page }) => {
  await tool(page, "React Native Runtime");
  const panel = page.getByRole("complementary", {
    name: "React Native Runtime",
    exact: true,
  });
  await panel.getByRole("button", { name: "FixtureStorage", exact: true })
    .click();
  await panel.getByRole("button", { name: "Console 0x1234", exact: true })
    .click();
  await expect(tab(page, "FixtureStorage")).toBeVisible();
  await expect(tab(page, "Console / 0x1234")).toBeVisible();
  await expect.poll(() => requests.filter((request) => request.key === "rn.inject" && request.args[2] === globalNames).length).toBe(1);
  const input = page.getByRole("textbox", { name: "React Native REPL input", exact: true });
  await edit(page, input, "1 + 1");
  await input.press("Enter");
  await expect.poll(() => requests.filter((request) => request.key === "rn.inject" && request.args[2] !== globalNames).length)
    .toBe(1);
  await page.reload();
  await expect(tab(page, "FixtureStorage")).toBeVisible();
  await expect(tab(page, "Console / 0x1234")).toBeVisible();
  await expect(
    page.getByRole("navigation", { name: "Navigation", exact: true }).getByRole(
      "button",
      { name: "React Native Runtime", exact: true },
    ),
  ).toHaveAttribute("aria-pressed", "true");
  await tab(page, "FixtureStorage").click();
  await expect(page.getByText("- read:resolve:reject:", { exact: true }))
    .toBeVisible();
});

test(
  "bundle findings connect to exact endpoint traffic and registered runtime modules",
  async ({ page }, info) => {
    const { hermes } = await import("../scripts/fixtures/hermes");
    const endpoint = "https://api.fixture.test/v1";
    await page.route(
      "**/api/download/**",
      (route) =>
        route.fulfill({
          body: Buffer.from(
            hermes(["main", endpoint, "FixtureStorage", "fixture/storage"]),
          ),
        }),
    );
    await page.route(
      "**/api/history/nsurl/**",
      (route) =>
        route.fulfill({
          json: {
            total: 2,
            requests: [
              {
                id: "matched",
                method: "GET",
                url: `${endpoint}?id=2`,
                statusCode: 200,
                size: "12",
                startTime: 1000,
                requestHeaders: {},
              },
              {
                id: "different",
                method: "GET",
                url: `${endpoint}0`,
                statusCode: 200,
                size: "12",
                startTime: 1001,
                requestHeaders: {},
              },
            ],
          },
        }),
    );
    await tool(page, "React Native Runtime");
    await page.getByRole("tab", { name: "Bundles / 0", exact: true }).click();
    await page.getByRole("button", {
      name: "Analyze current bundle",
      exact: true,
    }).click();
    await page.getByRole("button", { name: "Findings 1", exact: true }).click();
    await page.getByRole("button", {
      name: new RegExp(`0x.*${endpoint.replaceAll(".", "\\.")}$`),
    }).click();
    await page.getByRole("button", { name: "Find matches", exact: true })
      .click();
    await expect(page.getByText("1 endpoint matches", { exact: true }))
      .toBeVisible();
    await page.getByRole("button", { name: "Open traffic", exact: true })
      .click();
    await expect(page.getByRole("textbox", { name: "Filter requests" }))
      .toBeVisible();
    await expect(
      page.getByRole("cell", { name: `${endpoint}?id=2`, exact: true }),
    ).toBeVisible();
    await expect(page.getByRole("cell", { name: `${endpoint}0`, exact: true }))
      .toHaveCount(0);
    await page.getByRole("button", { name: /^main.jsbundle \/ #/ }).click();
    await expect(page.getByText("endpoint / candidate", { exact: true }))
      .toBeVisible();
    await page.getByRole("button", { name: "Strings 4", exact: true }).click();
    await page.getByRole("button", { name: /0x.* FixtureStorage$/ }).click();
    await page.getByRole("button", { name: "Find matches", exact: true })
      .click();
    await page.getByRole("region", { name: "Runtime evidence" }).getByRole(
      "button",
      { name: "FixtureStorage", exact: true },
    ).click();
    await expect(page.getByText("- read:resolve:reject:", { exact: true }))
      .toBeVisible();
    await page.getByRole("button", { name: /^main.jsbundle \/ #/ }).click();
    await page.getByRole("button", { name: /0x.* fixture\/storage$/ }).click();
    await page.getByRole("button", { name: "Find matches", exact: true })
      .click();
    await page.getByRole("region", { name: "Runtime evidence" }).getByRole(
      "button",
      { name: "fixture/storage", exact: true },
    ).click();
    await expect(tab(page, "Traffic / fixture/storage")).toBeVisible();
    await expect(
      page.getByRole("button", { name: "All channels", exact: true }),
    ).toBeVisible();
    expect(calls).not.toContain("rn.inject");
    expect(calls).not.toContain("pins.start");
    await page.setViewportSize({ width: 1024, height: 768 });
    await page.screenshot({ path: info.outputPath("static-runtime-ipad.png") });
  },
);

test("Home expands declared permission details without replacing the document", async ({ page }) => {
  await page.getByRole("button", { name: "Permissions / 1", exact: true })
    .click();
  await expect(page.getByRole("region", { name: "Declared permissions" }))
    .toContainText("NSCameraUsageDescription");
  await expect(page.getByRole("region", { name: "Declared permissions" }))
    .toContainText("Scan a test code");
  await expect(tab(page, "Info.plist")).toHaveCount(0);
});

test("reset restores a single pinned Home group and persists the default workspace", async ({ page }) => {
  await tool(page, "Info.plist");
  await page.getByRole("button", { name: "Split right", exact: true }).click();
  await expect(page.locator(".dv-tabs-and-actions-container")).toHaveCount(2);
  await page.getByRole("button", { name: "Reset Workspace", exact: true })
    .click();
  await expect(page.locator(".dv-tab")).toHaveCount(1);
  await expect(tab(page, "Home")).toBeVisible();
  await expect(page.locator(".dv-tabs-and-actions-container")).toHaveCount(1);
  await page.reload();
  await expect(page.locator(".dv-tab")).toHaveCount(1);
  await expect(tab(page, "Home")).toBeVisible();
});

test("command palette reaches global popovers without adding documents", async ({ page }) => {
  for (const label of ["Device Info", "Active hooks"]) {
    await page.getByRole("button", { name: "Command Palette", exact: true })
      .click();
    await page.getByRole("dialog").getByRole("combobox").fill(label);
    await page.getByRole("option", { name: label, exact: true }).click();
    await expect(page.locator('[data-slot="popover-content"]:visible'))
      .toBeVisible();
    await expect(page.locator(".dv-tab")).toHaveCount(1);
    await page.keyboard.press("Escape");
  }
});

test(
  "ObjC selections expose batch actions and preserve failed methods for retry",
  async ({ page }, info) => {
    await page.goto(`${base}/classes/detail?className=Fixture`);
    await page.getByRole("checkbox", { name: "Select - first", exact: true })
      .check();
    await page.getByRole("checkbox", { name: "Select - second", exact: true })
      .check();
    const actions = page.getByRole("group", { name: "Selected methods" });
    await page.setViewportSize({ width: 1024, height: 768 });
    await expect(
      actions.getByRole("button", { name: "Generate Code", exact: true }),
    ).toBeInViewport();
    await expect(actions.getByRole("button", { name: "Hook (2)", exact: true }))
      .toBeInViewport();
    await page.screenshot({ path: info.outputPath("objc-selection-ipad.png") });
    await actions.getByRole("button", { name: "Hook (2)", exact: true })
      .click();
    await page.keyboard.press("Escape");
    await expect(
      page.getByRole("checkbox", { name: "Select - first", exact: true }),
    ).not.toBeChecked();
    await expect(
      page.getByRole("checkbox", { name: "Select - second", exact: true }),
    ).toBeChecked();
    expect(
      requests.find((request) => request.key === "objc.batchSwizzle")?.args,
    ).toEqual(["Fixture", ["- first", "- second"]]);
    await actions.getByRole("button", { name: "Clear selection", exact: true })
      .click();
    await expect(actions).toHaveCount(0);
  },
);

for (
  const [toolName, column, storage] of [[
    "UserDefaults",
    "Key",
    "user-defaults",
  ], ["Binary Cookies", "Name", "binary-cookies"]]
) {
  test(`${toolName} restores resized columns after reload`, async ({ page }) => {
    await tool(page, toolName);
    const header = page.getByRole("columnheader", {
      name: column,
      exact: true,
    });
    const initial = await header.evaluate((element) =>
      parseFloat((element as HTMLElement).style.width)
    );
    const grip = await header.locator(".cursor-col-resize").boundingBox();
    expect(grip).not.toBeNull();
    await page.mouse.move(
      grip!.x + grip!.width / 2,
      grip!.y + grip!.height / 2,
    );
    await page.mouse.down();
    await page.mouse.move(grip!.x + 90, grip!.y + grip!.height / 2, {
      steps: 5,
    });
    await page.mouse.up();
    const resized = await header.evaluate((element) =>
      parseFloat((element as HTMLElement).style.width)
    );
    expect(resized).toBeGreaterThan(initial + 60);
    await expect.poll(() =>
      page.evaluate(
        (key) => localStorage.getItem(`igf:columns:v1:${key}`),
        storage,
      )
    ).not.toBeNull();
    await page.reload();
    await expect(header).toHaveCSS("width", `${resized}px`);
  });
}

test("folder trees include hidden folders independently of the file list", async ({ page }) => {
  await files(page);
  const tree = page.getByRole("complementary", { name: "Files", exact: true });
  await expect(tree.getByRole("checkbox")).toHaveCount(0);
  const root = tree.getByRole("treeitem", { name: "~", exact: true });
  if (await root.getAttribute("aria-expanded") !== "true") await root.click();
  await expect(tree.getByRole("treeitem", { name: ".cache", exact: true }))
    .toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: ".secret" }))
    .toHaveCount(0);
  await page.getByRole("checkbox", { name: "Hidden Files", exact: true })
    .check();
  await expect(page.getByRole("row").filter({ hasText: ".secret" }))
    .toBeVisible();
});

test("workspace lists show loading and retain results while refreshing", async ({ page }) => {
  delays["symbol.modules"] = 1500;
  await tool(page, "Loaded Modules");
  const modules = page.getByRole("complementary", {
    name: "Loaded Modules",
    exact: true,
  });
  await expect(modules.getByRole("status")).toBeVisible();
  await expect(modules.getByText("No results found")).toHaveCount(0);
  await expect(
    modules.getByRole("button", { name: "/app/Fixture", exact: true }),
  ).toBeVisible();
  await modules.getByRole("button", { name: "Reload", exact: true }).click();
  await expect(
    modules.getByRole("button", { name: "/app/Fixture", exact: true }),
  ).toBeVisible();
  await expect(modules.getByRole("status")).toHaveCount(0);
  delays["keychain.list"] = 1500;
  await tool(page, "KeyChain");
  await expect(page.getByTestId("keychain-list").getByRole("status"))
    .toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: "Fixture secret" }))
    .toBeVisible();
  delays["rn.list"] = 1500;
  await tool(page, "React Native Runtime");
  const rn = page.getByRole("complementary", {
    name: "React Native Runtime",
    exact: true,
  });
  await expect(rn.getByRole("status")).toBeVisible();
  await expect(
    rn.getByRole("button", {
      name: "bridgeless RCTInstance 0x1234",
      exact: true,
    }),
  ).toBeVisible();
});

test(
  "Home keeps details expanded and adapts its information columns",
  async ({ page }, info) => {
    await expect(page.getByRole("region", { name: "App details", exact: true }))
      .toBeVisible();
    await expect(
      page.getByRole("button", { name: "Copy Executable", exact: true }),
    ).toBeVisible();
    for (
      const [name, width, height] of [["desktop", 2560, 1440], [
        "ipad",
        1024,
        768,
      ]] as const
    ) {
      await page.setViewportSize({ width, height });
      const details = page.getByTestId("home-details"),
        insights = page.getByTestId("home-insights");
      await expect.poll(async () => {
        const a = (await details.boundingBox())!,
          b = (await insights.boundingBox())!;
        return width > 1200 ? b.x >= a.x + a.width : b.y >= a.y + a.height;
      }).toBe(true);
      expect(
        await page.getByTestId("home-columns").evaluate((el) =>
          el.scrollWidth <= el.clientWidth
        ),
      ).toBe(true);
      const paths = page.getByRole("region", {
        name: "Directories",
        exact: true,
      });
      const starts = await paths.locator("dd").evaluateAll((rows) =>
        rows.map((row) => row.getBoundingClientRect().left)
      );
      expect(Math.max(...starts) - Math.min(...starts)).toBeLessThan(1);
      const copies = await paths.getByRole("button", { name: /^Copy / })
        .evaluateAll((buttons) =>
          buttons.map((button) => button.getBoundingClientRect().right)
        );
      expect(Math.max(...copies) - Math.min(...copies)).toBeLessThan(1);
      await page.screenshot({ path: info.outputPath(`home-${name}.png`) });
    }
  },
);

test(
  "Mitigations compares module rows and separates app and process scopes",
  async ({ page }, info) => {
    modules.push({
      name: "Library",
      path: "/app/Library.dylib",
      base: "0x2000",
      size: 4096,
    });
    delays["checksec.all"] = 1000;
    await tool(page, "Mitigations");
    const details = page.getByRole("region", {
      name: "Mitigation details",
      exact: true,
    });
    await expect(details.getByRole("status").first()).toBeVisible();
    await expect(details.getByRole("rowheader", { name: /Fixture/ }))
      .toBeVisible();
    await expect(details.getByRole("rowheader", { name: /Library/ }))
      .toBeVisible();
    await expect(page.getByRole("region", { name: "Process mitigations" }))
      .toBeVisible();
    await expect(page.getByRole("region", { name: "App mitigations" }))
      .toBeVisible();
    for (
      const name of [
        "PIE",
        "NX",
        "Canary",
        "ARC",
        "Code signature",
        "Encryption",
        "Stripped",
        "Fortify",
        "PAC",
        "Secure malloc",
      ]
    ) await expect(details.getByText(name, { exact: true })).toBeVisible();
    for (
      const [name, width, height] of [["desktop", 2560, 1440], [
        "ipad",
        1024,
        768,
      ]] as const
    ) {
      await page.setViewportSize({ width, height });
      expect(await details.evaluate((el) => el.scrollWidth <= el.clientWidth))
        .toBe(true);
      await page.screenshot({
        path: info.outputPath(`mitigations-${name}.png`),
      });
    }
    await expect(page.getByRole("textbox", {
      name: "Search mitigations",
      exact: true,
    })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Reload", exact: true }))
      .toHaveCount(0);
    await expect(page.getByRole("button", { name: "Export", exact: true }))
      .toHaveCount(0);
  },
);

test("generated code reveals the scratch pad and focuses the inserted code", async ({ page }) => {
  await page.route("**/api/d.ts/pack", (route) => route.fulfill({ json: {} }));
  await page.goto(`${base}/classes/detail?className=Fixture`);
  await page.getByRole("checkbox", { name: "Select - first", exact: true })
    .check();
  await page.getByRole("group", { name: "Selected methods" }).getByRole(
    "button",
    { name: "Generate Code", exact: true },
  ).click();
  const editor = page.getByRole("textbox", {
    name: "Code scratch pad",
    exact: true,
  });
  await expect(editor).toBeFocused();
  await editor.press("ControlOrMeta+s");
  await expect.poll(() =>
    page.evaluate(() => localStorage.getItem("igf:repl:content"))
  ).toContain("first");
  await page.getByRole("button", { name: "Collapse bottom panel", exact: true })
    .click();
  await expect(editor).toBeHidden();
  await page.getByRole("group", { name: "Selected methods" }).getByRole(
    "button",
    { name: "Generate Code", exact: true },
  ).click();
  await expect(editor).toBeFocused();
});

for (const platform of ["fruity", "droid"]) {
  test(`${platform} Monaco REPLs complete without evaluation and retain single-line history`, async ({ page }, info) => {
    await page.route("**/api/d.ts/pack", (route) => route.fulfill({ json: {
      "gum.d.ts": "declare namespace Process { function enumerateModules(): { name: string }[]; }",
    } }));
    if (platform === "droid") await page.goto(base.replace("fruity", "droid"));
    await page.getByRole("banner").getByRole("button", { name: "Frida Console", exact: true }).click();
    const input = page.getByRole("textbox", { name: "Frida REPL input", exact: true });
    await edit(page, input, "Process.enumerateModu");
    await input.press("Control+Space");
    await expect(page.getByRole("option", { name: /^enumerateModules,/ })).toBeVisible();
    await input.press("Tab");
    await text(input, "Process.enumerateModules");
    await edit(page, input, "JSON.str");
    await input.press("Control+Space");
    await expect(page.getByRole("option", { name: /^stringify,/ })).toBeVisible();
    await input.press("Tab");
    await text(input, "JSON.stringify");
    expect(calls).not.toContain("script.complete");
    expect(calls).not.toContain("script.evaluate");
    await edit(page, input, "(1 +\n 2)");
    await text(input, "(1 +  2)");
    await input.press("Shift+Enter");
    await text(input, "(1 +  2)");
    expect(calls).not.toContain("script.evaluate");
    await input.press("Enter");
    await expect(page.getByRole("region", { name: /Evaluation/ }).last()).toContainText("3");
    expect(requests.filter((request) => request.key === "script.evaluate")).toHaveLength(1);
    expect(requests.filter((request) => request.key === "script.evaluate")[0].args[0]).toBe("(1 +  2)");
    await edit(page, input, "40 + 2");
    await input.press("ArrowUp");
    await text(input, "(1 +  2)");
    await input.press("ArrowDown");
    await text(input, "40 + 2");
    expect(await input.evaluate((element) => element.closest(".monaco-editor")!.getBoundingClientRect().height)).toBeLessThanOrEqual(32);
    await page.screenshot({ path: info.outputPath("frida-repl.png") });
    await input.press("ControlOrMeta+k");
    await expect(page.getByRole("region", { name: /Evaluation/ })).toHaveCount(0);
    expect(calls.filter((key) => key === "script.clearValues")).toHaveLength(1);
    await text(input, "40 + 2");
    await expect(input).toBeFocused();
    await expect(page.getByRole("dialog")).toHaveCount(0);

    await tool(page, "React Native Runtime");
    const panel = page.getByRole("complementary", { name: "React Native Runtime", exact: true });
    await panel.getByRole("button", { name: "Console 0x1234", exact: true }).click();
    const rn = page.getByRole("textbox", { name: "React Native REPL input", exact: true });
    await edit(page, rn, "JSON.str");
    await rn.press("Control+Space");
    await expect(page.getByRole("option", { name: /^stringify,/ })).toBeVisible();
    await rn.press("Tab");
    await text(rn, "JSON.stringify");
    await expect.poll(() => requests.filter((request) => request.key === "rn.inject" && request.args[2] === globalNames).length).toBe(1);
    await edit(page, rn, "FixtureNative");
    await rn.press("Control+Space");
    await expect(page.getByRole("option", { name: /^FixtureNativeBridge,/ })).toBeVisible();
    await rn.press("Tab");
    await text(rn, "FixtureNativeBridge");
    expect(requests.filter((request) => request.key === "rn.inject" && request.args[2] !== globalNames)).toHaveLength(0);
    await edit(page, rn, "1 + 1");
    await rn.press("Enter");
    await expect.poll(() => requests.filter((request) => request.key === "rn.inject" && request.args[2] !== globalNames).length).toBe(1);
    await edit(page, rn, "2 + 2");
    await rn.press("ArrowUp");
    await text(rn, "1 + 1");
    await rn.press("ArrowDown");
    await text(rn, "2 + 2");
    await page.screenshot({ path: info.outputPath("react-native-repl.png") });
    await rn.press("ControlOrMeta+k");
    await expect(page.getByLabel("React Native console output", { exact: true })).toBeEmpty();
    await text(rn, "2 + 2");
    expect(requests.filter((request) => request.key === "rn.inject" && request.args[2] === globalNames)).toHaveLength(1);
    await expect(rn).toBeFocused();
    await expect(page.getByRole("dialog")).toHaveCount(0);
  });
}

test("scratch pad runs the active script in the Frida console", async ({ page }) => {
  await page.route("**/api/d.ts/pack", (route) => route.fulfill({ json: { "gum.d.ts": "declare namespace Process {}" } }));
  await page.getByRole("tab", { name: "Scratch Pad", exact: true }).click();
  const editor = page.getByRole("textbox", { name: "Code scratch pad", exact: true });
  await edit(page, editor, "1 + 1");
  const actions = page.getByRole("toolbar", { name: "Scratch Pad actions", exact: true });
  await expect(actions).toBeVisible();
  await actions.getByRole("button", { name: "Run script in Frida Console", exact: true }).click();
  await expect(tab(page, "Console")).toBeVisible();
  await expect(page.getByRole("region", { name: /Evaluation/ }).last()).toContainText("2");
  expect(requests.filter((request) => request.key === "script.evaluate").at(-1)?.args).toEqual(["1 + 1", "console"]);
  await expect(page.getByText("Output", { exact: true })).toHaveCount(0);
  await edit(page, editor, "2 + 2");
  await actions.getByRole("button", { name: "Run script in Frida Console", exact: true }).click();
  await expect(page.getByRole("region", { name: /Evaluation/ }).last()).toContainText("4");
  await expect(tab(page, "Console")).toHaveCount(1);
  const input = page.getByRole("textbox", { name: "Frida REPL input", exact: true });
  await input.pressSequentially("Proc");
  await expect(page.getByRole("option", { name: /^Process,/ }).first())
    .toBeVisible();
  await input.press("Tab");
  await text(input, "Process");
  await expect(input).toBeFocused();
  await edit(page, input, "globalThis");
  await input.press("Enter");
  const global = page.getByRole("region", { name: /Evaluation/ }).last();
  await global.getByRole("button", { name: /Inspect Result/ }).click();
  await expect(global.getByRole("button", { name: "Inspect [[Prototype]]", exact: true })).toBeVisible();
  const evaluations = requests.filter((request) => request.key === "script.evaluate").length;
  await page.getByRole("button", { name: "Collapse bottom panel", exact: true }).click();
  await page.getByRole("banner").getByRole("button", { name: "Frida Console", exact: true }).click();
  await expect(tab(page, "Console")).toHaveCount(1);
  await expect(page.getByRole("region", { name: /Evaluation/ }).last()).toBeVisible();
  expect(requests.filter((request) => request.key === "script.evaluate")).toHaveLength(evaluations);
  await expect(page.getByRole("button", { name: "Expand bottom panel", exact: true })).toBeVisible();
});

test("collapsed bottom panel keeps its tabs available and restores the selected view", async ({ page }) => {
  await page.route("**/api/d.ts/pack", (route) => route.fulfill({ json: {} }));
  await expect(
    page.getByRole("button", { name: "Expand bottom panel", exact: true }),
  ).toBeVisible();
  for (const name of ["Logs", "Hook Logs", "Agent Logs", "Scratch Pad"]) {
    const trigger = page.getByRole("tab", { name, exact: true });
    await expect(trigger).toBeVisible();
    await trigger.click();
    await expect(trigger).toHaveAttribute("aria-selected", "true");
    await page.getByRole("button", {
      name: "Collapse bottom panel",
      exact: true,
    }).click();
    await expect(trigger).toBeVisible();
    await trigger.click();
    await expect(
      page.getByRole("button", { name: "Collapse bottom panel", exact: true }),
    ).toBeVisible();
    await page.getByRole("button", {
      name: "Collapse bottom panel",
      exact: true,
    }).click();
  }
  await page.reload();
  await expect(page.getByRole("tab", { name: "Scratch Pad", exact: true }))
    .toBeVisible();
  await expect(
    page.getByRole("button", { name: "Expand bottom panel", exact: true }),
  ).toBeVisible();
});

test(
  "plist documents filter nested values and retain tree context across text view",
  async ({ page }, info) => {
    await tool(page, "Info.plist");
    const content = page.getByTestId("documents");
    const tree = content.getByRole("tree");
    await expect(
      tree.getByRole("treeitem", { name: "UILaunchScreen: {}", exact: true }),
    ).toBeVisible();
    const filter = content.getByRole("textbox", {
      name: "Filter keys or values",
      exact: true,
    });
    await filter.fill("needle");
    await expect(
      tree.getByRole("treeitem", { name: '[1]: "needle"', exact: true }),
    ).toBeVisible();
    await expect(tree.getByRole("treeitem", { name: /Nested:/ })).toBeVisible();
    await expect(tree.getByRole("treeitem", { name: /UIFileSharingEnabled:/ }))
      .toHaveCount(0);
    await content.getByRole("tab", { name: "Text", exact: true }).click();
    await expect(
      content.getByRole("textbox", { name: "Info.plist", exact: true }),
    ).toBeVisible();
    await content.getByRole("tab", { name: "Tree", exact: true }).click();
    await expect(filter).toHaveValue("needle");
    await filter.press("Escape");
    const nested = tree.getByRole("treeitem", { name: /Nested:/ });
    await expect(filter).toHaveValue("");
    await expect(nested).toHaveAttribute("aria-expanded", "false");
    await nested.focus();
    await expect(nested).toBeFocused();
    await nested.press("ArrowRight");
    await expect(nested).toHaveAttribute("aria-expanded", "true");
    await expect(
      tree.getByRole("treeitem", { name: "enabled: false", exact: true }),
    ).toBeVisible();
    await expect(tree.getByRole("treeitem", { name: "count: 0", exact: true }))
      .toBeVisible();
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      expect(await tree.evaluate((el) => el.scrollWidth <= el.clientWidth))
        .toBe(true);
      await page.screenshot({ path: info.outputPath(`plist-${width}.png`) });
    }
    await tool(page, "Entitlements");
    await expect(
      content.getByRole("treeitem", {
        name: "get-task-allow: false",
        exact: true,
      }),
    ).toBeVisible();
    await content.getByRole("textbox", {
      name: "Filter keys or values",
      exact: true,
    }).fill("group.shared");
    await expect(
      content.getByRole("treeitem", {
        name: '[1]: "group.shared"',
        exact: true,
      }),
    ).toBeVisible();
    const download = page.waitForEvent("download");
    await content.getByRole("button", { name: "Download", exact: true })
      .click();
    expect((await download).suggestedFilename()).toBe("Entitlements.plist");
  },
);

test("detail panes yield space until a result or item is selected", async ({ page }) => {
  await tool(page, "Memory Map");
  const documents = page.getByTestId("documents");
  await documents.getByRole("button", { name: "Scan", exact: true }).click();
  await expect(documents.getByRole("complementary", { name: /^Memory range/ }))
    .toHaveCount(0);
  for (const session of sessions) {
    session.emit(
      "memoryScan",
      { event: "match", address: "0xfffffff000000000", size: 4 },
      Buffer.from([65, 66, 67, 68]),
    );
  }
  await documents.getByRole("button", {
    name: /0xfffffff000000000/,
  }).click();
  await expect(
    documents.getByRole("complementary", {
      name: "Memory range 0xfffffff000000000",
      exact: true,
    }),
  )
    .toBeVisible();
  await documents.getByRole("button", {
    name: "Close memory inspector",
    exact: true,
  }).click();
  await expect(documents.getByRole("complementary", { name: /^Memory range/ }))
    .toHaveCount(0);
  await tool(page, "KeyChain");
  await expect(page.getByTestId("keychain-inspector")).toHaveCount(0);
  await page.getByRole("row").filter({ hasText: "Fixture secret" }).click();
  await expect(page.getByTestId("keychain-inspector")).toBeVisible();
  await page.getByRole("textbox", {
    name: /Search.*service|Search.*account|Search.*keychain/i,
  }).fill("not found");
  await expect(page.getByTestId("keychain-inspector")).toHaveCount(0);
  await tool(page, "Assets.car");
  await expect(
    documents.getByRole("button", { name: "Fixture asset", exact: true }),
  ).toBeVisible();
  await expect(documents.getByText("Variants", { exact: true })).toHaveCount(0);
  await documents.getByRole("button", { name: "Empty asset", exact: true })
    .click();
  await expect(documents.getByText("No variants", { exact: true }))
    .toBeVisible();
  await expect(documents.getByText("Select a variant to preview")).toHaveCount(
    0,
  );
});

test("Android resources only reserve panes for selected categories and entries", async ({ page }) => {
  await page.goto("/workspace/droid/fixture/app/test.fixture/resources");
  const documents = page.getByTestId("documents");
  await expect(documents.getByRole("button", { name: "string 1", exact: true }))
    .toBeVisible();
  await expect(documents.getByRole("separator")).toHaveCount(0);
  await documents.getByRole("button", { name: "string 1", exact: true })
    .click();
  await expect(documents.getByText("Fixture resource", { exact: true }))
    .toBeVisible();
  await expect(documents.getByRole("separator")).toHaveCount(2);
  await documents.getByRole("button", { name: "empty 0", exact: true }).click();
  await expect(documents.getByRole("separator")).toHaveCount(1);
  await expect(documents.getByText("No resources", { exact: true }))
    .toBeVisible();
});

test(
  "container plist documents reuse the viewer and navigate keyed archive references",
  async ({ page }, info) => {
    await files(page);
    const row = page.getByRole("row").filter({ hasText: "Music.plist" });
    await row.getByTitle("Open with", { exact: true }).click();
    await page.getByRole("menuitem", { name: "Keyed Archive", exact: true })
      .click();
    const documents = page.getByTestId("documents");
    await expect(documents.getByRole("tab", { name: "Archive", exact: true }))
      .toBeVisible();
    const detail = documents.getByRole("region", {
      name: "Archive object",
      exact: true,
    });
    await expect(
      detail.getByRole("heading", { name: "#1 / NSDictionary", exact: true }),
    ).toBeVisible();
    await expect(
      documents.getByRole("complementary", { name: "Archive objects" }),
    ).toHaveCount(0);
    await expect(
      detail.getByRole("button", { name: "Graph view", exact: true }),
    ).toHaveAttribute("aria-pressed", "true");
    const graph = detail.getByRole("group", {
      name: "Object references",
      exact: true,
    });
    await graph.getByRole("button", {
      name: "Graph object #4 NSDate",
      exact: true,
    }).click();
    await expect(
      detail.getByRole("region", { name: "Object properties", exact: true }),
    ).toContainText("2001-01-01T00:00:00.000Z");
    await detail.getByRole("button", { name: "Previous object", exact: true })
      .click();
    await detail.getByRole("button", {
      name: "Archive graph actual size",
      exact: true,
    }).click();
    await expect(
      detail.getByRole("button", {
        name: "Archive graph actual size",
        exact: true,
      }),
    ).toHaveText("100%");
    await detail.getByRole("button", {
      name: "Zoom in archive graph",
      exact: true,
    }).click();
    await expect(
      detail.getByRole("button", {
        name: "Archive graph actual size",
        exact: true,
      }),
    ).toHaveText("125%");
    await detail.getByRole("button", { name: "Fit archive graph", exact: true })
      .click();
    await detail.getByRole("checkbox", { name: "Class metadata", exact: true })
      .check();
    await expect(graph.locator('[data-archive-node="5"]')).toHaveCount(1);
    await detail.getByRole("checkbox", { name: "Class metadata", exact: true })
      .uncheck();
    await expect(graph.locator('[data-archive-node="5"]')).toHaveCount(0);
    const beforeFocus = await graph.locator("[data-graph-viewport]")
      .getAttribute("transform");
    const beforeNodes = await graph.locator("[data-archive-node]").count();
    await detail.getByRole("button", {
      name: "Focus graph on selected object",
      exact: true,
    }).click();
    await detail.getByRole("button", { name: "Undo graph focus", exact: true })
      .click();
    await expect(graph.locator("[data-archive-node]")).toHaveCount(beforeNodes);
    await expect(graph.locator("[data-graph-viewport]")).toHaveAttribute(
      "transform",
      beforeFocus!,
    );
    await detail.getByRole("button", { name: "Object list", exact: true })
      .click();
    await expect(
      documents.getByRole("button", {
        name: "Object #1 NSDictionary",
        exact: true,
      }),
    ).toBeVisible();
    await detail.getByRole("button", { name: "Object list", exact: true })
      .click();
    await expect(
      documents.getByRole("complementary", { name: "Archive objects" }),
    ).toHaveCount(0);

    await expect(
      detail.getByRole("region", { name: "Decoded contents", exact: true }),
    ).toContainText("created");
    await expect(
      documents.getByText("7 objects / 6 references / cycle links: 1", {
        exact: true,
      }),
    ).toBeVisible();
    await detail.getByRole("button", { name: "Open object #4", exact: true })
      .first().click();
    await expect(detail).toContainText("2001-01-01T00:00:00.000Z");
    await detail.getByRole("button", { name: "Previous object", exact: true })
      .click();
    await expect(
      detail.getByRole("heading", { name: "#1 / NSDictionary", exact: true }),
    ).toBeVisible();
    await detail.getByRole("button", { name: "Open object #1", exact: true })
      .first().click();
    await expect(
      detail.getByRole("heading", { name: "#1 / NSDictionary", exact: true }),
    ).toBeVisible();
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      expect(await detail.evaluate((el) => el.scrollWidth <= el.clientWidth))
        .toBe(true);
      await page.screenshot({ path: info.outputPath(`archive-${width}.png`) });
    }
    await documents.getByRole("tab", { name: "Tree", exact: true }).click();
    await expect(
      documents.getByRole("textbox", {
        name: "Filter keys or values",
        exact: true,
      }),
    ).toBeVisible();
    await documents.getByRole("tab", { name: "Text", exact: true }).click();
    await expect(
      documents.getByRole("textbox", { name: "Music.plist", exact: true }),
    ).toBeVisible();
    await documents.getByRole("tab", { name: "Archive", exact: true }).click();
    await expect(
      detail.getByRole("heading", { name: "#1 / NSDictionary", exact: true }),
    ).toBeVisible();
  },
);

test("archive graph limits retain the canvas and neighborhood focus can be undone", async ({ page }) => {
  const uid = (id: number) =>
    `<dict><key>CF$UID</key><integer>${id}</integer></dict>`;
  archiveXml =
    `<plist><dict><key>$archiver</key><string>NSKeyedArchiver</string><key>$version</key><integer>100000</integer><key>$top</key><dict><key>root</key>${
      uid(1)
    }</dict><key>$objects</key><array><string>$null</string><dict><key>refs</key><array>${
      Array.from({ length: 500 }, (_, i) => uid(i + 2)).join("")
    }</array></dict>${
      Array.from({ length: 500 }, (_, i) => `<string>item ${i}</string>`).join(
        "",
      )
    }</array></dict></plist>`;
  await files(page);
  await page.getByRole("row").filter({ hasText: "Music.plist" }).getByRole(
    "button",
    { name: "Music.plist", exact: true },
  ).click();
  const detail = page.getByRole("region", {
    name: "Archive object",
    exact: true,
  });
  const canvas = detail.getByRole("group", {
    name: "Object references",
    exact: true,
  });
  const expand = detail.getByRole("button", {
    name: "Expand selected object references",
    exact: true,
  });
  await expect(canvas.locator("[data-archive-node]")).toHaveCount(21);
  await detail.getByRole("button", {
    name: "Archive graph actual size",
    exact: true,
  }).click();
  for (let count = 21; count < 400; count = Math.min(count + 20, 400)) {
    await expand.click();
    await expect(canvas.locator("[data-archive-node]")).toHaveCount(
      Math.min(count + 20, 400),
    );
    await expect(
      detail.getByRole("button", {
        name: "Archive graph actual size",
        exact: true,
      }),
    ).toHaveText("100%");
  }
  await expect(expand).toBeDisabled();
  const center = () =>
    canvas.evaluate((svg) => {
      const matrix =
        svg.querySelector<SVGGElement>("[data-graph-viewport]")!.transform
          .baseVal.consolidate()!.matrix;
      const rect = svg.getBoundingClientRect();
      return [
        (rect.width / 2 - matrix.e) / matrix.a,
        (rect.height / 2 - matrix.f) / matrix.d,
      ];
    });
  const before = await center();
  await detail.getByRole("button", { name: "Object list", exact: true })
    .click();
  await page.getByRole("textbox", {
    name: "Search archive objects",
    exact: true,
  }).fill("item 498");
  await page.getByRole("button", { name: "Object #500 string", exact: true })
    .click();
  await expect(detail).toContainText(
    "Selected object #500 is outside this canvas.",
  );
  await expect(canvas.locator("[data-archive-node]")).toHaveCount(400);
  await detail.getByRole("button", { name: "Object list", exact: true })
    .click();
  await expect.poll(async () =>
    (await center()).map((value, i) => Math.abs(value - before[i]) < 1)
  ).toEqual([true, true]);
  const focused = await center();
  await detail.getByRole("button", {
    name: "Focus graph on selected object",
    exact: true,
  }).click();
  await expect(canvas.locator('[data-archive-node="500"]')).toHaveCount(1);
  await detail.getByRole("button", { name: "Undo graph focus", exact: true })
    .click();
  await expect(canvas.locator("[data-archive-node]")).toHaveCount(400);
  await expect.poll(async () =>
    (await center()).map((value, i) => Math.abs(value - focused[i]) < 1)
  ).toEqual([true, true]);
});

test("plist XML inspection preserves wide integers and rejects excessive or ambiguous inputs", async ({ page }) => {
  const result = await page.evaluate(async () => {
    const { parse } = await import("/src/lib/plist.ts");
    const errors: string[] = [];
    for (
      const xml of [
        '<!DOCTYPE plist [<!ENTITY x "text">]><plist><string>&x;</string></plist>',
        "<plist><dict><key>a</key><true/><key>a</key><false/></dict></plist>",
        "<plist>" + "<array>".repeat(66) + "<true/>" + "</array>".repeat(66) +
        "</plist>",
        "<plist><string>" + "x".repeat(4 * 1024 * 1024) + "</string></plist>",
        "<plist><data>!!!</data></plist>",
      ]
    ) {
      try {
        parse(xml);
      } catch (error) {
        errors.push(String(error));
      }
    }
    return {
      wide: parse("<plist><integer>18446744073709551615</integer></plist>"),
      prototype: Object.keys(
        parse(
          "<plist><dict><key>__proto__</key><string>safe</string></dict></plist>",
        ),
      ),
      errors,
    };
  });
  expect(result.wide).toEqual({ $integer: "18446744073709551615" });
  expect(result.prototype).toEqual(["__proto__"]);
  expect(result.errors).toHaveLength(5);
});

test(
  "memory map enumerates metadata on open and opens bytes only on explicit request",
  async ({ page }, info) => {
    await tool(page, "Memory Map");
    const documents = page.getByTestId("documents");
    expect(calls.filter((key) => key === "memory.regions")).toHaveLength(1);
    expect(calls).not.toContain("memory.dump");
    await tab(page, "Home").click();
    await tab(page, "Memory Map").click();
    expect(calls.filter((key) => key === "memory.regions")).toHaveLength(1);
    await documents.getByRole("button", {
      name: "Inspect region 0xfffffff000000000",
      exact: true,
    }).click();
    await expect.poll(() => calls.includes("memory.dump")).toBe(true);
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.screenshot({
        path: info.outputPath(`memory-map-${width}.png`),
      });
      expect(
        await documents.evaluate((element) =>
          element.scrollWidth <= element.clientWidth
        ),
      ).toBe(true);
    }
    expect(calls.filter((key) => key === "memory.regions")).toHaveLength(1);
    const read = requests.find((request) => request.key === "memory.dump")
      ?.args;
    expect(read?.[0]).toBe("0xfffffff000000000");
    expect(Number(read?.[1])).toBeGreaterThan(0);
  },
);

test("writable memory ranges expose guarded live hex commits", async ({ page }) => {
  await tool(page, "Memory Map");
  await page.getByRole("button", {
    name: "Inspect region 0xfffffff000001000",
    exact: true,
  }).click();
  await expect(page.getByText("Live write", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const byte = page.getByRole("gridcell", {
    name: /Hex byte FFFFFFF000001000: 41/,
  }).first();
  await byte.focus();
  await byte.press("4");
  await byte.press("2");
  await page.getByRole("button", { name: "Commit", exact: true }).click();
  await expect.poll(() =>
    requests.filter((request) => request.key === "memory.patch").length
  ).toBe(1);
  expect(requests.find((request) => request.key === "memory.patch")?.args)
    .toEqual(["0xfffffff000001000", 4096, [{
      offset: 0,
      before: [65],
      after: [66],
    }]]);
});

test(
  "timeline aligns recorded events with interval filtering and links request evidence",
  async ({ page }, info) => {
    const time = Date.parse("2026-11-26T12:00:00Z");
    const traffic = [
      {
        id: "r1",
        method: "GET",
        url: "https://fixture.test/first",
        startTime: time,
        endTime: time + 200,
        duration: 200,
        size: "0",
        requestHeaders: {},
        statusCode: 200,
      },
      {
        id: "r2",
        method: "POST",
        url: "https://fixture.test/second",
        startTime: time + 500,
        endTime: time + 900,
        duration: 400,
        size: "0",
        requestHeaders: {},
        statusCode: 500,
      },
    ];
    await page.route(
      "**/api/history/nsurl/**",
      (route) => route.fulfill({ json: { requests: traffic, total: 2 } }),
    );
    await page.route(
      "**/api/hooks/**",
      (route) =>
        route.fulfill({
          json: {
            hooks: [{
              id: 1,
              symbol: "sqlite3_open",
              direction: "enter",
              timestamp: new Date(time + 100).toISOString(),
              category: "SQLite",
              line: "fixture.db",
            }],
            total: 1,
          },
        }),
    );
    await page.getByRole("tab", { name: "Hook Logs", exact: true }).click();
  await page.getByRole("button", { name: "Open Timeline", exact: true }).click();
    const documents = page.getByTestId("documents");
    await expect(documents.getByText("3 events", { exact: true }))
      .toBeVisible();
    const offset = documents.getByRole("spinbutton", {
      name: "Request clock offset (ms)",
      exact: true,
    });
    await offset.fill("100");
    await documents.getByRole("button", {
      name: "sqlite3_open / enter",
      exact: true,
    }).click();
    await expect(
      documents.getByRole("region", { name: "Selected timeline event" }),
    ).toContainText("fixture.db");
    await documents.getByRole("spinbutton", {
      name: "Timeline end (ms)",
      exact: true,
    }).fill("250");
    await expect(documents.getByText("2 events", { exact: true }))
      .toBeVisible();
    await expect(
      documents.getByRole("button", {
        name: "POST https://fixture.test/second",
        exact: true,
      }),
    ).toHaveCount(0);
    await documents.getByRole("button", { name: "Reset interval", exact: true })
      .click();
    await expect(documents.getByText("3 events", { exact: true }))
      .toBeVisible();
    const chart = documents.getByRole("img", {
      name: /Recorded requests and hooks timeline/,
    });
    const box = (await chart.boundingBox())!;
    await page.mouse.move(box.x + box.width * 0.25, box.y + 20);
    await page.mouse.down();
    await page.mouse.move(box.x + box.width * 0.75, box.y + 20);
    await page.mouse.up();
    await expect(documents.getByText("1 events", { exact: true }))
      .toBeVisible();
    await documents.getByRole("button", { name: "Reset interval", exact: true })
      .click();
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.screenshot({ path: info.outputPath(`timeline-${width}.png`) });
      expect(
        await documents.evaluate((element) =>
          element.scrollWidth <= element.clientWidth
        ),
      ).toBe(true);
    }
    await documents.getByRole("button", {
      name: "GET https://fixture.test/first",
      exact: true,
    }).click();
    await documents.getByRole("button", { name: "Open request", exact: true })
      .click();
    await expect(documents.getByRole("tab", { name: /Request/ }).first())
      .toBeVisible();
    await expect(
      documents.getByRole("tabpanel", { name: "Request", exact: true }),
    ).toContainText("Host: fixture.test");
    expect(
      requests.filter((request) =>
        ["pins.start", "pins.set", "pins.apply", "memory.dump"].includes(
          request.key,
        )
      ),
    ).toHaveLength(0);
  },
);

test("Android timeline preserves available history when one source fails", async ({ page }) => {
  await page.route(
    "**/api/history/http/**",
    (route) =>
      route.fulfill({
        json: {
          requests: [{
            id: "a1",
            method: "GET",
            url: "https://android.test",
            startTime: 1000,
            endTime: 1010,
          }],
          total: 1,
        },
      }),
  );
  await page.route(
    "**/api/hooks/**",
    (route) => route.fulfill({ status: 503 }),
  );
  await page.goto("/workspace/droid/fixture/app/test.fixture/timeline");
  const documents = page.getByTestId("documents");
  await expect(documents.getByRole("alert")).toContainText(
    "Hooks: Error: HTTP 503",
  );
  await expect(
    documents.getByRole("button", {
      name: "GET https://android.test",
      exact: true,
    }),
  ).toBeVisible();
});

test(
  "UI inspection keeps a browser baseline and isolates 3D branches without new target reads",
  async ({ page }, info) => {
    await tool(page, "Inspect UI");
    const documents = page.getByTestId("documents");
    await expect(documents.locator("[data-ui-layer]")).toHaveCount(4);
    await documents.getByRole("treeitem", { name: "UIView", exact: true })
      .click();
    const isolate = documents.getByRole("button", {
      name: "Isolate selected UI branch",
      exact: true,
    });
    await isolate.click();
    await expect(documents.locator("[data-ui-layer]")).toHaveCount(2);
    await isolate.click();
    await expect(documents.locator("[data-ui-layer]")).toHaveCount(4);
    await documents.getByRole("button", {
      name: "Keep UI baseline",
      exact: true,
    }).click();
    const before = calls.filter((key) => key === "ui.dump").length;
    await documents.getByRole("button", {
      name: "Compare UI screenshots",
      exact: true,
    }).click();
    const slider = documents.getByRole("slider", {
      name: "Comparison position",
      exact: true,
    });
    await expect(slider).toBeVisible();
    const baselineSrc = await documents.getByRole("img", {
      name: "Baseline UI capture",
      exact: true,
    }).getAttribute("src");
    await slider.focus();
    await slider.press("ArrowRight");
    await expect(slider).toHaveValue("51");
    expect(calls.filter((key) => key === "ui.dump")).toHaveLength(before);
    await documents.getByRole("button", { name: "Reload", exact: true })
      .click();
    await expect.poll(() => calls.filter((key) => key === "ui.dump").length)
      .toBe(before + 1);
    await expect(
      documents.getByRole("img", { name: "Baseline UI capture", exact: true }),
    ).toHaveAttribute("src", baselineSrc!);
    await expect(
      documents.getByRole("img", { name: "Current UI capture", exact: true }),
    ).not.toHaveAttribute("src", baselineSrc!);
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.screenshot({
        path: info.outputPath(`ui-compare-${width}.png`),
      });
      expect(
        await documents.evaluate((element) =>
          element.scrollWidth <= element.clientWidth
        ),
      ).toBe(true);
    }
    await documents.getByRole("button", {
      name: "Clear UI baseline",
      exact: true,
    }).click();
    await expect(slider).toHaveCount(0);
    await expect(
      documents.getByRole("button", {
        name: "Compare UI screenshots",
        exact: true,
      }),
    ).toBeDisabled();
  },
);

test("Core Data model diagrams expose semantic relationships and the original archive", async ({ page }) => {
  archiveXml = readFileSync(
    new URL("./fixtures/core-data.plist", import.meta.url),
    "utf8",
  );
  await files(page);
  await page.getByRole("row").filter({ hasText: "Music.plist" }).getByRole(
    "button",
    { name: "Music.plist", exact: true },
  ).click();
  await expect(page.getByRole("tab", { name: "Model", exact: true }))
    .toHaveAttribute("aria-selected", "true");
  const properties = page.getByRole("complementary", {
    name: "Entity properties",
  });
  await expect(properties).toContainText("0..*");
  await expect(properties).toContainText("Cascade");
  await properties.getByRole("button", { name: "Item", exact: true }).click();
  await expect(properties.getByRole("heading", { name: "Item", exact: true }))
    .toBeVisible();
  await page.getByRole("button", { name: "Archive object", exact: true })
    .click();
  await expect(
    page.getByRole("region", { name: "Archive object", exact: true }).getByRole(
      "heading",
      { name: "#3 / NSEntityDescription", exact: true },
    ),
  ).toBeVisible();
  await page.getByRole("tab", { name: "Model", exact: true }).click();
  await expect(properties.getByRole("heading", { name: "Item", exact: true }))
    .toBeVisible();
});

test(
  "Android component map preserves intent filter groups and prepares explicit actions",
  async ({ page }, info) => {
    await page.goto("/workspace/droid/fixture/app/test.fixture/components/map");
    const properties = page.getByRole("complementary", {
      name: "Entry point properties",
    });
    await expect(properties).toContainText("test.fixture.LinkActivity");
    await expect(properties).toContainText(
      "PackageManager + manifest declarations",
    );
    await expect(properties).toContainText("test.permission.OPEN");
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.screenshot({
        path: info.outputPath(`components-${width}.png`),
      });
    }
    expect(calls).not.toContain("activities.start");
    await properties.getByRole("button", {
      name: "declares Filter 1",
      exact: true,
    }).click();
    await expect(properties).toContainText("Intent filter");
    await properties.getByRole("button", {
      name: "Prepare intent",
      exact: true,
    }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.locator(".monaco-editor")).toBeVisible();
    await expect(dialog.locator(".view-lines")).toContainText(
      "test.fixture.LinkActivity",
    );
    expect(calls).not.toContain("activities.start");
    await dialog.getByRole("button", { name: "Dispatch intent", exact: true })
      .click();
    await expect.poll(() =>
      requests.filter((request) => request.key === "activities.start").map((
        request,
      ) => request.args)
    ).toEqual([[{
      component: "test.fixture.LinkActivity",
      action: "android.intent.action.VIEW",
      categories: ["android.intent.category.BROWSABLE"],
    }]]);
    await expect(dialog.getByRole("status")).toContainText("Intent dispatched");
  },
);

test("component maps normalize names, retain unknown exposure and reject invalid intent drafts", async ({ page }) => {
  const result = await page.evaluate(async () => {
    const { parse, intent } = await import("/src/lib/component-map.ts");
    const map = parse(
      '<manifest package="test.app"><application permission="test.permission.DEFAULT"><activity name=".Main"/><activity-alias name="Alias" targetActivity=".Main"/><provider name=".Data" authorities="test.data"/></application></manifest>',
      [],
    );
    let errors = 0;
    for (
      const value of [
        "[]",
        '{"unknown":true}',
        '{"extras":{"n":1.5}}',
        '{"categories":"VIEW"}',
        '{"flags":9999999999}',
      ]
    ) {
      try {
        intent(value);
      } catch {
        errors++;
      }
    }
    return { entries: map.entries, graph: map.graph, errors };
  });
  expect(result.entries[0].name).toBe("test.app.Main");
  expect(result.entries[0].details.Exported).toBe("Unknown");
  expect(result.entries[0].component?.permission).toBe(
    "test.permission.DEFAULT",
  );
  expect(
    result.graph.nodes[1].fields.some((field) =>
      field.name === "alias target" && field.target === 0
    ),
  ).toBe(true);
  expect(result.errors).toBe(5);
});

test("UI events navigate from a selected view to handler code without invoking actions", async ({ page }) => {
  await tool(page, "Inspect UI");
  const documents = page.getByTestId("documents");
  await documents.getByRole("treeitem", { name: "UIView", exact: true })
    .click();
  await documents.getByRole("button", { name: "Event handlers", exact: true })
    .click();
  await expect(documents.getByText("2 registrations", { exact: true }))
    .toBeVisible();
  await documents.getByRole("button", {
    name: "Graph object #2 - tap:",
    exact: true,
  }).click();
  const properties = documents.getByRole("complementary", {
    name: "UI handler properties",
  });
  await expect(properties).toContainText("FixtureController");
  expect(calls).not.toContain("objc.swizzle");
  await properties.getByRole("button", { name: "Disassembly", exact: true })
    .click();
  await expect(documents.getByRole("tab", { name: "Linear", exact: true }))
    .toBeVisible();
});

test(
  "SQLite workbench stages edits, navigates schema and bounds results",
  async ({ page }, info) => {
    await page.goto(`${base}/files`);
    const row = page.getByRole("row").filter({ hasText: "Music.plist" });
    await row.getByRole("button", { name: "Open with", exact: true }).click();
    await page.getByRole("menuitem", { name: /SQLite/ }).click();
    const doc = page.getByTestId("documents");
    await expect(doc.getByRole("option", { name: "records", exact: true }))
      .toBeVisible();
    await expect(doc.getByRole("button", { name: "original", exact: true }))
      .toBeVisible();
    await doc.getByRole("button", { name: "original", exact: true }).click();
    await doc.getByRole("button", { name: "Edit cell", exact: true }).click();
    await doc.getByRole("textbox", { name: "Cell value", exact: true }).fill(
      "updated",
    );
    await doc.getByRole("button", { name: "Stage cell", exact: true }).click();
    await expect(doc.getByRole("tab", { name: "SQL", exact: true }))
      .toBeDisabled();
    expect(calls.filter((key) => key === "sqlite.commit")).toHaveLength(0);
    await expect(doc.getByRole("complementary", { name: "Cell inspector" }))
      .toContainText("Original");
    await doc.getByRole("button", { name: "Commit changes", exact: true })
      .click();
    await expect.poll(() =>
      calls.filter((key) => key === "sqlite.commit").length
    ).toBe(1);
    expect(requests.find((request) => request.key === "sqlite.commit")?.args[2])
      .toEqual([{
        before: [{ kind: "integer", value: "1" }, {
          kind: "text",
          value: "original",
        }, { kind: "integer", value: "2" }],
        changes: [{
          column: "name",
          value: { kind: "text", value: "updated" },
        }],
      }]);
    await expect(doc.getByRole("button", { name: "updated", exact: true }))
      .toBeVisible();
    await doc.getByRole("tab", { name: "Structure", exact: true }).click();
    await expect(doc.getByText(/ON DELETE CASCADE/)).toBeVisible();
    await doc.getByRole("tab", { name: "Relationships", exact: true }).click();
    await expect(doc.locator("[data-archive-node]").first()).toBeVisible();
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.waitForTimeout(300);
      await doc.getByRole("button", { name: "Fit archive graph", exact: true })
        .click();
      await page.screenshot({
        path: info.outputPath(`sqlite-graph-${width}.png`),
      });
    }
    await doc.getByRole("tab", { name: "Data", exact: true }).click();
    await doc.getByRole("combobox", { name: "Filter column", exact: true })
      .selectOption("name");
    await doc.getByRole("textbox", { name: "Filter rows", exact: true }).fill(
      "quote'",
    );
    await doc.getByRole("button", { name: "Filter", exact: true }).click();
    await expect.poll(() =>
      requests.filter((request) => request.key === "sqlite.page").at(-1)
        ?.args[2]?.filter
    ).toBe("quote'");
    await page.screenshot({ path: info.outputPath("sqlite-tablet.png") });
    await doc.getByRole("tab", { name: "SQL", exact: true }).click();
    await doc.getByRole("button", {
      name: "Run selection / statement",
      exact: true,
    }).click();
    await expect.poll(() =>
      calls.filter((key) => key === "sqlite.execute").length
    ).toBe(1);
    await expect(doc.getByRole("button", { name: "records", exact: true }))
      .toBeVisible();
  },
);

test(
  "Android UI graph reveals listeners and generates hooks only on request",
  async ({ page }, info) => {
    await page.goto("/workspace/droid/fixture/app/test.fixture/ui/android");
    const doc = page.getByTestId("documents");
    await doc.getByRole("button", {
      name: "Graph object #1 Button",
      exact: true,
    }).click();
    const properties = doc.getByRole("complementary", {
      name: "Android UI handlers",
    });
    await expect(properties).toContainText("fixture:id/continue");
    await expect(properties).toContainText(
      "test.fixture.ClickListener.onClick",
    );
    expect(calls).not.toContain("script.evaluate");
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.waitForTimeout(200);
      await doc.getByRole("button", { name: "Fit archive graph", exact: true })
        .click();
      await page.screenshot({
        path: info.outputPath(`android-ui-${width}.png`),
      });
    }
    await properties.getByRole("button", { name: "Generate hook", exact: true })
      .click();
    await expect(page.getByRole("tab", { name: "Scratch Pad", exact: true }))
      .toHaveAttribute("aria-selected", "true");
    await expect(page.locator(".monaco-editor .view-lines").last())
      .toContainText("onClick");
  },
);

test(
  "Flutter sequence pairs explicit call IDs and keeps large histories virtualized",
  async ({ page }, info) => {
    const time = 1000;
    const records = [
      {
        phase: "request",
        callId: "a",
        direction: "dart",
        capturedAt: time,
        args: "first",
      },
      {
        phase: "request",
        callId: "b",
        direction: "dart",
        capturedAt: time + 10,
        args: "second",
      },
      {
        phase: "result",
        callId: "b",
        direction: "native",
        capturedAt: time + 20,
        result: "second result",
      },
      {
        phase: "result",
        callId: "a",
        direction: "native",
        capturedAt: time + 30,
        result: "first result",
      },
      ...Array.from(
        { length: 2000 },
        (_, i) => ({ direction: "dart", capturedAt: time + 40 + i, args: i }),
      ),
    ].map((data, id) => ({
      id,
      type: "method",
      direction: data.direction,
      channel: "fixture/storage",
      timestamp: new Date(data.capturedAt).toISOString(),
      data: { ...data, method: "read" },
    }));
    await page.route(
      "**/api/history/flutter/**",
      (route) =>
        route.fulfill({
          json: { logs: [...records].reverse(), total: records.length },
        }),
    );
    await tool(page, "Flutter Runtime");
    await page.getByRole("complementary", { name: "Flutter Runtime", exact: true })
      .getByRole("button", { name: "Flutter Traffic", exact: true }).click();
    const doc = page.getByTestId("documents");
    await expect(doc.getByText("2004 events", { exact: true })).toBeVisible();
    await expect.poll(() => doc.getByRole("option").count()).toBeLessThan(80);
    await doc.getByRole("option", {
      name: "fixture/storage / read / message",
      exact: true,
    }).first().click();
    await doc.getByRole("button", {
      name: "30 ms / Related result",
      exact: true,
    }).click();
    await expect(doc.getByText("first result", { exact: true })).toBeVisible();
    expect(calls).not.toContain("pins.start");
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.screenshot({
        path: info.outputPath(`flutter-sequence-${width}.png`),
      });
    }
    await doc.getByRole("button", { name: "Close", exact: true }).click();
    await doc.getByRole("listbox", { name: "Bridge messages", exact: true })
      .focus();
    await page.keyboard.press("End");
    await expect(
      doc.getByText("No confirmed pair in captured history", { exact: true }),
    ).toBeVisible();
    await expect.poll(() => doc.getByRole("option").count()).toBeLessThan(80);
    await doc.getByRole("tab", { name: "table", exact: true }).click();
    await expect(doc.getByRole("table")).toBeVisible();
  },
);

test(
  "React Native bridge capture requires Start and links recorded modules",
  async ({ page }, info) => {
    rnArch = "legacy";
    await tool(page, "React Native Runtime");
    await page.getByRole("button", {
      name: "Bridge traffic 0x1234",
      exact: true,
    }).click();
    const doc = page.getByTestId("documents");
    await expect(doc.getByRole("button", { name: "Capture 60 s", exact: true }))
      .toBeEnabled();
    expect(
      requests.filter((request) =>
        request.key === "rn.traffic" && request.args[2] === "start"
      ),
    ).toHaveLength(0);
    await doc.getByRole("button", { name: "Capture 60 s", exact: true })
      .click();
    await expect(doc.getByRole("button", { name: "Stop", exact: true }))
      .toBeVisible();
    await doc.getByRole("option", {
      name: "FixtureStorage / read / message",
      exact: true,
    }).click();
    await expect(
      doc.getByRole("complementary", { name: "React bridge payload" }),
    ).toContainText("account");
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.screenshot({
        path: info.outputPath(`react-sequence-${width}.png`),
      });
    }
    await doc.getByRole("button", { name: "Stop", exact: true }).click();
    await doc.getByRole("button", { name: "Native module", exact: true })
      .click();
    await expect(tab(page, "FixtureStorage")).toBeVisible();
  },
);
test("React Native bridge viewer reports bridgeless capture as unavailable", async ({ page }) => {
  await tool(page, "React Native Runtime");
  await page.getByRole("button", { name: "Bridge traffic 0x1234", exact: true })
    .click();
  await expect(
    page.getByText(
      "Bridgeless/JSI capture is not supported by the legacy bridge observer.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Capture 60 s", exact: true }))
    .toBeDisabled();
});

test(
  "class tree expands subclasses and filters while keeping ancestors",
  async ({ page }, info) => {
    await tool(page, "Objective-C Classes");
    await page.getByRole("button", { name: "Class tree", exact: true }).click();
    const tree = page.getByRole("tree", { name: "Objective-C class tree" });
    const root = tree.getByRole("treeitem", { name: "NSObject", exact: true });
    await expect(root).toBeVisible();
    await root.focus();
    await root.press("ArrowRight");
    await expect(tree.getByRole("treeitem", { name: "Sibling", exact: true }))
      .toBeVisible();
    await page.getByRole("textbox", { name: "Filter class tree" }).fill(
      "child",
    );
    await expect(tree.getByRole("treeitem")).toHaveCount(3);
    const child = tree.getByRole("treeitem", { name: "Child", exact: true });
    await expect(child).toHaveAttribute("aria-level", "3");
    await expect(tree.getByRole("treeitem", { name: "Sibling", exact: true }))
      .toHaveCount(0);
    expect(requests.filter((r) => r.key === "classdump.inheritance"))
      .toHaveLength(1);
    await page.screenshot({ path: info.outputPath("class-tree.png") });
    await child.focus();
    await child.press("Enter");
    const preview = page.getByRole("complementary", {
      name: "Child class dump",
      exact: true,
    });
    await expect(preview).toBeVisible();
    await expect(tab(page, "Child")).toHaveCount(0);
    await preview.getByRole("button", {
      name: "Open class Child",
      exact: true,
    }).click();
    await expect(tab(page, "Child")).toBeVisible();
    await expect(page.getByRole("tab", { name: "Members", exact: true }))
      .toHaveAttribute("aria-selected", "true");
    await page.getByRole("tab", { name: "Header", exact: true }).click();
    await expect(page.getByRole("button", {
      name: "Copy Child header",
      exact: true,
    })).toBeVisible();
    await expect(page.getByRole("tab", { name: "Header", exact: true }))
      .toHaveAttribute("aria-selected", "true");
  },
);

test(
  "binary layout separates file and memory extents and reads only on explicit action",
  async ({ page }, info) => {
    await page.goto(
      `${base}/modules/layout?path=${encodeURIComponent("/app/Fixture")}`,
    );
    await expect(
      page.getByRole("button", { name: "Range .symtab", exact: true }),
    ).toHaveCount(0);
    const range = page.getByRole("button", {
      name: "Range __text",
      exact: true,
    });
    await range.click();
    await expect(
      page.getByRole("complementary", { name: "Binary range properties" }),
    ).toBeVisible();
    const initialHeight = (await range.boundingBox())!.height;
    await page.getByRole("button", {
      name: "Zoom address stack in",
      exact: true,
    }).click();
    await expect.poll(async () => (await range.boundingBox())!.height)
      .toBeGreaterThan(initialHeight);
    await page.getByRole("button", {
      name: "Reset address zoom to 100%",
      exact: true,
    }).click();
    await expect(
      page.getByLabel("Address gap 0x2000 to 0x3000", { exact: true }),
    ).toBeVisible();
    expect(calls).not.toContain("symbol.points");
    expect(calls).not.toContain("memory.dump");
    await page.getByLabel("Address coordinates").selectOption("file");
    await expect(page.getByRole("button", { name: "Range __bss", exact: true }))
      .toHaveCount(0);
    await page.getByLabel("Address coordinates").selectOption("runtime");
    await expect(page.getByRole("button", { name: "Range __bss", exact: true }))
      .toBeVisible();
    await page.getByRole("button", { name: "Load symbols", exact: true })
      .click();
    await expect(page.getByRole("button", { name: /entry.*0x1100/ }))
      .toBeVisible();
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.waitForTimeout(300);
      await page.screenshot({
        path: info.outputPath(`binary-layout-${width}.png`),
      });
    }
    await page.getByRole("button", { name: "Read bytes", exact: true }).click();
    await expect(
      page.getByRole("toolbar", { name: "Hex viewer controls", exact: true }),
    ).toBeVisible();
    await expect(page.getByText(/^Rows /)).toHaveCount(0);
    await tab(page, "Fixture: Binary layout").click();
    await page.getByRole("button", { name: /entry.*0x1100/ }).click();
    await expect(tab(page, "entry")).toBeVisible();
  },
);

test(
  "module dependencies load branches lazily and preserve cycles, retries and context",
  async ({ page }, info) => {
    await page.goto(
      `${base}/modules/dependencies?path=${encodeURIComponent("/app/Fixture")}`,
    );
    const tree = page.getByRole("tree", { name: "Module dependencies" });
    const facade = tree.getByRole("treeitem", { name: "Facade", exact: true });
    await facade.click();
    expect(
      requests.filter((r) => r.key === "symbol.links").map((r) => r.args[0]),
    ).toEqual(["/app/Fixture"]);
    await expect(
      page.getByRole("complementary", { name: "Module relationship details" }),
    ).toContainText("call");
    branchError = true;
    delays["symbol.links"] = 500;
    await facade.getByRole("button", { name: "Expand Facade" }).click();
    await expect(facade).toHaveAttribute("aria-busy", "true");
    await expect(facade.getByRole("button", { name: "Retry Facade" }))
      .toBeVisible();
    branchError = false;
    await facade.getByRole("button", { name: "Retry Facade" }).click();
    const provider = tree.getByRole("treeitem", {
      name: "provider",
      exact: true,
    });
    await expect(provider).toHaveAttribute("aria-level", "3");
    await provider.focus();
    await provider.press("ArrowRight");
    await expect(tree.getByText("Cycle in this branch", { exact: true }))
      .toBeVisible();
    expect(
      requests.filter((r) => r.key === "symbol.links").map((r) => r.args[0]),
    ).toEqual(["/app/Fixture", "/facade", "/facade", "/provider"]);
    await facade.getByRole("button", { name: "Collapse Facade" }).click();
    await expect(provider).toHaveCount(0);
    await facade.getByRole("button", { name: "Expand Facade" }).click();
    await expect(provider).toBeVisible();
    expect(calls.filter((key) => key === "symbol.links")).toHaveLength(4);
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.waitForTimeout(300);
      await page.screenshot({
        path: info.outputPath(`module-tree-${width}.png`),
      });
    }
    await page.getByLabel("Module relationship type").selectOption("resolved");
    await tree.getByRole("treeitem", { name: "Missing", exact: true }).click();
    await expect(page.getByRole("button", { name: /optional.*Unresolved/ }))
      .toBeDisabled();
    await expect(tree.getByRole("treeitem", { name: "Missing", exact: true }))
      .not.toHaveAttribute("aria-expanded");
  },
);

test(
  "dyld cache maps loaded images and lazily expands sections",
  async ({ page }, info) => {
    modules.push({
      name: "Loaded",
      path: "/System/Loaded",
      base: "0x1000",
      size: 8192,
    });
    await tool(page, "dyld Shared Cache");
    await expect.poll(() =>
      calls.filter((key) => key === "dyld.capture").length
    ).toBe(1);
    const chart = page.getByRole("group", {
      name: "Interactive address layout",
      exact: true,
    });
    const image = chart.getByRole("button", {
      name: "Inspect Loaded sections",
      exact: true,
    });
    const compact = (await chart.boundingBox())!;
    expect(compact.width).toBeLessThan(1200);
    expect(calls).not.toContain("dyld.inspect");
    await image.click();
    await expect.poll(() =>
      calls.filter((key) => key === "dyld.inspect").length
    ).toBe(1);
    await expect(chart.getByText("__TEXT.__text", { exact: true }))
      .toBeVisible();
    const expanded = (await chart.boundingBox())!;
    expect(expanded.width).toBeGreaterThan(compact.width);
    expect(expanded.width).toBeLessThan(1600);
    const moduleSeparator = chart.getByRole("separator", {
      name: "Resize loaded dylib column",
      exact: true,
    });
    const before = Number(await moduleSeparator.getAttribute("aria-valuenow"));
    await moduleSeparator.focus();
    await moduleSeparator.press("ArrowRight");
    await expect(moduleSeparator).toHaveAttribute(
      "aria-valuenow",
      String(before + 20),
    );
    expect(calls).not.toContain("dyld.symbols");
    expect(calls).not.toContain("memory.dump");
    for (const width of [2560, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      await page.waitForTimeout(400);
      await page.screenshot({
        path: info.outputPath(`dyld-cache-${width}.png`),
      });
    }
  },
);

test("shared cache overview loads on document creation without opening Modules", async ({ page }) => {
  modules.push({
    name: "Loaded",
    path: "/System/Loaded",
    base: "0x1000",
    size: 8192,
  });
  await page.goto(`${base}/modules/cache`);
  await expect(
    page.getByRole("group", {
      name: "Interactive address layout",
      exact: true,
    }),
  ).toBeVisible();
  await expect(page.getByText("2 images", { exact: true })).toBeVisible();
  await expect(page.getByText("1 loaded", { exact: true })).toBeVisible();
  expect(calls.filter((key) => key === "dyld.capture")).toHaveLength(1);
  expect(calls).not.toContain("dyld.inspect");
  expect(calls).not.toContain("dyld.symbols");
  expect(calls).not.toContain("memory.dump");
});

test("Android Mitigations keeps healthy modules usable after a read failure", async ({ page }) => {
  elfRows = [
    {
      name: "unreadable.so",
      path: "/data/app/unreadable.so",
      error: "access violation accessing 0x1234",
    },
    {
      name: "libchrome.so",
      path: "/data/app/libchrome.so",
      pie: true,
      nx: true,
      canary: true,
      stripped: true,
      fortify: { fortified: 2, fortifiable: 3 },
      relro: "full",
      safeStack: false,
      cfi: { clang: "none", bti: true },
      rpath: false,
      runpath: false,
    },
  ];
  await page.goto("/workspace/droid/fixture/app/test.fixture");
  await tool(page, "Mitigations");
  const details = page.getByRole("region", {
    name: "Mitigation details",
    exact: true,
  });
  await expect(details.getByRole("alert")).toContainText(
    "Unable to inspect this module: access violation",
  );
  await expect(details.getByRole("rowheader", { name: /libchrome.so/ }))
    .toBeVisible();
  await expect(details.getByText("RELRO", { exact: true })).toBeVisible();
  await expect(details.getByText("full", { exact: true })).toBeVisible();
  await expect(details.getByText("BTI", { exact: true })).toBeVisible();
  await expect(details.getByRole("alert")).toHaveCount(1);
});

test(
  "workspace notes autosave and reopen without leaving the app",
  async ({ page }, info) => {
    const { Store } = await import("../../src/lib/assessment/store.ts");
    const { routes } = await import("../../src/routes/assessment.ts");
    const { Hono } = await import("hono");
    const { mkdtempSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const dir = mkdtempSync(`${tmpdir()}/igf-workspace-notes-`);
    const store = new Store(dir);
    const app = new Hono().route("/api/assessment", routes(() => store));
    let holdWrites = false;
    await page.route("**/api/assessment**", async (route) => {
      const req = route.request();
      if (holdWrites && req.method() !== "GET") {
        await route.abort("internetdisconnected");
        return;
      }
      const res = await app.request(req.url(), {
        method: req.method(),
        headers: req.headers(),
        ...(req.postData() ? { body: req.postData()! } : {}),
      });
      await route.fulfill({
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      });
    });
    try {
      const notes = page.getByRole("banner").getByRole("button", {
        name: "Workspace notes",
        exact: true,
      });
      await notes.click();
      await expect(page.getByLabel("Report title", { exact: true }))
        .toBeVisible();
      await tab(page, "Home").click();
      await notes.click();
      await notes.click();
      await expect(tab(page, "Workspace notes")).toHaveCount(1);
      await expect(page.getByRole("button", { name: "Notebook", exact: true }))
        .toBeVisible();
      await page.getByRole("button", { name: "Notebook", exact: true }).hover();
      await expect(
        page.locator('[data-slot="tooltip-content"]').filter({
          hasText: "Notebook",
        }),
      ).toBeVisible();
      await tab(page, "Workspace notes").locator(".dv-default-tab-action")
        .click();
      await notes.click();
      await page.getByRole("button", { name: "Add section", exact: true })
        .click();
      await page.getByRole("button", { name: /Supporting notes/ }).click();
      const editor = page.getByLabel("Notes", { exact: true });
      await expect(page).toHaveURL(
        /\/workspace\/fruity\/fixture\/app\/test.fixture/,
      );
      await editor.fill("Review the mitigation configuration.");
      await expect(page.getByRole("status", { name: "Save status" }))
        .toHaveText("All changes saved");
      const notebook = store.list(undefined, "engagement").records[0];
      expect(notebook.data.workspace).toBe(
        "/workspace/fruity/fixture/app/test.fixture",
      );
      expect(store.list(notebook.id, "note").records[0].data.markdown)
        .toContain("Review the mitigation configuration.");
      expect(store.list(notebook.id, "build").records).toHaveLength(0);
      await tab(page, "Workspace notes").click();
      await expect(editor).toHaveValue(/Review the mitigation configuration/);
      await page.reload();
      await expect(editor).toHaveValue(/Review the mitigation configuration/);
      await expect(page.locator('[data-unsaved="true"]')).toHaveCount(0);
      const report = page.getByLabel("Report editor", { exact: true });
      const top = (await report.boundingBox())!.y;
      await page.getByRole("button", { name: "Add section", exact: true })
        .click();
      const picker = page.locator('[data-slot="popover-content"]').filter({
        hasText: "Add a section",
      });
      await expect(picker.getByText("Add a section", { exact: true }))
        .toBeVisible();
      await expect(page.locator('[data-slot="dialog-overlay"]')).toHaveCount(0);
      await picker.getByRole("button", {
        name: /Security finding A structured/,
      }).click();
      await expect(picker).toHaveCount(0);
      await expect(page.getByRole("status", { name: "Save status" }))
        .toBeInViewport();
      await expect.poll(async () => (await report.boundingBox())!.y).toBe(top);
      const canvas = page.getByLabel("Report document", { exact: true });
      await expect.poll(() => canvas.evaluate((el) => el.scrollTop))
        .toBeGreaterThan(0);
      await page.getByLabel("Report outline", { exact: true }).getByRole(
        "button",
        { name: /Supporting notes/ },
      ).click();
      await expect(editor).toBeInViewport();
      for (const [width, height] of [[1600, 1000], [1024, 768]]) {
        await page.setViewportSize({ width, height });
        await page.getByLabel("Impact", { exact: true }).fill(
          "A long report field.\n".repeat(80),
        );
        await expect(page.getByRole("status", { name: "Save status" }))
          .toBeInViewport();
        expect(
          await report.evaluate((el) => el.scrollHeight <= el.clientHeight),
        ).toBe(true);
        await page.getByRole("button", { name: "Add section", exact: true })
          .click();
        await expect(picker).toBeInViewport();
        await expect(picker).toHaveCSS("opacity", "1");
        await page.screenshot({
          path: info.outputPath(`notes-popover-${width}.png`),
          animations: "disabled",
        });
        await page.keyboard.press("Escape");
        await expect(picker).toHaveCount(0);
        await page.screenshot({
          path: info.outputPath(`notes-toolbar-${width}.png`),
          animations: "disabled",
        });
      }
      holdWrites = true;
      await editor.fill("Unsaved edits");
      await expect(page.locator('[data-unsaved="true"]')).not.toHaveCount(0);
      await tab(page, "Workspace notes").locator(".dv-default-tab-action")
        .click();
      await expect(editor).toHaveValue("Unsaved edits");
      await page.getByRole("button", { name: "Tab group actions", exact: true })
        .click();
      await page.getByRole("menuitem", { name: "Close 1 tab", exact: true })
        .click();
      await expect(editor).toHaveValue("Unsaved edits");
      await expect(tab(page, "Home")).toBeVisible();
    } finally {
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  },
);

test("closing a group removes documents and keeps its pinned home", async ({ page }) => {
  await tool(page, "Mitigations");
  await page.getByRole("tab", { name: "Hook Logs", exact: true }).click();
  await page.getByRole("button", { name: "Open Timeline", exact: true }).click();
  await expect(tab(page, "Mitigations")).toBeVisible();
  const header = page.getByLabel("Tab group controls", { exact: true });
  await expect(header.getByRole("button", { name: "Split right", exact: true }))
    .toBeVisible();
  await expect(
    header.getByRole("button", { name: "Maximize group", exact: true }),
  ).toBeVisible();
  await expect(
    header.getByRole("button", { name: "Note from this view", exact: true }),
  ).toHaveCount(0);
  await expect(
    header.getByRole("button", { name: "Keyboard shortcuts", exact: true }),
  ).toHaveCount(0);
  await header.getByRole("button", { name: "Tab group actions", exact: true })
    .click();
  await expect(
    page.getByRole("menuitem", { name: "Close 2 tabs", exact: true }),
  ).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(tab(page, "Mitigations")).toBeVisible();
  await header.getByRole("button", { name: "Tab group actions", exact: true })
    .click();
  await page.getByRole("menuitem", { name: "Close 2 tabs", exact: true })
    .click();
  await expect(tab(page, "Mitigations")).toHaveCount(0);
  await expect(tab(page, "Timeline")).toHaveCount(0);
  await expect(tab(page, "Home")).toBeVisible();
});

test("unavailable process mitigation checks show N/A rather than disabled", async ({ page }) => {
  runtimeUnavailable = true;
  await tool(page, "Mitigations");
  const process = page.getByRole("region", { name: "Process mitigations" });
  await expect(process).toContainText(
    "No enabled/disabled state was determined",
  );
  await expect(process.getByText("N/A", { exact: true })).toHaveCount(5);
  await expect(process.getByText("No", { exact: true })).toHaveCount(0);
  await expect(
    page.getByRole("table", { name: "Module mitigations" }).getByRole(
      "rowheader",
      { name: /Fixture/ },
    ),
  ).toBeVisible();
});

for (const platform of ["fruity", "droid"]) {
  test(
    `${platform} lsof filters paths and endpoints with accessible sorting`,
    async ({ page }, info) => {
      handleRows = platform === "fruity"
        ? [
          {
            fd: 8,
            type: "vnode",
            path: "/home/Library/Application Support/Fixture/Cache.db",
          },
          { fd: 3, type: "pipe" },
          {
            fd: 10,
            type: "socket",
            protocol: "TCP6",
            lip: "::1",
            lport: 1234,
            rip: "::1",
            rport: 8080,
          },
        ]
        : [
          {
            fd: 8,
            type: "file",
            path: "/data/user/0/test.fixture/cache/Cache.db",
          },
          { fd: 3, type: "file", path: "/dev/null" },
          {
            fd: null,
            type: "tcp6",
            localIp: "::1",
            localPort: 1234,
            remoteIp: "::1",
            remotePort: 8080,
            state: "ESTABLISHED",
          },
        ];
      if (platform === "droid") {
        await page.goto(base.replace("fruity", "droid"));
      }
      await tool(page, "lsof");
      const view = page.getByRole("region", {
        name: "Open handles",
        exact: true,
      });
      await expect(view.getByRole("status", { name: "Handle count" }))
        .toHaveText("3 / 3 handles");
      const types = platform === "fruity"
        ? ["vnode", "pipe", "socket"]
        : ["file", "tcp6"];
      for (const type of types) {
        await expect(view.locator(`[data-handle-type="${type}"]`).first())
          .toHaveClass(/border-l-(emerald|amber|sky)-500/);
      }
      await view.getByLabel("Search handles").fill("8080");
      await expect(view.getByRole("table")).toContainText(
        "[::1]:1234 to [::1]:8080",
      );
      await expect(view.getByRole("status", { name: "Handle count" }))
        .toHaveText("1 / 3 handles");
      await view.getByLabel("Search handles").fill("no-match");
      await expect(view.getByText("No handles match these filters."))
        .toBeVisible();
      await view.getByLabel("Search handles").fill("");
      await view.getByRole("button", {
        name: platform === "fruity" ? "vnode 1" : "file 2",
        exact: true,
      }).click();
      await expect(view.getByRole("table")).not.toContainText("8080");
      await view.getByRole("button", { name: "FD", exact: true }).focus();
      await page.keyboard.press("Enter");
      await expect(view.getByRole("columnheader", { name: "FD", exact: true }))
        .toHaveAttribute("aria-sort", "descending");
      for (const theme of ["light", "dark"]) {
        await page.evaluate((theme) => {
          document.documentElement.classList.remove("light", "dark");
          document.documentElement.classList.add(theme);
        }, theme);
        await page.setViewportSize({ width: 1024, height: 768 });
        expect(await view.evaluate((el) => el.scrollWidth <= el.clientWidth))
          .toBe(true);
        await page.screenshot({ path: info.outputPath(`lsof-${theme}.png`) });
      }
      if (platform === "fruity") {
        await view.getByRole("button", { name: "Reveal FD 8 in Files" })
          .click();
        await expect(tab(page, "Browser")).toBeVisible();
        await expect(
          page.getByRole("complementary", { name: "Files", exact: true }),
        ).toBeVisible();
      }
    },
  );
}

test(
  "JSContext console expands live values lazily and evaluates getters explicitly",
  async ({ page }, info) => {
    await tool(page, "JSContext");
    const context = page.getByRole("combobox", {
      name: "JavaScript context",
      exact: true,
    });
    await expect(context).toHaveValue("0x111");
    const input = page.getByRole("textbox", {
      name: "JSContext REPL input",
      exact: true,
    });
    async function run(code: string) {
      await edit(page, input, code);
      await input.press("Enter");
      await expect(
        page.getByRole("button", { name: "Clear console", exact: true }),
      ).toBeEnabled();
    }
    await run(
      "var reads = 0; var item = { count: 1, get secret() { reads++; return 42; } }; item.self = item; item",
    );
    const root = page.getByRole("button", {
      name: "Inspect Result 1",
      exact: true,
    });
    await expect(root).toContainText("Object");
    expect(calls).not.toContain("jsc.properties");
    await run("item.count = 2");
    await root.click();
    await expect(
      page.getByRole("button", { name: "Inspect count", exact: true }),
    ).toContainText("2");
    const self = page.getByRole("button", {
      name: "Inspect self",
      exact: true,
    });
    await expect(self).toContainText("[Circular reference]");
    await expect(self).not.toHaveAttribute("aria-expanded");
    expect(calls).not.toContain("jsc.getter");
    await run("reads");
    await expect(
      page.getByRole("button", { name: "Inspect Result 3", exact: true }),
    ).toContainText("0");
    await page.getByRole("button", {
      name: "Evaluate getter secret",
      exact: true,
    }).click();
    await expect(
      page.getByRole("button", { name: "Inspect secret", exact: true }),
    ).toContainText("42");
    expect(calls.filter((key) => key === "jsc.getter")).toHaveLength(1);
    await run("reads");
    await expect(
      page.getByRole("button", { name: "Inspect Result 4", exact: true }),
    ).toContainText("1");
    await run('throw new Error("fixture failure")');
    await expect(page.getByText("Uncaught exception", { exact: true }))
      .toBeVisible();
    await page.getByRole("button", { name: "Inspect Result 5", exact: true })
      .click();
    await expect(
      page.getByRole("button", { name: "Inspect message", exact: true }),
    ).toContainText("fixture failure");
    for (const theme of ["light", "dark"]) {
      await page.evaluate((theme) => {
        document.documentElement.classList.remove("light", "dark");
        document.documentElement.classList.add(theme);
      }, theme);
      await page.setViewportSize({ width: 1024, height: 768 });
      await page.screenshot({
        path: info.outputPath(`jsc-${theme}.png`),
        animations: "disabled",
      });
    }
    await page.getByRole("button", { name: "Clear console", exact: true })
      .click();
    await expect(root).toHaveCount(0);
    expect(calls).toContain("jsc.clearValues");
  },
);

test("JSContext console supports full strings, source, keyboard navigation and history", async ({ page, context }) => {
  await tool(page, "JSContext");
  const contexts = page.getByRole("combobox", {
    name: "JavaScript context",
    exact: true,
  });
  await expect(contexts).toHaveValue("0x111");
  const input = page.getByRole("textbox", {
    name: "JSContext REPL input",
    exact: true,
  });
  await page.getByRole("button", { name: "Enable Web Inspector", exact: true })
    .click();
  await expect(
    page.getByRole("button", { name: "Disable Web Inspector", exact: true }),
  ).toBeVisible();
  await expect.poll(() => requests.filter((request) => request.key === "jsc.globals" && request.args[0] === "0x111").length).toBe(1);
  await edit(page, input, "FixtureContext");
  await input.press("Control+Space");
  await expect(page.getByRole("option", { name: /^FixtureContextOne,/ })).toBeVisible();
  await input.press("Escape");
  await edit(page, input, "");
  const source =
    '({ long: "α😀 long string ".repeat(500), nested: { value: 42 }, fn: function example() { return 1; } })';
  await input.pressSequentially("glob");
  await expect(page.getByRole("option", { name: /^globalThis,/ }).first())
    .toBeVisible();
  await input.press("Tab");
  await text(input, "globalThis");
  await expect(input).toBeFocused();
  await input.press("ControlOrMeta+KeyA");
  await input.press("Backspace");
  await edit(page, input, source);
  await input.press("Enter");
  const root = page.getByRole("button", {
    name: "Inspect Result 1",
    exact: true,
  });
  await expect(root).toBeVisible();
  await root.focus();
  await root.press("ArrowRight");
  await expect(root).toHaveAttribute("aria-expanded", "true");
  await root.press("ArrowRight");
  const long = page.getByRole("button", { name: "Inspect long", exact: true });
  await expect(long).toBeFocused();
  await long.press("Enter");
  const full = page.getByRole("textbox", { name: "Full value", exact: true });
  await expect(full).toHaveValue("α😀 long string ".repeat(500));
  await expect(full).toBeFocused();
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.getByRole("button", { name: "Copy full value", exact: true })
    .click();
  await expect(
    page.getByRole("status").filter({ hasText: "Copied full value" }),
  ).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
    "α😀 long string ".repeat(500),
  );
  await expect(
    page.getByRole("button", { name: "Download full value", exact: true }),
  ).toHaveCount(0);
  await full.press("Escape");
  await expect(long).toBeFocused();
  await long.press("ArrowDown");
  const nested = page.getByRole("button", {
    name: "Inspect nested",
    exact: true,
  });
  await expect(nested).toBeFocused();
  await nested.press("ArrowRight");
  await expect(nested).toHaveAttribute("aria-expanded", "true");
  await nested.press("ArrowRight");
  const child = page.getByRole("button", {
    name: "Inspect value",
    exact: true,
  });
  await expect(child).toBeFocused();
  await child.press("ArrowLeft");
  await expect(nested).toBeFocused();
  await expect(page.getByRole("button", { name: "View source fn", exact: true }))
    .toHaveCount(0);
  await input.focus();
  await input.press("ArrowUp");
  await text(input, source);
  await input.press("ArrowDown");
  await text(input, "");
  await edit(page, input, "new Uint8Array([0, 1, 2, 65, 66]).buffer");
  await input.press("Enter");
  const buffer = page.getByRole("button", {
    name: "Inspect Result 2",
    exact: true,
  });
  await expect(buffer).toContainText("ArrayBuffer(5)");
  await buffer.click();
  await expect(page.getByLabel("ArrayBuffer hex view", { exact: true }))
    .toContainText("00 01 02 41 42");
  await contexts.selectOption("0x222");
  await expect(root).toHaveCount(0);
  await expect.poll(() => requests.filter((request) => request.key === "jsc.globals" && request.args[0] === "0x222").length).toBe(1);
  await edit(page, input, "FixtureContext");
  await input.press("Control+Space");
  await expect(page.getByRole("option", { name: /^FixtureContextTwo,/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /^FixtureContextOne,/ })).toHaveCount(0);
  await input.press("Escape");
  await edit(page, input, "typeof item");
  await input.press("Enter");
  await expect(
    page.getByRole("button", { name: "Inspect Result 1", exact: true }),
  ).toContainText('"undefined"');
  await input.press("ControlOrMeta+k");
  await expect(page.getByRole("region", { name: /Evaluation/ })).toHaveCount(0);
  expect(requests.filter((request) => request.key === "jsc.clearValues").at(-1)?.args).toEqual(["0x222"]);
  expect(calls).not.toContain("jsc.complete");
  await expect(input).toBeFocused();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await input.press("ArrowUp");
  await text(input, "typeof item");
  await contexts.selectOption("0x111");
  await edit(page, input, "FixtureContext");
  await input.press("Control+Space");
  await expect(page.getByRole("option", { name: /^FixtureContextOne,/ })).toBeVisible();
  expect(requests.filter((request) => request.key === "jsc.globals")).toHaveLength(2);
});

for (const platform of ["fruity", "droid"]) {
  test(`${platform} privacy monitor shares partial capture state with Hooks`, async ({ page }) => {
    if (platform === "droid") await page.goto(base.replace("fruity", "droid"));
    await tool(page, "Privacy API Monitor");
    const doc = page.getByTestId("documents");
    await expect(doc.getByText("Capture stopped", { exact: true }))
      .toBeVisible();
    await doc.getByRole("button", { name: "Start", exact: true }).click();
    await expect(doc.getByText("2 access probes active", { exact: true }))
      .toBeVisible();
    await tool(page, "Built-in Hooks");
    const panel = page.getByRole("complementary", {
      name: "Built-in Hooks",
      exact: true,
    });
    await panel.getByRole("button", {
      name: "Expand Privacy APIs",
      exact: true,
    }).click();
    await panel.getByRole("checkbox", { name: "Camera", exact: true }).click();
    await panel.getByRole("button", { name: "Apply", exact: true }).click();
    await tab(page, "Privacy API Monitor").click();
    await expect(doc.getByText("Partially active (1 of 2)", { exact: true }))
      .toBeVisible();
    await doc.getByRole("button", { name: "Stop", exact: true }).click();
    await expect(doc.getByText("Capture stopped", { exact: true }))
      .toBeVisible();
    await expect(
      panel.getByRole("checkbox", { name: "Privacy APIs", exact: true }),
    ).not.toBeChecked();
  });
}

test("UI inspector refreshes node IDs after each edit", async ({ page }) => {
  await tool(page, "Inspect UI");
  const doc = page.getByTestId("documents");
  await doc.getByRole("treeitem", { name: "UILabel", exact: true }).click();
  for (const epoch of [2, 3]) {
    await doc.getByRole("switch", { name: "Hidden", exact: true }).click();
    await doc.getByRole("button", { name: "Apply", exact: true }).click();
    await expect(doc.locator(`[data-ui-node="ui:${epoch}:3"]`)).toHaveAttribute(
      "data-selected",
      "true",
    );
    await expect(doc.getByRole("alert")).toHaveCount(0);
  }
  expect(requests.filter((r) => r.key === "ui.update").map((r) => r.args[0]))
    .toEqual(["ui:1:3", "ui:2:3"]);
});

test("asset variant failures show an error and can be retried", async ({ page }) => {
  assetError = true;
  await tool(page, "Assets.car");
  const doc = page.getByTestId("documents");
  await doc.getByRole("button", { name: "Fixture asset", exact: true }).click();
  await expect(doc.getByRole("alert")).toContainText(
    "CoreUI variant lookup failed",
  );
  await expect(doc.getByText("No variants", { exact: true })).toHaveCount(0);
  assetError = false;
  await doc.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(doc.getByRole("button", { name: "10x10 / @1x", exact: true }))
    .toBeVisible();
  await doc.getByRole("button", { name: "Zoom out", exact: true }).press(
    "Enter",
  );
  await expect(doc.getByText("75%", { exact: true })).toBeVisible();
  await doc.getByRole("button", { name: "Zoom in", exact: true }).press(
    "Enter",
  );
  await expect(doc.getByText("100%", { exact: true })).toBeVisible();
});

test(
  "dependency graph loads on demand, shares tree captures and draws cycles",
  async ({ page }, info) => {
    await page.goto(
      `${base}/modules/dependencies?path=${encodeURIComponent("/app/Fixture")}`,
    );
    await expect(page.getByRole("treeitem", { name: "Facade", exact: true }))
      .toBeVisible();
    await page.getByRole("button", { name: "Graph", exact: true }).click();
    const graph = page.getByRole("region", {
      name: "Dependency graph",
      exact: true,
    });
    const facade = graph.getByRole("button", {
      name: "Module /facade",
      exact: true,
    });
    await facade.click();
    expect(
      requests.filter((r) => r.key === "symbol.links").map((r) => r.args[0]),
    ).toEqual(["/app/Fixture"]);
    branchError = true;
    await page.getByRole("button", { name: "Load dependencies", exact: true })
      .click();
    await expect(
      page.getByRole("button", { name: "Retry dependencies", exact: true }),
    ).toBeVisible();
    branchError = false;
    await page.getByRole("button", { name: "Retry dependencies", exact: true })
      .click();
    const provider = graph.getByRole("button", {
      name: "Module /provider",
      exact: true,
    });
    await provider.focus();
    await provider.press("Enter");
    await page.getByRole("button", { name: "Load dependencies", exact: true })
      .click();
    await expect(graph.locator("[data-dependency-edge]")).toHaveCount(3);
    await expect(
      graph.getByRole("button", { name: "Module /app/Fixture", exact: true }),
    ).toHaveCount(1);
    await expect(graph.locator("path[stroke-dasharray]")).toHaveCount(1);
    for (const theme of ["light", "dark"]) {
      await page.evaluate((theme) => {
        document.documentElement.classList.remove("light", "dark");
        document.documentElement.classList.add(theme);
      }, theme);
      await page.setViewportSize({ width: 1024, height: 768 });
      await graph.getByRole("button", { name: "Fit graph", exact: true })
        .click();
      await page.screenshot({
        path: info.outputPath(`dependencies-${theme}.png`),
      });
    }
    await page.getByRole("button", { name: "Tree", exact: true }).click();
    await page.getByRole("button", { name: "Expand Facade", exact: true })
      .click();
    await expect(page.getByRole("treeitem", { name: "provider", exact: true }))
      .toBeVisible();
    expect(
      requests.filter((r) => r.key === "symbol.links").map((r) => r.args[0]),
    ).toEqual(["/app/Fixture", "/facade", "/facade", "/provider"]);
    await page.getByRole("button", { name: "Graph", exact: true }).click();
    await page.getByLabel("Module relationship type").selectOption("resolved");
    await graph.getByRole("button", {
      name: "Module Unresolved: Missing",
      exact: true,
    }).click();
    await expect(
      page.getByRole("button", { name: "Load dependencies", exact: true }),
    ).toHaveCount(0);
  },
);

test(
  "compiled NIB files expose archive objects, outlet references and decoding errors",
  async ({ page }, info) => {
    await page.route(
      "**/api/download/**",
      (route) =>
        route.fulfill({
          status: 206,
          headers: {
            "Content-Range": `bytes 0-${
              nibBytes.length - 1
            }/${nibBytes.length}`,
          },
          body: nibBytes,
        }),
    );
    await files(page);
    await page.getByRole("button", { name: "Inspection.nib", exact: true })
      .click();
    const doc = page.getByTestId("documents");
    await expect(doc.getByLabel("Reconstructed interface")).toBeVisible();
    await expect(doc.getByText("NIB fixture label", { exact: true }))
      .toBeVisible();
    await doc.getByRole("button", { name: "UILabel object 8", exact: true })
      .click();
    await expect(doc.getByRole("complementary", { name: "Selected view" }))
      .toContainText("20, 80, 240 × 30");
    await page.screenshot({ path: info.outputPath("nib-preview.png") });
    await doc.getByRole("button", { name: "Objects", exact: true }).click();
    await expect(doc.getByText(/^27 objects/)).toBeVisible();
    await doc.getByRole("button", { name: "Object list", exact: true }).click();
    const search = doc.getByRole("textbox", { name: "Search archive objects" });
    await search.fill("UIRuntimeOutletConnection");
    await doc.getByRole("button", {
      name: "Object #24 UIRuntimeOutletConnection",
      exact: true,
    }).click();
    await expect(doc.getByRole("region", { name: "Object properties" }))
      .toContainText("UISource");
    await doc.getByRole("button", {
      name: "Object attributes view",
      exact: true,
    }).click();
    await doc.getByRole("button", { name: "Open object #25", exact: true })
      .click();
    await expect(doc.getByRole("region", { name: "Object properties" }))
      .toContainText('"view"');
    await search.fill("NIB fixture label");
    await expect(
      doc.getByRole("button", { name: "Object #9 NSString", exact: true }),
    ).toBeVisible();
    await doc.getByRole("button", { name: "Object #9 NSString", exact: true })
      .click();
    await doc.getByRole("button", { name: "Graph view", exact: true }).click();
    await page.screenshot({ path: info.outputPath("nib-archive.png") });
    expect(calls).not.toContain("fs.plist");
    await tab(page, "Inspection.nib").locator(".dv-default-tab-action").click();
    nibBytes = Buffer.from(nibFixture);
    nibBytes.writeUInt32LE(0xffffffff, 22);
    await page.getByRole("button", { name: "Inspection.nib", exact: true })
      .click();
    await expect(doc.getByRole("alert")).toContainText(
      "Invalid NIB table offset",
    );
    nibBytes = nibFixture;
    await doc.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(doc.getByLabel("Reconstructed interface")).toBeVisible();
  },
);

test("compiled control NIBs reconstruct nested UIKit content", async ({ page }, info) => {
  nibBytes = controlsNibFixture;
  await page.route(
    "**/api/download/**",
    route => route.fulfill({
      status: 206,
      headers: {
        "Content-Range": `bytes 0-${nibBytes.length - 1}/${nibBytes.length}`,
      },
      body: nibBytes,
    }),
  );
  await files(page);
  await page.getByRole("button", { name: "Inspection.nib", exact: true })
    .click();
  const doc = page.getByTestId("documents");
  await expect(doc.getByLabel("Reconstructed interface")).toBeVisible();
  await expect(doc.getByText("Account setup", { exact: true })).toBeVisible();
  await expect(doc.getByText("Continue", { exact: true })).toBeVisible();
  await expect(doc.getByText("Email address", { exact: true })).toBeVisible();
  await expect(doc.getByText("1 code-backed class", { exact: true }))
    .toBeVisible();
  await doc.getByRole("button", { name: "1 behavior-bearing object", exact: true })
    .click();
  const behaviors = page.getByText("Behavior-bearing objects", { exact: true });
  await expect(behaviors).toBeVisible();
  await expect(page.getByText("FixtureCardView", { exact: true })).toBeVisible();
  await expect(page.getByText(/Archive objects stay inert/))
    .toBeVisible();
  await page.keyboard.press("Escape");
  await doc.getByRole("button", {
    name: "FixtureCardView object 30",
    exact: true,
  }).press("Enter");
  const selected = doc.getByRole("complementary", { name: "Selected view" });
  await expect(selected).toContainText("Runtime classFixtureCardView");
  await expect(selected).toContainText("UIKit baseUIView");
  await expect(selected).toContainText("does not instantiate it");
  await page.screenshot({ path: info.outputPath("nib-controls.png") });
});

test("Foundation expression explorer builds an expandable graph", async ({ page }) => {
  await tool(page, "Inspect");
  await page.getByRole("complementary", { name: "Inspect", exact: true })
    .getByRole("region", { name: "Foundation", exact: true })
    .getByRole("button", { name: "Predicates Explorer", exact: true })
    .click();
  const doc = page.getByTestId("documents");
  await expect(doc.getByText("Enter a Foundation format", { exact: true })).toBeVisible();
  await doc.getByRole("button", { name: "Parse", exact: true }).click();
  await expect(doc.getByRole("group", { name: "Foundation expression graph" })).toContainText("NSCompoundPredicate");
  await expect(doc.getByRole("group", { name: "Foundation expression graph" })).toContainText("NSKeyPathExpression");
  expect(requests.some((request) => request.key === "expression.parse" && request.args[1] === "predicate" && request.args[2] === "standard")).toBe(true);
  await doc.getByRole("button", { name: "NSComparisonPredicate direct BEGINSWITH" }).click();
  await expect(doc.getByRole("group", { name: "Foundation expression graph" })).not.toContainText("NSKeyPathExpression");
  await tool(page, "Built-in Hooks");
  const hooks = page.getByRole("complementary", {
    name: "Built-in Hooks",
    exact: true,
  });
  await hooks.getByRole("button", {
    name: "Expand Predicate & Expression",
    exact: true,
  }).click();
  await expect(hooks.getByRole("checkbox", { name: "Construction", exact: true }))
    .toBeVisible();
  await expect(hooks.getByRole("checkbox", { name: "Evaluation", exact: true }))
    .toBeVisible();
});
