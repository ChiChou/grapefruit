import { evaluate } from "../../../agent/src/common/checksec/index.ts";
import { globalNames } from "../../src/lib/javascript.ts";
import type { Discovery } from "../../../agent/src/common/resources.ts";
import { inspector } from "../../../agent/src/common/console.ts";
import { createContext, runInContext } from "node:vm";
import { expect, type Locator, type Page, test as baseTest } from "@playwright/test";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { Server, type Socket } from "socket.io";
import { methods } from "../../../agent/src/common/hooks/targets.ts";
import { catalog } from "../../../agent/src/common/hooks/catalog.ts";

export const nibFixture = readFileSync(
  new URL("./inspection.nib", import.meta.url),
);
export const controlsNibFixture = readFileSync(
  new URL("./controls.nib", import.meta.url),
);
const archiveFixture = readFileSync(
  new URL("./keyed-archive.plist", import.meta.url),
  "utf8",
);
export const base = "/workspace/fruity/fixture/app/test.fixture";

interface Backend {
  sessions: Socket[];
  calls: string[];
  modules: { name: string; path: string; base: string; size: number }[];
  requests: { key: string; args: unknown[] }[];
  processId: number;
  branchDelay: number;
  branchError: boolean;
  il2cppError: boolean;
  il2cppVersionError: boolean;
  elfRows: unknown[] | undefined;
  handleRows: unknown[];
  runtimeUnavailable: boolean;
  assetError: boolean;
  delays: Record<string, number>;
  waits: Record<string, Promise<void>>;
  nibBytes: Buffer;
  archiveXml: string;
  rnArch: string;
  resources: Discovery | undefined;
  canonicalHome?: string;
  javaClasses?: string[];
  javaDetail?: Record<string, unknown>;
  javaConstants?: Record<string, unknown>;
}

export const test = baseTest.extend<{ backend: Backend }>({
  backend: [async ({ page }, provide) => {
    const backend: Backend = {
      sessions: [], calls: [], requests: [], processId: 42,
      modules: [{ name: "Fixture", path: "/app/Fixture", base: "0x1000", size: 4096 }],
      branchDelay: 0, branchError: false, il2cppError: false, il2cppVersionError: false,
      elfRows: undefined, handleRows: [], runtimeUnavailable: false, assetError: false,
      delays: {}, waits: {}, nibBytes: nibFixture, archiveXml: archiveFixture, rnArch: "bridgeless",
      resources: undefined,
    };
    const http = createServer();
    const io = new Server(http, { transports: ["polling"], pingInterval: 5000 });
    try {
      const uiChanges: Record<string, Record<string, unknown>> = {};
      let rnRecording = false;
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
      io.of("/session").on("connection", (socket) => {
        backend.sessions.push(socket);
        const script = createContext({});
        const scriptInspect = inspector();
        socket.on("eval", (source, name, ack) => {
          backend.calls.push("script.evaluate");
          backend.requests.push({ key: "script.evaluate", args: [source, name] });
          try {
            ack(null, runInContext(source, script, { timeout: 1000 }));
          } catch (error) {
            ack(error instanceof Error ? error.message : String(error));
          }
        });
        socket.on("rpc", async (ns, method, args, ack) => {
          const key = `${ns}.${method}`;
          backend.calls.push(key);
          backend.requests.push({ key, args });
          if (backend.waits[key]) await backend.waits[key];
          if (key === "fs.preview" && String(args[0]).endsWith(".actionsdata")) {
            ack(null, Buffer.from('{"actions":[{"name":"SearchIntent"}]}'));
            return;
          }
          if (key === "assetcatalog.variants" && backend.assetError) {
            ack("CoreUI variant lookup failed");
            return;
          }
          if (key === "il2cpp.info" && backend.il2cppVersionError) {
            ack("couldn't determine the Unity version, please specify it manually");
            return;
          }
          if (key === "ui.update") {
            const epoch = backend.calls.filter((key) => key === "ui.dump").length;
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
            if (backend.delays[key]) {
              await new Promise((resolve) => setTimeout(resolve, backend.delays[key]));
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
            if (backend.delays[key]) {
              await new Promise((resolve) => setTimeout(resolve, backend.delays[key]));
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
                size: 4096,
                fileSize: 4096,
                protection: "r-x",
              }, { name: "__DATA", address: "0x3000", offset: "0x1000", size: 4096, fileSize: 0, protection: "rw-" }],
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
            if (backend.delays[key]) {
              await new Promise((resolve) => setTimeout(resolve, backend.delays[key]));
            }
            if (args[0] === "/facade" && backend.branchError) {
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
          if (backend.delays[key]) {
            await new Promise((resolve) => setTimeout(resolve, backend.delays[key]));
          }
          if (key === "il2cpp.classes" && args[0] === "Optional" && backend.il2cppError) {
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
              if (backend.branchError) ack("Discovery failed");
              else ack(null, catalogFixture.branch(args[0]));
            }, backend.branchDelay);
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
              items: backend.calls.filter((key) => key === "rn.traffic").length > 1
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
                value: backend.calls.includes("sqlite.commit") ? "updated" : "original",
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
          const result = key === "lsof.fds" ? backend.handleRows : key === "info.basics"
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
            ? { xml: backend.archiveXml, value: { $archiver: "NSKeyedArchiver" } }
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
              const epoch = backend.calls.filter((key) => key === "ui.dump").length;
              const image = epoch === 1
                ? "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"
                : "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";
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
            ? backend.elfRows ?? backend.modules.map((module, index) => ({
              ...module,
              isMain: index === 0,
              ...evaluate({ format: "Mach-O", source: "memory", arch: "ARM64", fileType: index === 0 ? "EXECUTE" : "DYLIB", flags: 0x200000, imports: [{ name: "___stack_chk_fail" }], symbols: [], sections: [], commands: [] }),
            }))
            : key === "checksec.securityConfig"
            ? backend.runtimeUnavailable ? null : {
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
            ? backend.resources ?? { string: [{ name: "app_name", id: "0x1" }], empty: [] }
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
            ? backend.modules
            : key === "classdump.entriesForModule"
            ? Array.from({ length: 12000 }, (_, i) => {
              const name = `UIFixtureClass${String(i).padStart(5, "0")}`;
              return { name, displayName: name, swift: false };
            })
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
            : key === "classdump.entries"
            ? Array.from({ length: 2000 }, (_, i) => {
              const name = `FixtureClass${String(i).padStart(4, "0")}`;
              return { name, displayName: name, swift: false };
            })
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
            ? [{ handle: "0x1234", arch: backend.rnArch, className: "RCTInstance" }]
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
            : key === "classes.list"
            ? backend.javaClasses ?? []
            : key === "classes.inspect"
            ? { name: args[0], superClass: "java.lang.Object", interfaces: [], methods: [], ownMethods: [], fields: [], ...backend.javaDetail }
            : key === "classes.constants"
            ? backend.javaConstants ?? { staticConstants: [], innerClasses: [], annotations: [] }
            : key === "fs.roots"
            ? { home: "/home", bundle: "/app" }
            : key === "fs.ls"
            ? {
              cwd: args[0] === "!" ? "/app" : args[0] === "~" ? "/home" : args[0],
              writable: true,
              context: {
                path: backend.canonicalHome && String(args[0]).startsWith("/home")
                  ? backend.canonicalHome + String(args[0]).slice(5)
                  : args[0] === "!" ? "/app" : args[0] === "~" ? "/home" : args[0],
                permissions: { read: true, write: true, execute: true, mode: 0o755 },
              },
              list: [
                { name: ".cache", dir: true, size: 0, mtime: Date.now() },
                { name: ".secret", dir: false, size: 1, mtime: Date.now() },
                { name: "Fixture", dir: false, size: 4096, mtime: Date.now() },
                { name: "libfixture.so", dir: false, size: 8192, mtime: Date.now() },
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
            ? String(args[0]).endsWith(".nib") ? backend.nibBytes.length : 2 ** 31 + 3
            : key === "fs.plist"
            ? { xml: "<plist><dict/></plist>", value: {} }
            : [];
          ack(null, result);
        });
        if (backend.waits.ready) void backend.waits.ready.then(() => { if (socket.connected) socket.emit("ready", backend.processId); });
        else socket.emit("ready", backend.processId);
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
      await page.route("**/api/download/**", async (route) => {
        const path = new URL(route.request().url()).searchParams.get("path") ?? "";
        if (path.endsWith(".actionsdata")) return route.fulfill({ body: '{"actions":[{"name":"SearchIntent"}]}' });
        if (path.endsWith(".plist") || path.endsWith(".archive") || path.endsWith(".mom")) return route.fulfill({ body: backend.archiveXml, contentType: "application/xml" });
        return route.fallback();
      });
      await page.route("**/api/devices", (route) => route.fulfill({ json: [] }));
      await page.goto(`${base}/home`);
      await expect(page.getByRole("heading", { name: "Fixture" })).toBeVisible();

      await provide(backend);
    } finally {
      try {
        await page.close();
      } finally {
        await new Promise<void>((resolve) => {
          io.close(() => resolve());
          http.closeAllConnections();
        });
      }
    }
  }, { auto: true }],
});

export async function edit(page: Page, editor: Locator, value: string) {
  await editor.focus();
  await editor.press("ControlOrMeta+KeyA");
  await page.keyboard.insertText(value);
}

export async function text(editor: Locator, value: string) {
  await expect.poll(() =>
    editor.evaluate((element) =>
      element.closest(".monaco-editor")?.querySelector(".view-lines")
        ?.textContent?.replace(/\u00a0/g, " ")
    )
  ).toBe(value);
}

export async function tool(page: Page, name: string) {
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

export async function moduleAction(page: Page, action: string, name = "Fixture") {
  const panel = page.getByRole("complementary", {
    name: "Loaded Modules",
    exact: true,
  });
  await panel.getByRole("button", {
    name,
    exact: true,
  }).click();
  await page.getByRole("region", { name: `Module ${name}`, exact: true }).getByRole("button", { name: action, exact: true }).click();
}

export const tab = (page: Page, name: string) =>
  page.locator(".dv-tab").filter({
    has: page.locator(".dv-default-tab-content").getByText(name, {
      exact: true,
    }),
  });

export async function files(page: Page) {
  await tool(page, "Files");
  await page.getByRole("treeitem", { name: "~", exact: true }).click();
}
