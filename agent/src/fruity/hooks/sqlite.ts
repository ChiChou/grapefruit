import type { Target } from "@/common/hooks/targets.js";
import { target } from "./target.js";
import { BaseMessage, bt } from "@/common/hooks/context.js";

export function open() {
  const sqlite = Process.findModuleByName("libsqlite3.dylib");
  if (!sqlite) return [];

  const hooks: Target[] = [];

  const open = sqlite.findExportByName("sqlite3_open");
  if (open) {
    hooks.push(
      target("sqlite3_open", open, {
        onEnter(args) {
          const filename = args[0].readUtf8String() || "unknown";
          send({
            subject: "hook",
            category: "sql",
            symbol: "sqlite3_open",
            dir: "enter",
            line: `sqlite3_open("${filename}")`,
            backtrace: bt(this.context),
            extra: { filename },
          } satisfies BaseMessage);
        },
      }),
    );
  }

  const open16 = sqlite.findExportByName("sqlite3_open16");
  if (open16) {
    hooks.push(
      target("sqlite3_open16", open16, {
        onEnter(args) {
          const filename = args[0].readUtf16String() || "unknown";
          send({
            subject: "hook",
            category: "sql",
            symbol: "sqlite3_open16",
            dir: "enter",
            line: `sqlite3_open16("${filename}")`,
            backtrace: bt(this.context),
            extra: { filename },
          } satisfies BaseMessage);
        },
      }),
    );
  }

  const open_v2 = sqlite.findExportByName("sqlite3_open_v2");
  if (open_v2) {
    hooks.push(
      target("sqlite3_open_v2", open_v2, {
        onEnter(args) {
          const filename = args[0].readUtf8String() || "unknown";
          send({
            subject: "hook",
            category: "sql",
            symbol: "sqlite3_open_v2",
            dir: "enter",
            line: `sqlite3_open_v2("${filename}")`,
            backtrace: bt(this.context),
            extra: { filename },
          } satisfies BaseMessage);
        },
      }),
    );
  }

  return hooks;
}

export function exec() {
  const sqlite = Process.findModuleByName("libsqlite3.dylib");
  if (!sqlite) return [];

  const exec = sqlite.findExportByName("sqlite3_exec");
  if (exec) {
    return [
      target("sqlite3_exec", exec, {
        onEnter(args) {
          const sql = args[1].readUtf8String() || "unknown";
          send({
            subject: "hook",
            category: "sql",
            symbol: "sqlite3_exec",
            dir: "enter",
            line: `sqlite3_exec: ${sql}`,
            backtrace: bt(this.context),
            extra: { sql },
          } satisfies BaseMessage);
        },
      }),
    ];
  }

  return [];
}

export function prepare() {
  const sqlite = Process.findModuleByName("libsqlite3.dylib");
  if (!sqlite) return [];

  const hooks: Target[] = [];

  const prepare = sqlite.findExportByName("sqlite3_prepare");
  if (prepare) {
    hooks.push(
      target("sqlite3_prepare", prepare, {
        onEnter(args) {
          const sql = args[1].readUtf8String() || "unknown";
          send({
            subject: "hook",
            category: "sql",
            symbol: "sqlite3_prepare",
            dir: "enter",
            line: `sqlite3_prepare: ${sql}`,
            backtrace: bt(this.context),
            extra: { sql },
          } satisfies BaseMessage);
        },
      }),
    );
  }

  const prepare_v2 = sqlite.findExportByName("sqlite3_prepare_v2");
  if (prepare_v2) {
    hooks.push(
      target("sqlite3_prepare_v2", prepare_v2, {
        onEnter(args) {
          const sql = args[1].readUtf8String() || "unknown";
          send({
            subject: "hook",
            category: "sql",
            symbol: "sqlite3_prepare_v2",
            dir: "enter",
            line: `sqlite3_prepare_v2: ${sql}`,
            backtrace: bt(this.context),
            extra: { sql },
          } satisfies BaseMessage);
        },
      }),
    );
  }

  const prepare_v3 = sqlite.findExportByName("sqlite3_prepare_v3");
  if (prepare_v3) {
    hooks.push(
      target("sqlite3_prepare_v3", prepare_v3, {
        onEnter(args) {
          const sql = args[1].readUtf8String() || "unknown";
          send({
            subject: "hook",
            category: "sql",
            symbol: "sqlite3_prepare_v3",
            dir: "enter",
            line: `sqlite3_prepare_v3: ${sql}`,
            backtrace: bt(this.context),
            extra: { sql },
          } satisfies BaseMessage);
        },
      }),
    );
  }

  return hooks;
}

type SQLiteValue = string | number | null;

export function bind() {
  const sqlite = Process.findModuleByName("libsqlite3.dylib");
  if (!sqlite) return [];

  const hooks: Target[] = [];
  const sqlAddress = sqlite.findExportByName("sqlite3_sql");
  if (!sqlAddress) return [];
  const sqlite3_sql = new NativeFunction(
    sqlAddress,
    "pointer",
    ["pointer"],
  );

  const valueGetters: Record<string, (args: NativePointer[]) => SQLiteValue> = {
    int: (args) => args[2].toInt32(),
    int64: (args) => args[2].toString(),
    double: (args) => args[2] as unknown as number,
    text: (args) => args[2].readUtf8String(),
    text64: (args) => args[2].readUtf8String(),
    text16: (args) => args[2].readUtf16String(),
    blob: (args) => `[Blob size=${args[3].toInt32()}]`,
    blob64: (args) => `[Blob size=${args[3].toString()}]`,
    null: () => "NULL",
    zeroblob: (args) => `[Zeroblob size=${args[2].toInt32()}]`,
    zeroblob64: (args) => `[Zeroblob size=${args[2].toString()}]`,
    value: () => "[sqlite3_value]",
    pointer: () => "[pointer]",
  };

  for (const [type, getter] of Object.entries(valueGetters)) {
    const funcName = `sqlite3_bind_${type}`;
    const func = sqlite.findExportByName(funcName);
    if (!func) continue;

    hooks.push(
      target(funcName, func, {
        onEnter(args) {
          this.stmtPtr = args[0];
          this.bindIndex = args[1].toInt32();
          this.type = type;

          try {
            this.value = getter(args);
          } catch (e) {
            this.value = "[Error reading value]";
          }
        },
        onLeave(retval) {
          let sql = "";
          if (!this.stmtPtr.isNull()) {
            const sqlPtr = sqlite3_sql(this.stmtPtr) as NativePointer;
            if (!sqlPtr.isNull()) {
              sql = sqlPtr.readUtf8String() || "";
            }
          }

          const result = retval.toInt32();
          const valueStr = typeof this.value === "string" && !this.value.startsWith("[")
            ? `"${this.value}"`
            : String(this.value);

          send({
            subject: "hook",
            category: "sql",
            symbol: funcName,
            dir: "leave",
            line: `bind_${this.type}(?${this.bindIndex}, ${valueStr})${result !== 0 ? ` = ${result}` : ""}`,
            backtrace: bt(this.context),
            extra: { sql, bindIndex: this.bindIndex, bindValue: this.value },
          } satisfies BaseMessage);
        },
      }),
    );
  }

  return hooks;
}
