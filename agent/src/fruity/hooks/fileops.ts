import type { Target } from "@/common/hooks/targets.js";
import { target } from "./target.js";
import { bt } from "@/common/hooks/context.js";

// Open flags
const O_RDONLY = 0x0000;
const O_WRONLY = 0x0001;
const O_RDWR = 0x0002;
const O_CREAT = 0x0200;
const O_TRUNC = 0x0400;
const O_EXCL = 0x0800;
const O_APPEND = 0x0008;

function formatOpenFlags(flags: number): string {
  const parts: string[] = [];

  const accessMode = flags & 0x3;
  if (accessMode === O_RDONLY) parts.push("O_RDONLY");
  else if (accessMode === O_WRONLY) parts.push("O_WRONLY");
  else if (accessMode === O_RDWR) parts.push("O_RDWR");

  if (flags & O_CREAT) parts.push("O_CREAT");
  if (flags & O_TRUNC) parts.push("O_TRUNC");
  if (flags & O_EXCL) parts.push("O_EXCL");
  if (flags & O_APPEND) parts.push("O_APPEND");

  return parts.length > 0 ? parts.join("|") : `0x${flags.toString(16)}`;
}

function q(s: string | null | undefined): string {
  return s ? `"${s}"` : "NULL";
}

/**
 * Monitor file system operations (open, create, delete, stat, access, rename, link)
 * Excludes write and fcntl as they are too verbose
 */
export function monitor() {
  const hooks: Target[] = [];
  const kernel = Process.findModuleByName("libsystem_kernel.dylib");
  if (!kernel) return [];

  // Hook open
  const openPtr = kernel.findExportByName("open");
  if (openPtr) {
    hooks.push(
      target("open", openPtr, {
        onEnter(args) {
          this.path = args[0].readUtf8String();
          this.flags = args[1].toInt32();
        },
        onLeave(retval) {
          const fd = retval.toInt32();
          const isCreate = (this.flags & O_CREAT) !== 0;
          const flagsStr = formatOpenFlags(this.flags);

          send({
            subject: "hook",
            category: "fileops",
            symbol: "open",
            dir: "leave",
            line: `open(${q(this.path)}, ${flagsStr}) = ${fd}`,
            backtrace: bt(this.context),
            extra: { op: isCreate ? "create" : "open", path: this.path, flags: flagsStr, result: fd },
          });
        },
      }),
    );
  }

  // Hook openat
  const openatPtr = kernel.findExportByName("openat");
  if (openatPtr) {
    hooks.push(
      target("openat", openatPtr, {
        onEnter(args) {
          this.path = args[1].readUtf8String();
          this.flags = args[2].toInt32();
        },
        onLeave(retval) {
          const fd = retval.toInt32();
          const isCreate = (this.flags & O_CREAT) !== 0;
          const flagsStr = formatOpenFlags(this.flags);

          send({
            subject: "hook",
            category: "fileops",
            symbol: "openat",
            dir: "leave",
            line: `openat(AT_FDCWD, ${q(this.path)}, ${flagsStr}) = ${fd}`,
            backtrace: bt(this.context),
            extra: { op: isCreate ? "create" : "open", path: this.path, flags: flagsStr, result: fd },
          });
        },
      }),
    );
  }

  // Hook unlink (delete file)
  const unlinkPtr = kernel.findExportByName("unlink");
  if (unlinkPtr) {
    hooks.push(
      target("unlink", unlinkPtr, {
        onEnter(args) {
          this.path = args[0].readUtf8String();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "unlink",
            dir: "leave",
            line: `unlink(${q(this.path)}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "delete", path: this.path, result },
          });
        },
      }),
    );
  }

  // Hook unlinkat
  const unlinkatPtr = kernel.findExportByName("unlinkat");
  if (unlinkatPtr) {
    hooks.push(
      target("unlinkat", unlinkatPtr, {
        onEnter(args) {
          this.path = args[1].readUtf8String();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "unlinkat",
            dir: "leave",
            line: `unlinkat(AT_FDCWD, ${q(this.path)}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "delete", path: this.path, result },
          });
        },
      }),
    );
  }

  // Hook rmdir
  const rmdirPtr = kernel.findExportByName("rmdir");
  if (rmdirPtr) {
    hooks.push(
      target("rmdir", rmdirPtr, {
        onEnter(args) {
          this.path = args[0].readUtf8String();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "rmdir",
            dir: "leave",
            line: `rmdir(${q(this.path)}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "delete", path: this.path, result },
          });
        },
      }),
    );
  }

  // Hook stat
  const statPtr = kernel.findExportByName("stat");
  if (statPtr) {
    hooks.push(
      target("stat", statPtr, {
        onEnter(args) {
          this.path = args[0].readUtf8String();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "stat",
            dir: "leave",
            line: `stat(${q(this.path)}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "stat", path: this.path, result },
          });
        },
      }),
    );
  }

  // Hook stat64
  const stat64Ptr = kernel.findExportByName("stat64");
  if (stat64Ptr) {
    hooks.push(
      target("stat64", stat64Ptr, {
        onEnter(args) {
          this.path = args[0].readUtf8String();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "stat64",
            dir: "leave",
            line: `stat64(${q(this.path)}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "stat", path: this.path, result },
          });
        },
      }),
    );
  }

  // Hook lstat
  const lstatPtr = kernel.findExportByName("lstat");
  if (lstatPtr) {
    hooks.push(
      target("lstat", lstatPtr, {
        onEnter(args) {
          this.path = args[0].readUtf8String();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "lstat",
            dir: "leave",
            line: `lstat(${q(this.path)}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "stat", path: this.path, result },
          });
        },
      }),
    );
  }

  // Hook lstat64
  const lstat64Ptr = kernel.findExportByName("lstat64");
  if (lstat64Ptr) {
    hooks.push(
      target("lstat64", lstat64Ptr, {
        onEnter(args) {
          this.path = args[0].readUtf8String();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "lstat64",
            dir: "leave",
            line: `lstat64(${q(this.path)}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "stat", path: this.path, result },
          });
        },
      }),
    );
  }

  // Hook access
  const accessPtr = kernel.findExportByName("access");
  if (accessPtr) {
    hooks.push(
      target("access", accessPtr, {
        onEnter(args) {
          this.path = args[0].readUtf8String();
          this.mode = args[1].toInt32();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "access",
            dir: "leave",
            line: `access(${q(this.path)}, ${this.mode}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "access", path: this.path, mode: this.mode, result },
          });
        },
      }),
    );
  }

  // Hook faccessat
  const faccessatPtr = kernel.findExportByName("faccessat");
  if (faccessatPtr) {
    hooks.push(
      target("faccessat", faccessatPtr, {
        onEnter(args) {
          this.path = args[1].readUtf8String();
          this.mode = args[2].toInt32();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "faccessat",
            dir: "leave",
            line: `faccessat(AT_FDCWD, ${q(this.path)}, ${this.mode}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "access", path: this.path, mode: this.mode, result },
          });
        },
      }),
    );
  }

  // Hook rename
  const renamePtr = kernel.findExportByName("rename");
  if (renamePtr) {
    hooks.push(
      target("rename", renamePtr, {
        onEnter(args) {
          this.oldPath = args[0].readUtf8String();
          this.newPath = args[1].readUtf8String();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "rename",
            dir: "leave",
            line: `rename(${q(this.oldPath)}, ${q(this.newPath)}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "rename", path: this.oldPath, path2: this.newPath, result },
          });
        },
      }),
    );
  }

  // Hook renameat
  const renameatPtr = kernel.findExportByName("renameat");
  if (renameatPtr) {
    hooks.push(
      target("renameat", renameatPtr, {
        onEnter(args) {
          this.oldPath = args[1].readUtf8String();
          this.newPath = args[3].readUtf8String();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "renameat",
            dir: "leave",
            line: `renameat(AT_FDCWD, ${q(this.oldPath)}, AT_FDCWD, ${q(this.newPath)}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "rename", path: this.oldPath, path2: this.newPath, result },
          });
        },
      }),
    );
  }

  // Hook mkdir
  const mkdirPtr = kernel.findExportByName("mkdir");
  if (mkdirPtr) {
    hooks.push(
      target("mkdir", mkdirPtr, {
        onEnter(args) {
          this.path = args[0].readUtf8String();
          this.mode = args[1].toInt32();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "mkdir",
            dir: "leave",
            line: `mkdir(${q(this.path)}, 0${this.mode.toString(8)}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "create", path: this.path, mode: this.mode, result },
          });
        },
      }),
    );
  }

  // Hook mkdirat
  const mkdiratPtr = kernel.findExportByName("mkdirat");
  if (mkdiratPtr) {
    hooks.push(
      target("mkdirat", mkdiratPtr, {
        onEnter(args) {
          this.path = args[1].readUtf8String();
          this.mode = args[2].toInt32();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "mkdirat",
            dir: "leave",
            line: `mkdirat(AT_FDCWD, ${q(this.path)}, 0${this.mode.toString(8)}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "create", path: this.path, mode: this.mode, result },
          });
        },
      }),
    );
  }

  // Hook link
  const linkPtr = kernel.findExportByName("link");
  if (linkPtr) {
    hooks.push(
      target("link", linkPtr, {
        onEnter(args) {
          this.oldPath = args[0].readUtf8String();
          this.newPath = args[1].readUtf8String();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "link",
            dir: "leave",
            line: `link(${q(this.oldPath)}, ${q(this.newPath)}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "link", path: this.oldPath, path2: this.newPath, result },
          });
        },
      }),
    );
  }

  // Hook symlink
  const symlinkPtr = kernel.findExportByName("symlink");
  if (symlinkPtr) {
    hooks.push(
      target("symlink", symlinkPtr, {
        onEnter(args) {
          this.oldPath = args[0].readUtf8String();
          this.newPath = args[1].readUtf8String();
        },
        onLeave(retval) {
          const result = retval.toInt32();
          send({
            subject: "hook",
            category: "fileops",
            symbol: "symlink",
            dir: "leave",
            line: `symlink(${q(this.oldPath)}, ${q(this.newPath)}) = ${result}`,
            backtrace: bt(this.context),
            extra: { op: "link", path: this.oldPath, path2: this.newPath, result },
          });
        },
      }),
    );
  }

  return hooks;
}
