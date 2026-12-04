# Credits & Open Source Attribution

Grapefruit is an open-source project built upon a foundation of original instrumentation and community-driven research. While we developed some original probes and agents, several modules are architected using logic and methodologies derived from the broader developer ecosystem. We'd like to acknowledge the following projects for their foundational contributions to the field.

## Android

* **[jnitrace-engine](https://github.com/chame1eon/jnitrace-engine)** (MIT License)
Our JNI call tracing logic (`agent/src/droid/hooks/jni.ts`) is ported directly from this engine.
* **[checksec.sh](https://github.com/slimm609/checksec)** (BSD License)
The ELF security checks for RELRO, NX, PIE, and Stack Canaries in the checksec module follow this project's approach.

---

## iOS

* **[passionfruit](https://github.com/chaitin/passionfruit)** (MIT License)
The predecessor of this project.
* **[FLEX](https://github.com/FLEXTool/FLEX)** / **[PonyDebugger](https://github.com/square/PonyDebugger)** (Apache 2.0 License)
The methodology for `NSURLSession` traffic logging is inspired by PonyDebugger / FLEX.
* **[@miticollo's gist](https://gist.github.com/miticollo/aa27be66fd6c12fddd9079fa4f1967bf)**
`lsof` implementation (`agent/src/fruity/modules/lsof.ts`) is derived from this gist.
* **[kibty.town blog](https://kibty.town/blog/arc/)**
Firebase and Firestore hooking implementation is derived from this blog post.

## General

* **[radare2](https://github.com/radareorg/radare2)** (LGPLv3 License)
The WASM build of radare2 is retained for DEX analysis (`gui/src/lib/r2/`).
* **[Exarmo](https://github.com/Vector35/exarmo)** (Apache-2.0 License)
ARM64 decoding for the Rust live disassembler, control-flow graph, and register-traced xrefs.
* **[object](https://github.com/gimli-rs/object)** (MIT or Apache-2.0 License)
In-memory executable file parsing in the Rust analysis engine.
* **[Kuna](https://github.com/noelo-Lab/kuna)** (Apache-2.0 License)
Native decompilation runs in a browser WASI worker, with processor specifications restricted to x86, x64, ARM, Thumb, ARM64, and ARM64e.
* **[DDC](https://github.com/ejfkdev/ddc)** (MIT License)
DEX class decompilation to Java runs in a browser WASI worker.
* **[LIEF](https://github.com/lief-project/LIEF)** (Apache-2.0 License)
Standard LIEF parses ELF and Mach-O metadata in a browser WASI worker; LIEF Extended is not used.
* **[hermes-decomp](https://github.com/SymbioticSec/hermes-decomp)** (MIT License)
Hermes bytecode parsing, disassembly, JavaScript decompilation, and Metro module recovery run in browser WASM.
* **[dae](https://github.com/ejfkdev/dae)** (MIT License)
Flutter AOT snapshot parsing recovers classes, libraries, functions, fields, and object-pool context in browser WASM.
* **[r2hermes](https://github.com/radareorg/r2hermes)** (BSD-3-Clause License)
Historical source of the generated Hermes syntax table; no runtime plugin is used.
* **[r2flutter](https://github.com/radareorg/r2flutter)** (MIT License)
Retained only as a source of Flutter binary regression fixtures; no runtime plugin is used.
* **[frida-tools](https://github.com/frida/frida-tools)** (wxWindows Library Licence v3.1)
The Java, Objective-C, and Swift bridge scripts bundled in the agent build are extracted from frida-tools.

---

## Disclaimer

Grapefruit is an independent project and is not affiliated with, endorsed by, or sponsored by any of the projects or individuals listed above.

All modules, whether original or derived, are provided "as-is" without warranty of any kind. The original authors of the referenced projects are not responsible for any issues, bugs, or security vulnerabilities that may arise within Grapefruit.

All trademarks, service marks, and logos are the property of their respective owners. Their inclusion here is for attribution purposes only and does not imply any official association.
