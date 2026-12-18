# Browser workspaces

Start the server with `igf serve`. Targets and Files share the same application
frame. The target toolbar keeps Apps and Processes beside search; switching them
preserves the device navigation and each view's search query.

## Live targets

An app or process has its own session workspace. Home shows process metadata,
visible Info.plist or manifest insights, and grouped inspection tools. React
Native, Flutter, and IL2CPP tools appear when their runtime is detected, including
runtimes loaded after attachment.

The workbench has three columns: an activity rail with direct feature icons, a resizable
tool panel, and one shared dockable document stage. Modules, Classes,
URL Schemes, Extensions, and the file tree stay in the tool panel. Opening an item
creates or focuses a document without replacing other open documents. Files,
memory, disassembly, class details, and capture tools use the same stage. Every rail entry has a large icon with a hover/focus tooltip and selects the middle panel.
Document-only features, including Home, are collected in the Inspect panel;
selecting an inspector there opens its document in the shared stage. The rail scrolls on shorter screens and supports
arrow keys and Home/End navigation.

Drag document tabs to split or rearrange groups. The status bar has split,
maximize/restore, sidebar, and output controls. Tool filters and open document
state survive switching tools. Refresh explicitly reloads data. Legacy
view URLs open the corresponding tool or document, then return to the session URL.
Changing targets ends the old session. Document tabs, split groups, selected tool,
panel sizes, and panel visibility persist per device and app bundle across reloads.
Tabs bound to a process address retain their position after a restart but require
reopening the address from the new process before reading it.

**Targets** in the session header opens a device and Apps/Processes picker. Browsing
or dismissing it leaves the session attached. Choosing a different target switches
the session. Clicking the Grapefruit logo returns home and detaches. Standalone
Files navigation is available outside the live session.

The Files icon opens the file tree. Selecting a folder opens the pinned
**Browser** document; previews open beside other inspection documents. Home and
Browser cannot be closed with their tabs, middle-click, or the close-tab shortcut.
Home centers its summary when space permits, showing the app label, version,
build, and available languages. App Home and Bundle (Android package directory)
links open in Browser. The inaccessible iOS bundle container is not listed.

URL Schemes opens a separate Monaco document for each scheme. URL mode completes
registered protocols. JavaScript mode receives the draft as `url` and must return
a string; `btoa`, `encodeURIComponent`, and other JavaScript helpers can build a
payload. Generate previews the result; Send dispatches it to the target. Generation
runs in a worker with a two-second timeout, and drafts and request history remain
with their document.

Location and Hooks are session controls in the header. Location accepts
coordinates, place search, map clicks, and marker dragging. Hooks manages built-in
pins and user hooks. Thread inspection, Stalker capture, and trace analysis have
been removed from the product and agent.

Keyboard navigation supports arrows, Home/End, Page Up/Down, Enter to open, and
Space to select table rows. Trees use Left/Right to collapse/expand. Use Ctrl/⌘ F or
`/` for search, F5 for the current view's refresh, Ctrl/⌘ K for commands, Ctrl/⌘ B for
the tool panel, and Ctrl/⌘ J for output. Ctrl/⌘ Alt H opens Hooks, Ctrl/⌘ Alt L opens
Location, and Ctrl/⌘ Alt W closes the active document. Ctrl/⌘ Alt Page Up/Down switches tabs in its group. `?` opens the shortcut reference.

Device Info is a status-bar popover. Viewports below 768 pixels show a desktop/tablet
message while retaining the mounted session.

## Runtime inspectors

React Native lists legacy and bridgeless instances. Selecting one shows its bundle
URL, loaded JavaScript engine libraries, and native modules with their initialization
state. Search modules, inspect native method signatures, or open the implementation
in Classes. Android shows `@ReactMethod` methods; iOS shows Objective-C instance
methods. The existing JavaScript console and captured bundles remain available.
Inspection does not initialize lazy modules. Android bridgeless inventory includes
instantiated Java modules; C++-only modules are not included.

Flutter has Engines, Channels, and Traffic views. Engines shows isolate IDs,
execution state, views, plugin registrations, and loaded Flutter libraries.
Channels lists live method, basic-message, and event channel objects with their
codec and messenger. Selecting a channel opens its traffic filter. Start/Stop
capture is shared with the global Hooks control. Inventories are snapshots of live
native objects, not a complete registry of Dart handlers or Dart heap objects.

Both inspectors support explicit refresh and JSON export, retain their selection
while switching documents, and report unavailable runtime metadata. Runtime internals
vary by framework version and obfuscation; unavailable fields are not proof that
a module, plugin, or channel does not exist.

## IL2CPP inspection

The class workspace includes Static values and Instances alongside metadata and
C# declarations. Static values reads primitive values and strings (up to 4,096
characters), displays reference addresses without invoking managed `ToString`,
and reports field-specific errors. Thread-static fields require a script on the
owning thread. Selecting this view reads values; it does not write fields.

Instances uses an explicit **Capture heap** action. It includes derived classes,
reports the total matches, and shows at most 128 addresses (RPC limit 512). The
snapshot is released in a `finally` block. Addresses describe the capture instant;
objects are not retained and addresses must not be reused as durable identities.
Capturing scans the managed heap and can pause a large target. Both views support
filtering, refresh, and JSON export. Method RVAs open native disassembly at the
resolved address; uncompiled methods have no navigation target.

The Unity harness from main is available as `npm run test:unity`. After building
the agent, use `npm run test:unity -- --device SIMULATOR_UDID --inspect` to add
Frida checks for runtime info, repeated RPC calls, assemblies, game classes,
method addresses and static strings. It retains logs and JSON reports under
`.cache/decantra/run-*`. This command targets an Apple Silicon iOS Simulator.

For a connected Android device with adb and a matching Frida server, run
`npm run test:unity:android -- --device ADB_SERIAL`. It downloads and verifies a
pinned Decantra APK, installs it, checks IL2CPP metadata, and verifies process
survival after detaching. Reports are retained under `.cache/decantra/android/run-*`.
The fixture uses Unity 6000.3.5f2; when automatic detection fails, the harness
exercises the same version override available in the IL2CPP panel.

Heap experiments are opt-in: append `--snapshots 20` (maximum 20 per run). Each
capture records elapsed RPC time, managed heap statistics and Android process
memory, then checks PID survival. Native snapshots are freed before returning
results. The result limit bounds serialized matches, not the native snapshot
allocation. The bridge exposes tracked objects; this is not a complete managed
heap census. Metadata-only runs remain the default.

On 2026-11-26, Pixel 4a / Decantra 1.5.3 passed 45 captures across three runs,
with 51 assemblies and 157 classes in the sampled game assembly. The final
20-capture run took 95–136 ms per capture and retained the process throughout.
PSS rose from about 259 MiB after capture 1 to 275 MiB after capture 20, including
a large initial instrumentation allocation. Continued smaller growth remains
unexplained; this is not a stability qualification for larger heaps or iOS.
New snapshot UI controls remain experimental and are not included in this change.

## Saved files

Files opens native binaries, DEX, Hermes bytecode, Flutter AOT snapshots, and ZIP/APK
containers in one workspace. Functions, strings, types, references, bytes, and
imports/exports/sections are available where the format supports them. Function
views offer disassembly, offline decompilation, and graphs according to the engine.
The format menu allows a manual override.

Upload or drop files into Files. From session files, modules, APK members, or
Hermes captures, choose **Open for analysis** to embed the saved snapshot in the
session, or **Open in new window** to inspect it separately.

Snapshots are stored in this browser's IndexedDB, including their source target,
path, and fetch time. Analysis remains available after the target disconnects.
Archive members open as snapshots with a link to their parent container. Download
exports the original bytes, while function export saves the displayed code.

Uploaded ARM64/ARM64e executables build cross-references in a background WASM
worker without delaying the initial code view. The scanner walks executable
sections, records calls, branches and mapped data addresses, and propagates
register constants through local basic blocks. Conflicting predecessor values,
unknown writes and caller-clobbered registers invalidate constants. Separated
ADRP/ADD/LDR sequences are supported; indirect targets requiring runtime memory,
dynamic rebasing or authenticated pointer values can remain unresolved.

Indexes use a versioned SHA-256 content key in the browser's `igf-xrefs` IndexedDB.
Each sorted reference occupies 20 bytes (64-bit target and source plus kind),
with an 8-byte header. The cache keeps at most 16 indexes and 128 MiB; storage
failure leaves the current in-memory results usable. Byte changes produce a new
key. Closing the workspace cancels an unfinished scan; partial indexes are not
saved. This scan applies to saved binaries, not attached live processes.

Native Disassembly and Hex are pinned views sharing a file position. Inactive
views suspend their effects and defer reads until shown. Memory Map sections and
segments open Hex at their file offset; regions without file-backed bytes cannot
be opened. Sidebar entries without implemented content do not open JSON tabs.

Navigation history, selected views, and bookmarks survive reloads and synchronize
between windows. Files saved by the former standalone tools are imported without
deleting their original stores. Clearing browser site data removes these local
snapshots; download files you need to retain elsewhere.

## Hex inspection

File, saved-snapshot, and memory hex views use the row-based renderer adapted from
the `scroll` prototype. The renderer reads only visible rows and selected bytes. The
remote file cache fetches 64 KiB pages and handles selections crossing page
boundaries. The row scrollbar can reach the end of multi-gigabyte sources without
a giant DOM or relying on browser pixel-height limits.

Remote pages use HTTP `Range` on `/api/download/:device/:pid?path=...`. Single closed,
open-ended, and suffix byte ranges return `206` with `Content-Range`; unsatisfiable
ranges return `416`. HEAD returns file metadata without reading the body. Multipart
ranges and unvalidated `If-Range` requests fall back to the full representation.
The agent uses upstream `frida-fs` 8.1.2 read streams with inclusive start/end bounds
and 256 KiB chunks. HTTP backpressure is awaited and cancellation closes the agent
stream and transport session. The hex viewer rejects full-file or mismatched range
responses instead of buffering them. Files changing during inspection require a
fresh view; these reads do not provide a frozen file snapshot.

Click, drag, Shift-click, or Shift+arrows to select bytes. Home/End move within a row;
Ctrl/⌘ Home/End reach the beginning/end of the source. Page Up/Down move by a viewport.
Rows support 8, 16, 32, or 64 bytes without losing the current offset or selection.
The offset field accepts decimal and `0x` hexadecimal addresses. The inspector
provides LE/BE integer, float, text, and binary interpretations; insufficient bytes
are shown as unavailable. The Copy button and Ctrl/⌘ C copy hex selections up to 1 MiB. Text previews
are limited to 64 bytes and numeric interpretations to 8 bytes.

## Mobile analysis engines

The bundled native CPU families are x86/x64, ARM/Thumb, and ARM64/ARM64e for
iOS and Android devices, emulators, and simulators. Kuna packages only the
little-endian SLEIGH languages for these families, with mobile compiler ABIs.
Its generic decompiler is shared across architectures; processor tables are
selected by `scripts/build-kuna.ts`.

DEX uses DDC for its initial class/method catalog, on-demand Dalvik decoding,
control-flow graphs, references and Java decompilation. Instruction decoding is
deferred until a method is visible; reference indexing is deferred until requested.
Native pseudo-C comes from Kuna, Hermes uses hermes-decomp, LIEF supplies native
container metadata, and dae supplies Flutter snapshot context, all in browser WASM.

## Verification

After the normal setup and with the server running on port 31337:

```sh
cd gui
npm run test:files
node --test tests/hex.test.ts
npm run test:workspaces
```

The browser suite uses installed Google Chrome and starts a Vite server on port
5174 when needed. It exercises the shared frame, target switching, Home, runtime gating, plist
collections, native/DEX/Hermes engines, saved state, and session-to-file transfers.
Set `FLUTTER_FIXTURE` to a Dart AOT sample to include the Flutter engine check.

Runtime inspection after launch passed on the same iPhone: 38 React Native modules
and a Flutter engine with 18 live channels. HTTP range checks passed on a temporary
sparse file above 2 GiB, including suffix reads and a streamed 4 MiB range. The
explicit `frida-fs` import is used for read streams; bundled filesystem metadata
helpers remain in use to preserve compatibility with this older device runtime.
Android inspectors have build and source compatibility checks but have not yet
been validated against a connected Android device.
Loading the full agent during React Native fixture startup still terminates that
fixture; this also reproduces with the existing main-repository agent. Attaching
after launch works. The new inspection checks do not establish startup-hook
compatibility on that device.

The initial IL2CPP validation run passed agent compilation, frontend lint/build,
unit checks for snapshot cleanup and serialization, and the browser inspection
workflow. Live Decantra validation remains incomplete: CoreSimulator timed out
installing on the existing device and booting the isolated test device. These
checks must be rerun with `test:unity -- --device UDID --inspect` before claiming
Unity runtime compatibility for the new inspection APIs.

## Byte editing

Saved-file Bytes views, writable target files, KeyChain password data, and top-level
UserDefaults NSData values support fixed-length hex replacements. Select bytes,
choose Edit, enter hexadecimal pairs, and Replace selection to stage a draft.
Commit writes the draft; Discard restores the view. Ctrl/⌘ S commits an active editor.
Modified bytes are underlined. Closing a dirty document is blocked until the draft
is committed or discarded, and page reload prompts before losing edits.

Replacements are limited to 64 KiB at a time and drafts to 1 MiB. Commits compare
original bytes and sizes before writing; conflicts and failed writes keep the draft.
Target files use bounded patches without downloading or rewriting the whole file.
If a target-file write fails partway, the agent attempts to restore the original
bytes and reports rollback failures. A running target can still race a write;
these operations do not lock out the app. Saved-file edits affect the browser's
stored snapshot, not the original uploaded file or captured evidence. KeyChain
certificates and keys, live memory, captures, and analysis-engine views remain read-only.

App languages come from [NSBundle localizations](https://developer.apple.com/documentation/foundation/bundle/localizations)
and Android's [non-system asset locales](https://android.googlesource.com/platform/frameworks/base/+/309ebd6/core/java/android/content/res/AssetManager.java).
Unavailable metadata is omitted rather than inferred from the device's language list.

## Interactive data views

| View | Open from | Interaction |
| --- | --- | --- |
| Core Data model | Files: open a `.mom` inside a `.momd` directory, then **Model** | Select entities, inspect attributes, cardinality, inverses and delete rules; open their original archive objects. |
| Android component map | Inspect: **Component Map** | Follow components, permissions, aliases and intent filters; open classes or prepare an explicit intent. |
| iOS UI events | **Inspect UI**: select a view, then **Event handlers** | Follow event registrations to selector classes and implementations; explicitly install a method hook. |
| Android UI events | Inspect: **UI Events** | Explore attached activity views, inspect registered listeners, open their classes or generate a hook in Scratch Pad. |
| SQLite workbench | Files: **Open with / SQLite Editor** | Browse data, structure, foreign-key relationships and SQL results in one document. |
| Flutter sequence | Flutter: open **Traffic** from an engine/channel panel | Switch between Sequence and Table, inspect payloads, follow confirmed request/reply pairs. |
| React Native sequence | React Native: an instance's **Bridge traffic** action | Record legacy bridge messages, read the capture, inspect payloads and open recognized native modules. |

Core Data graphs interpret the decoded archive without loading it into the target's
object unarchiver. Unknown archive fields remain accessible in the Archive view.
Android entry points show package-manager export/permission information when
available. Dispatching an intent runs as the attached app; it does not establish
whether an external caller has access.

UI event inspection reports registrations, not a complete control-flow graph.
UIAction block implementations, SwiftUI dispatch and gesture target/action details
are not exposed by the public UIKit API used here. Android inspection follows
attached activity roots without heap enumeration and is bounded to 1,500 views,
64 levels and a 200 ms collection budget. It reports partial results and reflection
errors. Compose and dialog event paths are outside this first Android implementation.

### SQLite workbench

The schema/data/SQL separation takes reference from
[DBeaver's Data Editor](https://dbeaver.com/docs/dbeaver/Data-Editor/),
[its relationship diagrams](https://dbeaver.com/docs/dbeaver/ER-Diagrams/), and
[DB Browser for SQLite](https://sqlitebrowser.org/).

Data pages contain up to 100 rows, with column sorting, a column-specific substring
filter and saved column widths. Structure includes columns, primary keys, defaults,
indexes, foreign keys and the original definition. Relationships opens a selectable
graph of declared foreign keys. SQL uses Monaco, supports running a selection with
Ctrl/Command+Enter, and keeps the editor and 20 recent statements per device, target
and database. Each execution runs one prepared statement on its own connection;
transactions spanning separate executions are not retained. CSV exports the loaded
rows, not the entire database.

Select a cell to inspect its type and value. Edit and **Stage cell** prepare a draft;
**Commit changes** applies all staged rows in a transaction, while **Revert** drops
the draft. Row updates compare original values and reject conflicts. Foreign-key
checks are enabled for these commits. Editing requires an ordinary table with a
non-null primary key and a complete row; views, generated columns and arbitrary SQL
results are read-only. SQL itself may execute writes when explicitly run.

Table browsing preserves signed 64-bit integers as decimal strings. BLOBs retain
hexadecimal data instead of being replaced by decorative preview text. Large values
are marked as partial and cannot be committed. Query results are bounded to 500 rows
by default; unsafe integers returned by Frida's general SQL API are marked as
precision-unavailable rather than offered for editing. Result limits bound transfer
and rendering, not the execution time of an arbitrary SQL statement.

### Bridge capture

Flutter method calls receive capture IDs at interception. Replies are paired only
when IDs, channels, methods and directions agree; repeated or ambiguous callbacks
remain unpaired. Old history without IDs stays usable. Sequence rendering is
virtualized, and keyboard navigation moves through messages. Capture remains an
explicit Start/Stop action in Traffic and the active-hooks controls.

React Native capture observes the legacy MessageQueue and preserves a previous spy.
It runs for at most 60 seconds, keeps at most 1,000 messages / approximately 1 MB of
serialized records, and bounds payload depth and size. **Read capture** retrieves a
snapshot; the UI does not continuously execute inspection scripts in the target.
Stop restores the previous observer without overwriting a replacement installed by
the app. Export saves the captured records. Legacy bridge observations do not imply
request/reply pairing; bridgeless/JSI capture is explicitly unavailable.

Validation includes frontend builds, agent builds, production SQLite statements
executed against host SQLite, callback-forwarding tests, and browser workflows at
2560 px and 1024 px widths. The Core Data model and UIKit registrations were also
checked against Books on the connected iPhone. New SQLite writes, Android runtime
inspection, and bridge capture still require live-device validation. Unity work is
deferred; these additions do not collect heap or memory-content snapshots.

### Runtime structure visualizers

| View | Open from | Interaction |
| --- | --- | --- |
| Class tree / hierarchy | iOS Classes: **Class tree**; Android Classes: **Class hierarchy** | Objective-C captures the runtime class forest and expands subclasses in a virtualized tree. Keyword filtering keeps matches and their ancestor paths. Open a class for its details. Android classes retain loader identity. |
| Binary layout | A module's actions: **Binary layout** | Inspect a zoomable vertical stack of segments or sections in runtime-address or header-file-offset coordinates. Gaps are explicitly condensed and small ranges keep readable labels. Zoom a selection, load symbol markers, open disassembly or read a small byte range. |
| Module dependencies | A module's actions: **Dependencies** | Expand a dependency tree one module at a time. Declared dependencies are the default; import providers are a separate mode. Repeated libraries retain each parent relationship, cycles stop expansion, and collapsed branches reuse fetched metadata. |
| Code map | **Memory Map**, executable filter, select a region, **Inspect code** | Inspect permissions and overlapping sections, locate an address, isolate regions outside known images and show active native export-hook addresses. |
| dyld shared cache | iOS activity bar: **dyld Shared Cache** | Automatically load the cache catalog, filter cached versus loaded images, and open images or mappings as independent dockable documents. Inspect backing files and segments, and request local symbols when available. Loaded images link to runtime module tools. |

These are timestamped metadata captures, not live memory views. Refresh is explicit.
Memory Map captures region metadata when opened; switching tabs preserves that capture.
The shared-cache sidebar and restored cache documents load the immutable catalog on
first open and share the result. There is no cache refresh action. Process load status
comes from the separate Modules query and follows updates to that list. Failed reads
offer Retry; local symbols and byte reads remain explicit actions.
Byte reads are separate actions limited to small ranges; no full memory snapshot is
collected. Native export-hook markers do not include built-in or Objective-C hooks.
Symbol markers identify addresses, not inferred function extents. File offsets from
shared-cache image headers can refer to cache files rather than standalone dylibs.

The Objective-C tree enumerates class names and direct superclass relationships once
per capture. Its wire format stores each name once with a parallel array of parent
indices (`-1` for roots). The frontend builds compact typed-array child/sibling links,
keeps the original name table, and renders only visible rows. Filtering runs locally;
methods, protocols, and instance values are not included in this capture. Refresh
explicitly recollects the tree. Keyboard arrows navigate and expand rows; Enter opens
class information. Unit coverage includes a 50,000-node chain, and Chrome coverage
checks expansion, ancestor-preserving filtering and opening class information.
Android class collection bounds metadata traversal by count, depth and elapsed time;
native class enumeration itself cannot be interrupted by that budget. Large captures report
partial results and can be narrowed with the class filter. Graph expansion preserves
the current neighborhood instead of replacing the view when its node limit is reached.

The cache explorer uses Apple's dyld introspection APIs on supported iOS versions;
it reports unavailable APIs rather than trying to load missing images. Its metadata
snapshot is disposed after each query. Collection is capped at 15,000 images, 4,096
mappings and 256 segments per image. Local symbol reads are opt-in, bounded to 200,000
entries examined, 1,000 results and a 200 ms scan budget. A missing local-symbol file
is shown as unavailable. Unloaded images retain unslid symbol values without offering
runtime navigation to an invented address.

Earlier versions of these five workflows had browser coverage at 2560 px and 1024 px widths, alongside
parser, graph-identity and native-lifecycle tests. Live Books checks on iOS covered
UIButton ancestry and declared methods, Foundation's shared-cache binary layout,
and cache enumeration (2,710 images across 44 backing files). Pixel 4a checks covered
libart dependency expansion and ELF address stacks; sections with no runtime address
are excluded from runtime coordinates. Android hierarchy inspection still needs
live-device validation.

The IL2CPP activity panel keeps its assembly/class tree visible. Runtime and
managed-thread actions open singleton docked documents; class details and C#
dumps remain independently dockable. Switching between them preserves the tree
filter and expansion state, and the workspace layout persists them normally.

## WebView framework bridges

Select an Android WebView or iOS WKWebView and choose **Download helper**.
Include the downloaded ES module only in your application's debug page.
Import it once per document. After each framework is ready, keep the functions
returned below and use them in place of the corresponding calls in the app.
Each binding registers one interface immediately, including unused interfaces.

```js
import { bridges } from "./webview-debug.mjs";

// Choose the adapters used by your page.
const echo = bridges.capacitor("Echo", EchoPlugin, "echo");
const load = bridges.cordova(cordova.exec.bind(cordova), "Demo", "load");
const send = bridges.reactNative(window.ReactNativeWebView);
const height = bridges.flutter(window.flutter_inappwebview, "height");
const ready = bridges.wvjb(bridge, "ready");
const ping = bridges.dsBridge(dsBridge, "ping");

await echo({ value: "demo" });
load(onSuccess, onFailure, []);
send("ready");
await height();
ready({}, onReply);
ping("demo");

// Register a native-to-page callback with the framework as usual.
bridge.registerHandler("refresh",
  bridges.handler("WebViewJavascriptBridge", "refresh", onRefresh));
```

For another framework use `bridges.bind("Framework", "method", boundFunction)`.
Supply static labels up to 120 characters. Any script on the page can read
the report. Do not put user data in labels.

**Read snapshot** reads the selected main document on demand. Search by
framework or name. The interface list shows cumulative call counts and the
invocation list retains the latest 200 attempts across all bindings. The helper
tracks the first 256 distinct framework, name and direction combinations.
Repeated registrations share a counter. Additional bindings still forward
calls. **Threw** indicates a synchronous exception. Asynchronous completion,
arguments, return values and exception text are never recorded. Use
`bridges.reset()` to clear history and counts while keeping registrations.

Reloading the page starts a new report. Read again after navigation.
The page supplies the data and may change or omit entries. Direct calls
outside these bindings, other frames and native-only registrations are
outside this report. Existing Android provider interface reporting remains
independent.
