# Bidirectional session RPC

The GUI and server share a Socket.IO connection on `/session`. Both peers
can issue concurrent requests and await replies. The GUI can clear a log
and a server handler can ask the originating tab which panel is active.

```ts
// In a GUI component
const { backend } = useSession()
await backend?.logs.clear("agent")

// On the server, after session setup
const panel = await socket.data.ui?.workspace.activePanel()
```

The GUI returns `null` when no panel is active. The server sees `undefined`
when the peer does not support reverse calls. Each server socket owns its
own UI client. Never broadcast a request intended for a single tab.

## Adding a method

1. Add a namespace and method to the receiver's schema in
   [contract.ts](../src/rpc/contract.ts). Use `backend` for server methods
   and `ui` for GUI methods. Specify a Zod tuple for positional arguments
   and a result schema. Use wire values without transforms or defaults.
2. Implement it in [the server binding](../src/rpc/session.ts) or the
   [GUI provider](../gui/src/components/providers/SessionProvider.tsx).
   Capture the session resources in the handler. For live GUI state,
   register a getter while the owning component is mounted, as in
   [Workspace](../gui/src/components/layout/Workspace.tsx).
3. Call it through the typed client. `Handlers` checks the implementation
   and `Remote` infers the argument tuple and promise result. The builder
   creates stable functions from the contract once per connection.
   The name `then` is reserved at both levels to avoid promise assimilation.
4. Add success and failure cases to [rpc.test.ts](../src/tests/rpc.test.ts).
   For changes requiring coordination between releases, negotiate a new
   protocol version before using the method.

## Transport and failure behavior

Socket.IO can upgrade to WebSocket with polling fallback. The integration
tests force WebSocket transport. A raw WebSocket client cannot speak the
Socket.IO protocol directly.

- The GUI advertises `auth.protocol = "call-v1"`. The server binds handlers
  after the agent loads and emits `ready(pid, "call-v1")`. A GUI connected
  to an older server uses the legacy `clearLog` event. Older GUIs can use
  that event against the new server too.
- Both directions use `call({ namespace, method, args }, ack)`. Socket.IO
  correlates a single reply object with each call. Success carries
  `{ ok: true, value }`. Failures carry `{ ok: false, code, message }`.
  Codes are `INVALID`, `UNKNOWN` and `FAILED`. The receiver checks own
  properties in both tables, validates arguments and results, and keeps
  exception details local. The caller validates replies too.
- The GUI allows 256 calls waiting for readiness. Its 60-second default
  deadline includes queue time. Reverse calls time out after 10 seconds.
  Disconnect rejects outstanding calls. Reconnection does not replay
  requests. A timeout does not cancel work already executing.
- Notifications continue to use [typed events](../src/rpc/events.ts).
  Agent calls keep the separate `rpc` transport and two-value acknowledgement.
  An unknown backend method never falls through to the agent.

## Editing agent types without a build

Both TypeScript projects map `@agent/*` to
[portable contracts](../agent/src/contracts/). These checked-in sources
contain public signatures and payload types. Type-only imports keep the
Frida runtime out of the browser. Editing a signature immediately updates
the GUI language server. Neither declaration emit nor a device is needed.

Define payloads once in the contracts and import them by type into the agent.
For a new method, edit the contract signature and the implementation.
Put shared namespaces in [Common](../agent/src/contracts/common/registry.ts).
The platform registries extend it with their own namespaces and methods. The
[agent check](../agent/src/contract-check.ts) compares both platform routers
with the public methods in both directions during `npm run type` in
`agent/`. Declaration and Monaco generation remain available for packaging.
The GUI does not use their output for RPC typing.

Run `npm exec tsgo -- -p tsconfig.app.json --noEmit` in `gui/` for the
[compile-time checks](../gui/src/lib/rpc.types.ts). Run
`node --test src/tests/rpc.test.ts` at the root for device-free integration tests.
