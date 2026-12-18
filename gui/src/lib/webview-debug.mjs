// Import in the app's debug build only. Use the returned functions at call sites.
// Example: const send = bridges.reactNative(window.ReactNativeWebView)
const interfaces = [];
const events = [];
let sequence = 0;

function bind(framework, name, fn, direction = "out") {
  if (typeof fn !== "function" || ![framework, name].every(n =>
    typeof n === "string" && n.length && n.length <= 120 && !/\p{Cc}/u.test(n)))
    throw new TypeError("Expected a callable and labels of 1–120 characters");
  let id = interfaces.findIndex(row =>
    row.framework === framework && row.name === name && row.direction === direction);
  if (id < 0 && interfaces.length < 256)
    id = interfaces.push({ framework, name, direction, calls: 0 }) - 1;
  if (id < 0) return fn;
  return function (...args) {
    interfaces[id].calls++;
    const event = { id, seq: ++sequence, time: Date.now(), threw: false };
    if (events.length === 200) events.shift();
    events.push(event);
    try {
      return Reflect.apply(fn, this, args);
    } catch (error) {
      event.threw = true;
      throw error;
    }
  };
}

export const bridges = {
  capacitor(plugin, instance, method) {
    return bind("Capacitor", plugin + "." + method, instance[method].bind(instance));
  },
  cordova(exec, service, action) {
    return bind("Cordova", service + "." + action,
      (success, failure, args) => exec(success, failure, service, action, args));
  },
  reactNative(bridge) {
    return bind("React Native WebView", "postMessage", bridge.postMessage.bind(bridge));
  },
  flutter(bridge, name) {
    return bind("Flutter InAppWebView", name, bridge.callHandler.bind(bridge, name));
  },
  wvjb(bridge, name) {
    return bind("WebViewJavascriptBridge", name, bridge.callHandler.bind(bridge, name));
  },
  dsBridge(bridge, name) {
    return bind("DSBridge", name, bridge.call.bind(bridge, name));
  },
  handler(framework, name, fn) {
    return bind(framework, name, fn, "in");
  },
  bind,
  reset() {
    events.length = 0;
    sequence = 0;
    for (const row of interfaces) row.calls = 0;
  },
};

Object.defineProperty(globalThis, "__igfBridgeReport", {
  configurable: true,
  value: () => JSON.stringify({ version: 1, interfaces, events, sequence }),
});
