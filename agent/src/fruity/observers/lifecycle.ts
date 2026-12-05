import ObjC from "frida-objc-bridge";

const events = new Map([
  ["UIApplicationWillResignActiveNotification", "inactive"],
  ["UIApplicationDidEnterBackgroundNotification", "background"],
  ["UIApplicationDidBecomeActiveNotification", "active"],
  ["UIApplicationWillEnterForegroundNotification", "foreground"],
]);

let listener: InvocationListener | undefined;

export function init() {
  if (listener || !ObjC.available) return;
  const method = ObjC.classes.NSNotificationCenter?.["- postNotificationName:object:userInfo:"];
  if (!method) return;

  // Interceptor owns teardown; no Objective-C observer can outlive the script.
  listener = Interceptor.attach(method.implementation, {
    onEnter(args) {
      if (args[2].isNull()) return;
      try {
        const event = events.get(new ObjC.Object(args[2]).toString());
        if (event) send({ subject: "lifecycle", event });
      } catch {
        // Notification delivery must continue even if its name cannot be read.
      }
    },
  });
}
