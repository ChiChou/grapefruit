import Java from "frida-java-bridge";

export interface View { id: string; parent?: number; name: string; resource?: string; text?: string; bounds: number[]; visible: boolean }
export interface Handler { event: string; target: string; method: string; argumentTypes: string[]; returnType: string }
let generation = 0;
let refs = new Map<string, Java.Wrapper>();
function main<T>(fn: () => T): Promise<T> {
  return new Promise((resolve, reject) => {
    let expired = false;
    const timer = setTimeout(() => { expired = true; reject(new Error("UI thread did not respond")); }, 5000);
    Java.perform(() => Java.scheduleOnMainThread(() => {
      if (expired) return;
      try { resolve(fn()); } catch (error) { reject(error); } finally { clearTimeout(timer); }
    }));
  });
}
function field(object: Java.Wrapper, name: string): Java.Wrapper | null {
  let type = object.getClass();
  for (let depth = 0; type && depth < 32; depth++, type = type.getSuperclass()) {
    try { const prop = type.getDeclaredField(name); prop.setAccessible(true); return prop.get(object); }
    catch (error) { if (!String(error).includes("NoSuchField")) throw error; }
  }
  throw new Error(`Field ${name} is unavailable on this Android version`);
}
export function snapshot() {
  return main(() => {
    for (const ref of refs.values()) ref.$dispose();
    refs = new Map();
    const epoch = ++generation, started = Date.now();
    const views: View[] = [], issues: string[] = [];
    let truncated = false;
    const View = Java.use("android.view.View"), Group = Java.use("android.view.ViewGroup"), Text = Java.use("android.widget.TextView"), Weak = Java.use("java.lang.ref.WeakReference");
    const visit = (object: Java.Wrapper, parent?: number, depth = 0) => {
      if (views.length >= 1500 || depth >= 64 || Date.now()-started > 200) { truncated = true; return; }
      const view = Java.cast(object, View), index = views.length, id = `dui:${epoch}:${index}`;
      const point = Java.array("int", [0, 0]); view.getLocationOnScreen(point);
      const item: View = { id, parent, name: view.getClass().getName().toString(), bounds: [Number(point[0]), Number(point[1]), Number(view.getWidth()), Number(view.getHeight())], visible: !!view.isShown() };
      if (view.getId() !== -1) try { item.resource = view.getResources().getResourceName(view.getId()).toString(); } catch { /* Views may use generated IDs. */ }
      if (Text.class.isInstance(view)) { const text = Java.cast(view, Text).getText(); item.text = text ? text.subSequence(0, Math.min(256, text.length())).toString() : ""; }
      refs.set(id, Java.retain(Weak.$new(view))); views.push(item);
      if (Group.class.isInstance(view)) { const group = Java.cast(view, Group); for (let i = 0; i < group.getChildCount() && !truncated; i++) visit(group.getChildAt(i), index, depth+1); }
    };
    try {
      const thread = Java.use("android.app.ActivityThread").currentActivityThread();
      const records = Java.cast(field(thread, "mActivities")!, Java.use("java.util.Map")).values().iterator();
      for (let i = 0; records.hasNext() && i < 32 && !truncated; i++) {
        const activity = field(records.next(), "activity");
        if (!activity) continue;
        const window = Java.cast(activity, Java.use("android.app.Activity")).getWindow();
        const root = window?.peekDecorView();
        if (root?.isAttachedToWindow()) visit(root);
      }
    } catch (error) { issues.push(String(error)); }
    return { capturedAt: Date.now(), views, truncated, issues };
  });
}
export function handlers(id: string) {
  return main(() => {
    if (!id.startsWith(`dui:${generation}:`) || !refs.has(id)) throw new Error("Snapshot is stale. Refresh the view hierarchy.");
    const object = refs.get(id)!.get();
    if (!object) throw new Error("View has been collected. Refresh the view hierarchy.");
    const view = Java.cast(object, Java.use("android.view.View"));
    if (!view.isAttachedToWindow()) throw new Error("View is detached. Refresh the view hierarchy.");
    const items: Handler[] = [], issues: string[] = [];
    const definitions = [
      ["Click", "mOnClickListener", "onClick", ["android.view.View"], "void"],
      ["Long click", "mOnLongClickListener", "onLongClick", ["android.view.View"], "boolean"],
      ["Touch", "mOnTouchListener", "onTouch", ["android.view.View", "android.view.MotionEvent"], "boolean"],
      ["Focus", "mOnFocusChangeListener", "onFocusChange", ["android.view.View", "boolean"], "void"],
      ["Key", "mOnKeyListener", "onKey", ["android.view.View", "int", "android.view.KeyEvent"], "boolean"],
    ] as const;
    try {
      const info = field(view, "mListenerInfo");
      if (info) for (const [event, key, method, args, result] of definitions) {
        try { const listener = field(info, key); if (listener) items.push({ event, target: listener.getClass().getName().toString(), method, argumentTypes: [...args], returnType: result }); }
        catch (error) { issues.push(String(error)); }
      }
    } catch (error) { issues.push(String(error)); }
    return { items, issues };
  });
}
