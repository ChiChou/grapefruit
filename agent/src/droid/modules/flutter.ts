import Java from "frida-java-bridge";
import { perform } from "@/common/hooks/java.js";
import {
  libraries,
  type FlutterDetails,
  type FlutterEngine,
} from "@/common/runtime.js";
import { cast, field, id, items } from "@/droid/lib/inspect.js";

export function inspect(): FlutterDetails {
  return perform(() => {
    const result: FlutterDetails = {
      engines: [],
      channels: [],
      libraries: libraries(/libflutter|libapp\.so/i),
      issues: [],
    };
    try {
      Java.choose("io.flutter.embedding.engine.FlutterEngine", {
        onMatch(instance) {
          const engine: FlutterEngine = {
            id: id(instance),
            className: instance.$className,
            isolate: null,
            running: null,
            view: null,
            plugins: [],
          };
          try {
            const executor = instance.getDartExecutor();
            engine.isolate = executor.getIsolateServiceId()?.toString() ?? null;
            engine.running = !!executor.isExecutingDart();
            const renderer = instance.getRenderer();
            engine.view = renderer.isDisplayingFlutterUi()
              ? "Flutter UI"
              : null;
            const registry = cast(instance.getPlugins());
            const plugins = registry && field(registry, "plugins");
            if (plugins)
              for (const plugin of items(plugins.values()))
                engine.plugins.push({
                  name: plugin.$className,
                  className: plugin.$className,
                });
          } catch (error) {
            result.issues.push(`Engine ${engine.id}: ${error}`);
          }
          result.engines.push(engine);
        },
        onComplete() {},
      });
    } catch (error) {
      result.issues.push(`Engine inventory: ${error}`);
    }
    for (const [name, type] of [
      ["MethodChannel", "method"],
      ["BasicMessageChannel", "message"],
      ["EventChannel", "event"],
    ] as const) {
      try {
        Java.choose(`io.flutter.plugin.common.${name}`, {
          onMatch(instance) {
            const channel = field(instance, "name");
            if (!channel) return;
            const messenger = field(instance, "messenger");
            result.channels.push({
              id: id(instance),
              name: channel.toString(),
              type,
              codec: field(instance, "codec")?.$className ?? null,
              messenger: messenger ? id(messenger) : null,
            });
          },
          onComplete() {},
        });
      } catch (error) {
        result.issues.push(`${name}: ${error}`);
      }
    }
    result.channels.sort((a, b) => a.name.localeCompare(b.name));
    return result;
  });
}
