import type { SwiftDetail } from "@agent/fruity/modules/swift";

// Keep process addresses, descriptor IDs and installation paths out of shared reports.
export function snapshot(type: SwiftDetail) {
  const { module, name, kind, generic, objcClass, objcProtocol, requirements, classOnly } = type;
  return {
    module, name, kind, generic, objcClass, objcProtocol, requirements, classOnly,
    conformances: type.conformances,
    fields: type.fields.map(({ name, type, mutable }) => ({ name, type, mutable })),
    methods: type.methods.map(({ name, kind, prototype }) => ({ name, kind, prototype })),
  };
}

export function filename(type: SwiftDetail) {
  return `swift-${type.module}.${type.name}`.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 120) + ".json";
}
