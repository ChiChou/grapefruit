import type { Archive, Node, Field } from "./keyed-archive.ts";

const types: Record<string, string> = { 0: "Undefined", 100: "Int16", 200: "Int32", 300: "Int64", 400: "Decimal", 500: "Double", 600: "Float", 700: "String", 800: "Boolean", 900: "Date", 1000: "Binary", 1100: "UUID", 1200: "URI", 1800: "Transformable", 2000: "Object ID", 2100: "Composite" };
const rules: Record<string, string> = { 0: "No action", 1: "Nullify", 2: "Cascade", 3: "Deny" };
export type Property = { raw: number; name: string; type: string; optional?: string; value?: string; target?: number; inverse?: string; count?: string; rule?: string };
export type Entity = { raw: number; name: string; className?: string; parent?: number; attributes: Property[]; relationships: Property[] };
export type Model = { entities: Entity[]; graph: Archive };

export function model(archive: Archive): Model | null {
  if (!archive.nodes.some((node) => node.type === "NSManagedObjectModel")) return null;
  const entities = archive.nodes.filter((node) => node.type === "NSEntityDescription");
  const index = new Map(entities.map((node, i) => [node.id, i]));
  const field = (node: Node, key: string) => node.fields.find((field) => field.name === key);
  const target = (node: Node, key: string) => field(node, key)?.target;
  const value = (node: Node, key: string) => {
    const found = field(node, key);
    if (!found) return undefined;
    if (found.target === undefined) return found.value;
    const ref = archive.nodes[found.target];
    return ref?.type === "null" ? undefined : ref?.summary;
  };
  const named = (node: Node, key: string) => value(node, key) || `Object #${node.id}`;
  const owners = new Map<number, Node[]>();
  for (const property of archive.nodes) {
    const owner = target(property, "NSEntity");
    if (owner !== undefined) { const list = owners.get(owner) ?? []; list.push(property); owners.set(owner, list); }
  }
  const result = entities.map((node): Entity => {
    const properties = owners.get(node.id) ?? [];
    return {
      raw: node.id, name: named(node, "NSEntityName"), className: value(node, "NSClassNameForEntity"), parent: index.get(target(node, "NSSuperentity") ?? -1),
      attributes: properties.filter((property) => property.type === "NSAttributeDescription").map((property) => ({
        raw: property.id, name: named(property, "NSPropertyName"), type: types[value(property, "NSAttributeType") ?? ""] ?? `Unknown (${value(property, "NSAttributeType") ?? "not encoded"})`, optional: value(property, "NSIsOptional"), value: value(property, "NSDefaultValue"),
      })),
      relationships: properties.filter((property) => property.type === "NSRelationshipDescription").map((property) => {
        const inverse = archive.nodes[target(property, "NSInverseRelationship") ?? -1];
        const max = value(property, "NSMaxCount"), min = value(property, "NSMinCount");
        return { raw: property.id, name: named(property, "NSPropertyName"), type: "Relationship", target: index.get(target(property, "NSDestinationEntity") ?? -1), inverse: inverse ? value(inverse, "NSPropertyName") : value(property, "_NSInverseRelationshipName"), count: `${min ?? "?"}..${max === "0" ? "*" : max ?? "?"}`, rule: rules[value(property, "NSDeleteRule") ?? ""] ?? "Unknown" };
      }),
    };
  });
  const nodes = result.map((entity, id): Node => {
    const fields: Field[] = entity.relationships.map((relationship) => ({ name: `${relationship.name} ${relationship.count}`, value: relationship.rule ?? "", target: relationship.target }));
    if (entity.parent !== undefined) fields.push({ name: "Inherits", value: "", target: entity.parent });
    return { id, type: entity.name, summary: `${entity.attributes.length} attributes / ${entity.relationships.length} relationships`, fields, incoming: [] };
  });
  for (const node of nodes) for (const field of node.fields) if (field.target !== undefined) nodes[field.target].incoming.push(node.id);
  return { entities: result, graph: { nodes, edges: nodes.reduce((count, node) => count + node.fields.filter((field) => field.target !== undefined).length, 0), cycles: 0, issues: [], roots: nodes.map((node) => ({ name: node.type, value: "", target: node.id })) } };
}
