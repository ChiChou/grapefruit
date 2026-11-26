import { test } from "node:test";
import assert from "node:assert/strict";
import { inspect } from "../src/lib/keyed-archive.ts";
import { model } from "../src/lib/core-data.ts";
const uid = (id: number) => ({ "CF$UID": id });

test("Core Data resolves entities, inverses, cardinality and unknown attribute types without following cycles", () => {
  const archive = inspect({ $archiver: "NSKeyedArchiver", $version: 100000, $top: { root: uid(1) }, $objects: [
    "$null", { $class: uid(8) },
    { $class: uid(9), NSEntityName: uid(10), NSClassNameForEntity: uid(10), NSSuperentity: uid(0) },
    { $class: uid(9), NSEntityName: uid(11), NSSuperentity: uid(2) },
    { $class: uid(12), NSEntity: uid(2), NSPropertyName: uid(13), NSDestinationEntity: uid(3), NSInverseRelationship: uid(5), NSMinCount: 0, NSMaxCount: 0, NSDeleteRule: 2 },
    { $class: uid(12), NSEntity: uid(3), NSPropertyName: uid(14), NSDestinationEntity: uid(2), NSInverseRelationship: uid(4), NSMinCount: 1, NSMaxCount: 1, NSDeleteRule: 1 },
    { $class: uid(15), NSEntity: uid(2), NSPropertyName: uid(16), NSAttributeType: 9999, NSDefaultValue: 0, NSIsOptional: true },
    { $class: uid(12), NSEntity: uid(3), NSPropertyName: uid(13), NSDestinationEntity: uid(0) },
    { $classname: "NSManagedObjectModel" }, { $classname: "NSEntityDescription" }, "Owner", "Child", { $classname: "NSRelationshipDescription" }, "children", "owner", { $classname: "NSAttributeDescription" }, "value",
  ] });
  const result = model(archive)!;
  assert.deepEqual(result.entities.map((entity) => entity.name), ["Owner", "Child"]);
  assert.equal(result.entities[1].parent, 0);
  assert.equal(result.entities[0].relationships[0].count, "0..*");
  assert.equal(result.entities[0].relationships[0].rule, "Cascade");
  assert.equal(result.entities[0].relationships[0].inverse, "owner");
  assert.equal(result.entities[1].relationships[1].target, undefined);
  assert.equal(result.entities[0].attributes[0].type, "Unknown (9999)");
  assert.equal(result.entities[0].attributes[0].value, "0");
  assert.equal(result.graph.nodes.length, 2);
  assert.equal(result.graph.edges, 3);
  assert.equal(model({ ...archive, nodes: [] }), null);
});
