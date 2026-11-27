import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { runInNewContext } from "node:vm";

test("asset variants tolerate missing optional CoreUI classes and flattened icon images", () => {
  const source = readFileSync(new URL("../src/fruity/modules/assetcatalog.ts", import.meta.url), "utf8")
    .replace(/^import .*;$/gm, "").replace(/^export /gm, "");
  const pointer = { isNull: () => false };
  const icon = { scale: () => 2, flattenedImage: () => pointer };
  let images: unknown = null;
  const catalog = {
    imagesWithName_: () => images,
    imageWithName_scaleFactor_: (_name: string, scale: number) => scale === 2 ? icon : null,
  };
  const api = runInNewContext(stripTypeScriptTypes(source) + "\n({ variants, bitmap });", {
    ObjC: { classes: { CUICatalog: { defaultUICatalogForBundle_: () => catalog }, NSBundle: { mainBundle: () => ({}) } } },
    coregraphics: () => ({ CGImageGetWidth: () => 120, CGImageGetHeight: () => 120 }),
  });
  const result = JSON.parse(JSON.stringify(api.variants("default", "AppIcon")));
  assert.deepEqual(result, [{ index: 0, scale: 2, width: 120, height: 120, isVector: false, isTemplate: false, hasSliceInfo: false, uti: null }]);
  assert.equal(api.bitmap(icon), pointer);
  images = { count: () => 1, objectAtIndex_: () => ({ ...icon, isTemplate: () => true }) };
  assert.equal(api.variants("default", "AppIcon")[0].isTemplate, true);
});


test("multisize AppIcon descriptors do not hide renderable variants or shift image selection", () => {
  const source = readFileSync(new URL("../src/fruity/modules/assetcatalog.ts", import.meta.url), "utf8")
    .replace(/^import .*;$/gm, "").replace(/^export /gm, "");
  const small = { scale: () => 2, image: () => ({ isNull: () => false }) };
  const large = { scale: () => 3, image: () => ({ isNull: () => false }) };
  const entries = [{ sizeIndexes: () => [] }, small, { sizeIndexes: () => [] }, large];
  const catalog = { imagesWithName_: () => ({ count: () => entries.length, objectAtIndex_: (i: number) => entries[i] }) };
  const api = runInNewContext(stripTypeScriptTypes(source) + "\n({ variants, getImages });", {
    ObjC: { classes: { CUICatalog: { defaultUICatalogForBundle_: () => catalog }, NSBundle: { mainBundle: () => ({}) } } },
    coregraphics: () => ({ CGImageGetWidth: () => 120, CGImageGetHeight: () => 120 }),
  });
  assert.deepEqual(Array.from(api.variants("default", "AppIcon"), (v: any) => [v.index, v.scale]), [[0, 2], [1, 3]]);
  assert.equal(api.getImages(catalog, "AppIcon")[0], small);
  assert.equal(api.getImages(catalog, "AppIcon")[1], large);
});
