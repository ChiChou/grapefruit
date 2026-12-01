import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync, symlinkSync, rmSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { discover } from "../src/common/resources.ts";

function fixture(t: { after(fn: () => void): void }) {
  const root = mkdtempSync(join(tmpdir(), "igf-resources-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const bundle = join(root, "App.app"), home = join(root, "data");
  mkdirSync(bundle); mkdirSync(home);
  function file(path: string) { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, "fixture"); }
  return { root, bundle, home, file };
}

test("resource discovery handles nested bundles, variable scene names and decoder routing", (t) => {
  const { bundle, home, file } = fixture(t);
  for (const name of ["Info.plist", "Assets.car", "Metadata.appintents/extract.actionsdata", "Metadata.appintents/version.json", "Settings.bundle/Root.plist", "Settings.bundle/Account.plist", "Base.lproj/Main.storyboardc/Scene.nib", "en.lproj/Localizable.strings", "PlugIns/Widget.appex/Metadata.appintents/extra.actionsdata", "Frameworks/SDK.framework/SDK.bundle/PrivacyInfo.xcprivacy", "Search.intentdefinition"]) file(`${bundle}/${name}`);
  file(`${home}/Library/SplashBoard/Snapshots/sceneID:app-custom/downscaled/random@3x.ktx`);
  file(`${home}/Library/Caches/Snapshots/app/old.png`);
  file(`${home}/Library/Preferences/app.plist`);
  file(`${home}/Documents/ignored.plist`);
  file(`${bundle}/unrelated/ignored.car`);
  const result = discover(bundle, home);
  assert.equal(result.items.length, 14);
  assert.equal(result.truncated, false);
  assert.deepEqual(result.issues, []);
  const item = (name: string) => result.items.find((item) => item.path.endsWith(name))!;
  assert.equal(item("random@3x.ktx").viewer, "ktx");
  assert.equal(item("random@3x.ktx").origin, "Data");
  assert.equal(item("extract.actionsdata").viewer, "text");
  assert.equal(item("PrivacyInfo.xcprivacy").viewer, "xcprivacy");
  assert.equal(item("Scene.nib").viewer, "nib");
  assert.equal(item("Root.plist").kind, "settings");
  assert.equal(item("app.plist").kind, "preferences");
  assert.ok(result.items.every((item) => item.size === 7 && item.modified > 0));
});

test("discovery does not follow resource symlinks or symlinked data ancestors", (t) => {
  const { root, bundle, home, file } = fixture(t);
  file(`${root}/outside/Snapshots/scene/leak.ktx`);
  file(`${root}/outside/PrivacyInfo.xcprivacy`);
  mkdirSync(`${home}/Library`);
  symlinkSync(`${root}/outside`, `${home}/Library/SplashBoard`);
  symlinkSync(`${root}/outside`, `${bundle}/External.bundle`);
  symlinkSync(`${root}/outside/PrivacyInfo.xcprivacy`, `${bundle}/PrivacyInfo.xcprivacy`);
  assert.deepEqual(discover(bundle, home), { items: [], issues: [], truncated: false });
});

test("discovery is bounded and marks partial results instead of silently omitting them", (t) => {
  const { bundle, home, file } = fixture(t);
  for (let i = 0; i < 10; i++) file(`${bundle}/${i}.bundle/PrivacyInfo.xcprivacy`);
  for (const limits of [{ directories: 2, entries: 100, files: 100 }, { directories: 100, entries: 3, files: 100 }, { directories: 100, entries: 100, files: 2 }]) {
    const result = discover(bundle, home, limits);
    assert.equal(result.truncated, true);
    assert.ok(result.items.length <= 2);
  }
});

test("missing optional locations are normal; unreadable locations report an issue", (t) => {
  const { bundle, home, file } = fixture(t);
  assert.deepEqual(discover(bundle, home), { items: [], issues: [], truncated: false });
  file(`${bundle}/Secret.bundle/PrivacyInfo.xcprivacy`);
  chmodSync(`${bundle}/Secret.bundle`, 0);
  try {
    const result = discover(bundle, home);
    assert.equal(result.issues.length, 1);
    assert.equal(result.issues[0].path, `${bundle}/Secret.bundle`);
  } finally { chmodSync(`${bundle}/Secret.bundle`, 0o700); }
});
