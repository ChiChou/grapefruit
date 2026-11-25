import { perform } from "@/common/hooks/java.js";
import { getContext } from "@/droid/lib/context.js";

export interface ApplicationInfoResult {
  packageName: string;
  label?: string;
  version?: string;
  build?: string;
  languages?: string[];
  processName: string;
  className: string | null;
  taskAffinity: string | null;
  permission: string | null;
  dataDir: string;
  deviceProtectedDataDir: string | null;
  nativeLibraryDir: string;
  publicSourceDir: string;
  sourceDir: string;
  splitPublicSourceDirs: string[] | null;
  splitSourceDirs: string[] | null;
  sharedLibraryFiles: string[] | null;
  uid: number;
  minSdkVersion: number;
  targetSdkVersion: number;
  enabled: boolean;
  flags: number;
  category: number | null;
}

export function info() {
  return perform(() => {
    const context = getContext();
    const ai = context.getApplicationInfo();
    const summary: Partial<ApplicationInfoResult> = {};
    try {
      const pm = context.getPackageManager();
      const pkg = pm.getPackageInfo(context.getPackageName(), 0);
      summary.label = pm.getApplicationLabel(ai).toString();
      summary.version = pkg.versionName.value?.toString();
      summary.build = pkg.getLongVersionCode ? pkg.getLongVersionCode().toString() : String(pkg.versionCode.value);
    } catch { /* Package metadata may be unavailable in isolated processes. */ }
    try {
      const assets = context.getAssets();
      if (assets.getNonSystemLocales) {
        const locales = assets.getNonSystemLocales();
        summary.languages = Array.from({ length: locales.length }, (_, i) => String(locales[i]));
      }
    } catch { /* Optional on older Android releases. */ }

    const sharedLibs = ai.sharedLibraryFiles.value;
    const splitPublic = ai.splitPublicSourceDirs.value;
    const splitSource = ai.splitSourceDirs.value;

    return {
      ...summary,
      packageName: ai.packageName.value,
      processName: ai.processName.value,
      className: ai.className.value,
      taskAffinity: ai.taskAffinity.value,
      permission: ai.permission.value,
      dataDir: ai.dataDir.value,
      deviceProtectedDataDir: ai.deviceProtectedDataDir?.value || null,
      nativeLibraryDir: ai.nativeLibraryDir.value,
      publicSourceDir: ai.publicSourceDir.value,
      sourceDir: ai.sourceDir.value,
      splitPublicSourceDirs: splitPublic
        ? Array.from({ length: splitPublic.length }, (_, i) => splitPublic[i])
        : null,
      splitSourceDirs: splitSource
        ? Array.from({ length: splitSource.length }, (_, i) => splitSource[i])
        : null,
      sharedLibraryFiles: sharedLibs
        ? Array.from({ length: sharedLibs.length }, (_, i) => sharedLibs[i])
        : null,
      uid: ai.uid.value,
      minSdkVersion: ai.minSdkVersion.value,
      targetSdkVersion: ai.targetSdkVersion.value,
      enabled: ai.enabled.value,
      flags: ai.flags.value,
      category: ai.category?.value ?? null,
    } as ApplicationInfoResult;
  });
}
