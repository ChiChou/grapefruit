import Java from "frida-java-bridge";

import hookMicrophone from "./microphone.js";
import hookCamera from "./camera.js";
import hookPhotos from "./photos.js";
import hookSensors from "./sensors.js";
import hookBluetooth from "./bluetooth.js";
import hookWifi from "./wifi.js";
import hookLocation from "./location.js";
import hookHealth from "./health.js";
import hookMisc from "./misc.js";

import { methods } from "@/common/hooks/targets.js";

const modules = { microphone: hookMicrophone, camera: hookCamera, photos: hookPhotos, location: hookLocation, health: hookHealth, sensors: hookSensors, bluetooth: hookBluetooth, wifi: hookWifi, misc: hookMisc };

const classes: Record<string, string[]> = {
  microphone: ["android.media.AudioRecord", "android.media.MediaRecorder"], camera: ["android.hardware.Camera", "android.hardware.camera2.CameraManager"],
  photos: ["android.content.ContentResolver"], location: ["android.location.LocationManager"],
  health: ["androidx.health.connect.client.HealthConnectClient", "com.google.android.gms.fitness.HistoryClient"],
  sensors: ["android.hardware.SensorManager"], bluetooth: ["android.bluetooth.BluetoothAdapter"], wifi: ["android.net.wifi.WifiManager"], misc: ["android.app.usage.UsageStatsManager"],
};
function available(id: string) {
  if (!Java.available) return false;
  let found = false;
  Java.performNow(() => { found = classes[id].some((name) => { try { Java.use(name); return true; } catch { return false; } }); });
  return found;
}

export const entries = Object.entries(modules).map(([id, install]) => methods(`privacy/${id}`, () => {
  if (!available(id)) return [];
  let hooks: import("@/common/hooks/targets.js").Target[] = [];
  Java.performNow(() => { hooks = install(); });
  return hooks;
}));
