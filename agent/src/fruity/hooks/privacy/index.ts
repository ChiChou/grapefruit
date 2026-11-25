import ObjC from "frida-objc-bridge";

import hookMicrophone from "./microphone.js";
import hookCamera from "./camera.js";
import hookPhotos from "./photos.js";
import hookLocation from "./location.js";
import hookHealth from "./health.js";
import hookSensors from "./sensors.js";
import hookBluetooth from "./bluetooth.js";
import hookWifi from "./wifi.js";
import hookMisc from "./misc.js";

import { methods } from "@/common/hooks/targets.js";

const modules = { microphone: hookMicrophone, camera: hookCamera, photos: hookPhotos, location: hookLocation, health: hookHealth, sensors: hookSensors, bluetooth: hookBluetooth, wifi: hookWifi, misc: hookMisc };

const classes: Record<string, string[]> = {
  microphone: ["AVAudioRecorder", "AVCaptureDevice", "AVAudioEngine"], camera: ["AVCaptureSession", "AVCaptureDevice", "UIImagePickerController"],
  photos: ["PHPhotoLibrary", "PHAsset"], location: ["CLLocationManager"], health: ["HKHealthStore"], sensors: ["CMMotionManager", "CMPedometer"],
  bluetooth: ["CBCentralManager", "CBPeripheralManager"], wifi: ["NEHotspotNetwork"],
  misc: ["INFocusStatusCenter", "GKLocalPlayer", "HMHomeManager", "HMCharacteristic", "HMCameraStreamControl", "SACrashDetectionManager", "SAFallDetectionManager", "SRSensorReader"],
};

export const entries = Object.entries(modules).map(([id, install]) => methods(`privacy/${id}`, () => {
  const available = (ObjC.available && classes[id].some((name) => !!ObjC.classes[name])) || (id === "wifi" && !!Process.findModuleByName("SystemConfiguration")?.findExportByName("CNCopyCurrentNetworkInfo"));
  return available ? install() : [];
}));
