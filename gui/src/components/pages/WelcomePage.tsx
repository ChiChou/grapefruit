import { Outlet } from "react-router";
import { Devices } from "./Devices";

export function WelcomePage() {
  return (
    <div className="flex h-full overflow-hidden">
      <aside className="native-chrome w-60 shrink-0 overflow-auto border-r bg-sidebar/40 px-3 py-3"><Devices /></aside>
      <div className="min-h-0 min-w-0 flex-1 overflow-auto"><Outlet /></div>
    </div>
  );
}
