import { useLocationSearch } from "../../app-shell/urlParams";
import { GenericDevicePage } from "./GenericDevicePage";
import { GenericDevicesPanel } from "./GenericDevicesPanel";

/** The Generic Devices tab: the list, or the one device the address names (`?generic_device=<opaque id>`). */
export function GenericDevicesTab() {
  const selected = new URLSearchParams(useLocationSearch()).get("generic_device");
  return selected ? <GenericDevicePage key={selected} deviceId={selected} /> : <GenericDevicesPanel />;
}
