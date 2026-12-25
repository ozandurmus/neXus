/**
 * The product's own device drawings, used by the Network map and the Generic Devices list: one shape per product type and a
 * short vendor mark written beside or on it. No vendor's logo is used. Colour helps and is never the only sign: the shape
 * says the type, the letters say the vendor.
 */
import { MONO, m3 } from "../theme/m3Theme";
import { vendorLabel } from "../ui-kit/presenters";

export type ProductShape = "firewall" | "switch" | "aci" | "load_balancer" | "router" | "other";

const MARKS: Readonly<Record<string, string>> = {
  check_point: "CP", palo_alto: "PA", cisco_asa: "ASA", fortinet: "FG", fortigate: "FG", cisco_nxos: "NX", cisco_apic: "ACI",
  cisco_aci: "ACI", f5: "F5", f5_bigip: "F5", citrix_adc: "CTX", netscaler: "CTX",
};
/** A vendor this list does not name is "?", never guessed. */
export const vendorMark = (vendor: string) => MARKS[vendor] ?? "?";

/** The make in words. One that neither this list nor the product names is said to be not known. */
export function makeWord(vendor: string): string {
  const label = vendorLabel(vendor);
  return vendorMark(vendor) === "?" && (label === vendor || label === "UNKNOWN") ? "make not known" : label;
}

const VENDOR_COLOR: Readonly<Record<string, string>> = { CP: m3.cp, PA: m3.pan, ASA: m3.asa, FG: m3.ftnt };

export const shapeOf = (kind: string): ProductShape =>
  kind === "switch" || kind === "aci" || kind === "load_balancer" || kind === "router" || kind === "firewall" ? kind : "other";

export const SHAPE_COLOR: Readonly<Record<ProductShape, string>> = {
  firewall: m3.neutralInk, switch: m3.rdw, aci: m3.vsx, load_balancer: m3.success, router: m3.neutralInk, other: m3.neutralInk,
};

const tint = (color: string) => `color-mix(in srgb, ${color} 11%, ${m3.scLowest})`;
/** The light fill of a box of each kind: the shape and its words say the kind, the fill only helps. */
export const SHAPE_FILL: Readonly<Record<ProductShape, string>> = {
  firewall: m3.scLowest, switch: tint(m3.rdw), aci: tint(m3.vsx), load_balancer: m3.successContainer, router: m3.sc, other: m3.scLowest,
};
/** The colour of a box's title. */
export const SHAPE_INK: Readonly<Record<ProductShape, string>> = {
  firewall: m3.onSurface, switch: m3.rdw, aci: m3.vsx, load_balancer: m3.goodInk, router: m3.onSurface, other: m3.onSurface,
};

const stroke = { stroke: m3.onPrimary, strokeWidth: 2, fill: "none", strokeLinecap: "round" as const, strokeLinejoin: "round" as const };

export function ProductIcon({ shape, vendor, size = 34 }: { readonly shape: ProductShape; readonly vendor: string; readonly size?: number }) {
  const mark = vendorMark(vendor);
  const fill = shape === "firewall" ? VENDOR_COLOR[mark] ?? m3.neutralInk : SHAPE_COLOR[shape];
  return (
    <svg aria-hidden="true" data-icon={shape} data-mark={mark} width={size} height={size} viewBox="0 0 34 34" style={{ flex: "none" }}>
      {shape === "firewall" ? (
        <>
          <rect width="34" height="34" rx="6" fill={fill} />
          {/* A brick wall: courses and staggered joints, with the vendor mark over the middle course. */}
          <path d="M3 11.3H31M3 22.6H31M17 3V11.3M11 22.6V31M23 22.6V31" stroke={m3.onPrimary} strokeWidth="1.4" opacity="0.6" fill="none" />
          {mark === "?" ? null : <text x="17" y="21" textAnchor="middle" fontSize="11" fontWeight="800" fontFamily={MONO} fill={m3.onPrimary}>{mark}</text>}
        </>
      ) : shape === "switch" ? (
        <>
          <rect x="7" y="2" width="26" height="20" rx="4" fill={fill} />
          <rect x="1" y="11" width="28" height="21" rx="4" fill={fill} stroke={m3.scLowest} strokeWidth="1.5" />
          <path d="M7 18H23M19.500 14.500L23 18L19.500 21.500M23 26H7M10.500 22.500L7 26L10.500 29.500" {...stroke} />
        </>
      ) : shape === "aci" ? (
        <>
          <rect width="34" height="34" rx="7" fill={fill} />
          <path d="M11 10L7 25M11 10L17 25M11 10L27 25M23 10L7 25M23 10L17 25M23 10L27 25" stroke={m3.onPrimary} strokeWidth="1.1" opacity="0.8" />
          <circle cx="11" cy="9" r="3" fill={m3.onPrimary} />
          <circle cx="23" cy="9" r="3" fill={m3.onPrimary} />
          {[4, 14, 24].map((x) => <rect key={x} x={x} y="22" width="6" height="6" rx="1.500" fill={m3.onPrimary} />)}
        </>
      ) : shape === "load_balancer" && mark === "CTX" ? (
        <>
          {/* NetScaler: a hexagon with straight parallel flows. F5 and any other balancer keep the round fan. */}
          <path d="M9 1.500H25L33 17L25 32.500H9L1 17Z" fill={fill} />
          <path d="M8 11H25M22 8L25 11L22 14M26 23H9M12 20L9 23L12 26M11 17H23" {...stroke} />
        </>
      ) : shape === "load_balancer" ? (
        <>
          <circle cx="17" cy="17" r="16" fill={fill} />
          <path d="M6 17H14M14 17L24 9M14 17H26M14 17L24 25" {...stroke} />
          {[[25, 9], [27, 17], [25, 25]].map(([cx, cy]) => <circle key={cy} cx={cx} cy={cy} r="2.200" fill={m3.onPrimary} />)}
        </>
      ) : shape === "router" ? (
        <>
          <circle cx="17" cy="17" r="16" fill={fill} />
          <path d="M17 6V13M14 9L17 5.500L20 9M17 28V21M14 25L17 28.500L20 25M6 17H13M9.500 14L13 17L9.500 20M28 17H21M24.500 14L21 17L24.500 20" {...stroke} />
        </>
      ) : (
        <>
          <rect x="1" y="1" width="32" height="32" rx="6" fill={fill} />
          <rect x="7" y="7" width="20" height="20" rx="3" {...stroke} strokeDasharray="4 3" />
        </>
      )}
    </svg>
  );
}

/** The vendor mark of a middle device, written beside its name. A firewall's stands on its icon. No box for an unknown make. */
export function VendorMark({ vendor }: { readonly vendor: string }) {
  return vendorMark(vendor) === "?" ? null : (
    <span data-testid="vendor-mark" style={{ fontSize: 11, fontWeight: 700, fontFamily: MONO, padding: "0 4px", borderRadius: 4, border: `1px solid ${m3.outline}`, color: m3.onSurfaceVar, flex: "none" }}>
      {vendorMark(vendor)}
    </span>
  );
}
