import { withHandoffParams } from "../contracts/links";
import { SCREEN_OWNER_BY_ID, type ProductModuleId } from "../contracts/modules";
import { isScreenId } from "../contracts/screens";
import {
  URL_CHANGE_EVENT,
  navigateToLocation,
  registerUrlCanonicalizer,
  urlParam,
  useLocationPathname,
  useLocationSearch,
  useUrlParamSync,
  writeUrlParams,
} from "../ui-kit/locationStore";
import { rewriteLegacyRoute } from "./legacyRoutes";

export {
  URL_CHANGE_EVENT,
  urlParam,
  useLocationPathname,
  useLocationSearch,
  useUrlParamSync,
  writeUrlParams,
};

function isPathRoute(pathname: string): boolean {
  return (
    pathname === "/home" ||
    pathname === "/home/" ||
    pathname === "/compliance" ||
    pathname === "/compliance/" ||
    pathname === "/backups" ||
    pathname === "/backups/" ||
    /^\/devices\/[^/]+$/.test(pathname)
  );
}

/** Resolves an in-app target href and applies legacy-route, `?screen=configuration`, `?screen=devices`, and `?job=` redirects. */
export function canonicalizeAppUrl(rawHref: string): URL {
  const baseHref =
    rawHref.startsWith("?") && isPathRoute(window.location.pathname)
      ? `${window.location.origin}/`
      : window.location.href;
  const url = new URL(rawHref, baseHref);
  const rewritten = rewriteLegacyRoute(url.search);
  if (rewritten !== null) {
    url.search = `?${rewritten}`;
  }
  const screen = url.searchParams.get("screen");
  if (screen === "configuration" || screen === "devices") {
    url.searchParams.set("screen", "inventory");
    if (screen === "configuration" && (url.searchParams.get("device_id") || url.searchParams.get("cluster_ref"))) {
      url.searchParams.set("tab", "configuration");
    }
  } else if (
    screen === "administration" &&
    url.searchParams.get("tab") === "collection" &&
    url.searchParams.get("section") === "event-trigger"
  ) {
    url.searchParams.set("screen", "operations");
    url.searchParams.set("tab", "event-trigger");
    url.searchParams.delete("section");
  }
  return url;
}

registerUrlCanonicalizer(canonicalizeAppUrl);

/** Resolves the target `ProductModuleId` owner of a canonicalized in-app URL, for automatic cross-module `&from=` tagging. */
export function resolveUrlOwner(url: URL): Exclude<ProductModuleId, "change"> | null {
  if (/^\/devices\/[^/]+$/.test(url.pathname)) return "inventory";
  if (url.pathname === "/compliance" || url.pathname === "/compliance/") return "inventory";
  if (url.pathname === "/backups" || url.pathname === "/backups/") return "recovery";
  if (url.pathname === "/home" || url.pathname === "/home/") return "shell";
  if (url.searchParams.has("preview")) return null;

  const screen = url.searchParams.get("screen");
  if (!screen) {
    return url.searchParams.has("job") ? "operations" : "shell";
  }
  if (!isScreenId(screen)) return null;
  if (screen === "operations") {
    const tab = url.searchParams.get("tab");
    if (tab === "policy-install") return "policy";
    if (tab === "event-trigger") return "shell";
    return "operations";
  }
  if (screen === "administration") {
    const tab = url.searchParams.get("tab");
    const section = url.searchParams.get("section");
    if (tab === "platform" && (section === "log-rare-events" || section === "log-fleet-findings")) {
      return "operations";
    }
    return "shell";
  }
  const owner = SCREEN_OWNER_BY_ID[screen];
  return owner === "change" ? null : owner;
}

/** True when `rawHref` is an in-app screen or workspace route that should navigate via `history.pushState`. */
export function isInAppNavigationHref(rawHref: string): boolean {
  const trimmed = rawHref.trim();
  const lowered = trimmed.toLowerCase();
  if (
    trimmed === "" ||
    trimmed.startsWith("#") ||
    lowered.startsWith("blob:") ||
    lowered.startsWith("mailto:") ||
    lowered.startsWith("javascript:") ||
    lowered.startsWith("data:") ||
    lowered.startsWith("vbscript:")
  ) {
    return false;
  }
  try {
    const url = new URL(trimmed, window.location.href);
    if (url.origin !== window.location.origin) return false;
    if (trimmed.startsWith("?")) return true;
    return url.pathname === "/" || isPathRoute(url.pathname) || (url.pathname === window.location.pathname && url.search !== "");
  } catch {
    return false;
  }
}

/** Navigates within the single-page shell without reloading the document, preserving legacy-route redirects. */
export function navigateTo(rawHref: string, mode: "push" | "replace" = "push"): void {
  navigateToLocation(rawHref, mode);
}

export interface InAppClickLikeEvent {
  readonly defaultPrevented: boolean;
  readonly button: number;
  readonly metaKey: boolean;
  readonly ctrlKey: boolean;
  readonly shiftKey: boolean;
  readonly altKey: boolean;
  readonly target: EventTarget | null;
  preventDefault(): void;
}

export interface InAppLinkClickOptions {
  readonly fromModule?: Exclude<ProductModuleId, "change">;
}

export function handleInAppLinkClick(
  event: InAppClickLikeEvent,
  options?: InAppLinkClickOptions,
): boolean {
  if (event.defaultPrevented) return false;
  if (event.button !== 0) return false;
  if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return false;
  const target = event.target;
  if (!(target instanceof Element)) return false;
  const anchor = target.closest("a[href]");
  if (!anchor) return false;
  if (anchor.hasAttribute("download")) return false;
  const linkTarget = anchor.getAttribute("target");
  if (linkTarget && linkTarget !== "_self") return false;
  const rawHref = anchor.getAttribute("href");
  if (!rawHref || !isInAppNavigationHref(rawHref)) return false;
  event.preventDefault();

  let targetHref = rawHref;
  if (options?.fromModule) {
    const canonical = canonicalizeAppUrl(rawHref);
    const targetOwner = resolveUrlOwner(canonical);
    if (targetOwner && targetOwner !== options.fromModule && !canonical.searchParams.has("from")) {
      targetHref = withHandoffParams(rawHref, { from: options.fromModule });
    }
  }

  navigateTo(targetHref, "push");
  return true;
}
