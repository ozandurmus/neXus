import { rewriteLegacyRoute } from "./legacyRoutes";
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
    pathname === "/compliance" ||
    pathname === "/compliance/" ||
    pathname === "/backups" ||
    pathname === "/backups/" ||
    /^\/devices\/[^/]+$/.test(pathname)
  );
}

/** Resolves an in-app target href and applies legacy-route and `?screen=configuration` redirects without changing canonical URLs. */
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
  if (url.searchParams.get("screen") === "configuration") {
    url.searchParams.set("screen", "inventory");
    if (url.searchParams.get("device_id") || url.searchParams.get("cluster_ref")) {
      url.searchParams.set("tab", "configuration");
    }
  }
  return url;
}

registerUrlCanonicalizer(canonicalizeAppUrl);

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

export function handleInAppLinkClick(event: InAppClickLikeEvent): boolean {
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
  navigateTo(rawHref, "push");
  return true;
}
