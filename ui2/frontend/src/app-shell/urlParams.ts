import { isAdminCanonicalPage, withHandoffParams } from "../contracts/links";
import type { ProductModuleId } from "../contracts/modules";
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
import { rewriteToCanonicalUrl } from "./legacyRoutes";

export {
  URL_CHANGE_EVENT,
  urlParam,
  useLocationPathname,
  useLocationSearch,
  useUrlParamSync,
  writeUrlParams,
};

/** True when `pathname` is a canonical Schema v1 SPA path or a legacy path route (`/devices/<id>`, `/compliance`, `/backups`). */
export function isSpaPathRoute(pathname: string): boolean {
  const clean = pathname.length > 1 && pathname.endsWith("/") ? pathname.slice(0, -1) : pathname;
  if (clean === "/home" || clean === "/reports" || clean === "/compliance" || clean === "/backups") {
    return true;
  }
  const adminMatch = /^\/admin\/([^/]+)$/.exec(clean);
  if (adminMatch && isAdminCanonicalPage(adminMatch[1])) {
    return true;
  }
  if (/^\/m\/(inventory|policy|operations|recovery|change)(?:\/|$)/.test(clean)) {
    return true;
  }
  if (
    /^\/devices\/[^/]+$/.test(clean)
    && clean !== "/devices/add-single"
    && clean !== "/devices/inventory"
  ) {
    return true;
  }
  return false;
}

function isLegacyRootQueryHref(rawHref: string): boolean {
  if (!rawHref.startsWith("?")) return false;
  const hashIdx = rawHref.indexOf("#");
  const queryPart = hashIdx >= 0 ? rawHref.slice(0, hashIdx) : rawHref;
  const params = new URLSearchParams(queryPart);
  return params.has("screen") || params.has("preview") || params.has("job");
}

/**
 * Resolves an in-app target href and permanently rewrites legacy query-string (`?screen=...`, `?job=...`)
 * and legacy path (`/`, `/devices/<id>`, `/compliance`, `/backups`) addresses to their canonical Schema v1 URLs.
 */
export function canonicalizeAppUrl(rawHref: string): URL {
  const baseHref =
    isLegacyRootQueryHref(rawHref) && isSpaPathRoute(window.location.pathname)
      ? `${window.location.origin}/`
      : window.location.href;
  const parsed = new URL(rawHref, baseHref);
  const resolved = rewriteToCanonicalUrl(parsed.pathname, parsed.search, parsed.hash);
  return new URL(resolved.href, parsed.origin);
}

registerUrlCanonicalizer(canonicalizeAppUrl);

/** Resolves the target `ProductModuleId` owner of an in-app URL, for automatic cross-module `&from=` tagging. */
export function resolveUrlOwner(url: URL): Exclude<ProductModuleId, "change"> | null {
  if (url.searchParams.has("preview")) return null;
  const resolved = rewriteToCanonicalUrl(url.pathname, url.search, url.hash);
  return resolved.owner === "change" ? null : resolved.owner;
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
    if (url.pathname.startsWith("/api/")) return false;
    if (trimmed.startsWith("?")) return true;
    return (
      url.pathname === "/"
      || isSpaPathRoute(url.pathname)
      || (url.pathname === window.location.pathname && url.search !== "")
    );
  } catch {
    return false;
  }
}

/** Navigates within the single-page shell without reloading the document, applying canonical Schema v1 rewrites. */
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
