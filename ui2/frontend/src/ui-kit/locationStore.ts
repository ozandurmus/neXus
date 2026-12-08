import { useEffect, useSyncExternalStore } from "react";

/**
 * Pure browser URL / History observation and query-param mutation primitives for UI kit components
 * (DetailDrawer, Charts). Application route canonicalization is plugged in by app-shell/urlParams.ts.
 */
export const URL_CHANGE_EVENT = "nx:urlchange";

let urlCanonicalizer: ((rawHref: string) => URL) | null = null;

export function registerUrlCanonicalizer(fn: (rawHref: string) => URL): void {
  urlCanonicalizer = fn;
}

export function urlParam(name: string): string | null {
  try {
    return new URLSearchParams(window.location.search).get(name);
  } catch {
    return null;
  }
}

export function writeUrlParams(
  changes: Readonly<Record<string, string | null>>,
  mode: "push" | "replace" = "replace",
): void {
  try {
    const url = new URL(window.location.href);
    for (const [name, value] of Object.entries(changes)) {
      if (value === null || value === "") url.searchParams.delete(name);
      else url.searchParams.set(name, value);
    }
    if (url.toString() === window.location.href) return;
    if (mode === "push") window.history.pushState(null, "", url.toString());
    else window.history.replaceState(null, "", url.toString());
    window.dispatchEvent(new Event(URL_CHANGE_EVENT));
  } catch {
    // Non-browser environment or unsupported History API state.
  }
}

export function navigateToLocation(rawHref: string, mode: "push" | "replace" = "push"): void {
  try {
    const url = urlCanonicalizer ? urlCanonicalizer(rawHref) : new URL(rawHref, window.location.href);
    if (url.toString() === window.location.href) return;
    if (mode === "push") window.history.pushState(null, "", url.toString());
    else window.history.replaceState(null, "", url.toString());
    window.dispatchEvent(new Event(URL_CHANGE_EVENT));
  } catch {
    // Non-browser environment or unsupported URL.
  }
}

export function useUrlParamSync(name: string, onChange: (value: string | null) => void): void {
  useEffect(() => {
    const onUrlChange = () => onChange(urlParam(name));
    window.addEventListener("popstate", onUrlChange);
    window.addEventListener(URL_CHANGE_EVENT, onUrlChange);
    return () => {
      window.removeEventListener("popstate", onUrlChange);
      window.removeEventListener(URL_CHANGE_EVENT, onUrlChange);
    };
  }, [name, onChange]);
}

function subscribeToAddress(onChange: () => void): () => void {
  window.addEventListener("popstate", onChange);
  window.addEventListener(URL_CHANGE_EVENT, onChange);
  return () => {
    window.removeEventListener("popstate", onChange);
    window.removeEventListener(URL_CHANGE_EVENT, onChange);
  };
}

export function useLocationSearch(): string {
  return useSyncExternalStore(subscribeToAddress, () => window.location.search, () => "");
}

export function useLocationPathname(): string {
  return useSyncExternalStore(subscribeToAddress, () => window.location.pathname, () => "/");
}
