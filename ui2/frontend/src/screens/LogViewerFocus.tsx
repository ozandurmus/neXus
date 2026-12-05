import { createContext, useCallback, useContext, useMemo, useState } from "react";
import type { ReactNode } from "react";

/**
 * "Open in log viewer" (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9): a typed request that a pointer line (a finding's
 * evidence line) hands to the device log viewer that sits beside it in the same Logs tab.
 *
 *  - The request is only a place: a chunk id, a byte offset (a line start) and, when the finding says it, the source key. It carries
 *    no text and no read: the viewer reads the page through the same masked path as always.
 *  - A scope belongs to one device's Logs tab. A pointer outside any scope (the fleet screens have no viewer) gets no button, and
 *    a pointer in one scope never moves the viewer of another (another cluster member).
 *  - Every request has a new `token`, so a second click on the same line focuses again.
 */
export interface LogFocusRequest {
  readonly chunkId: string;
  readonly offset: number;
  readonly source: string | null;
  readonly token: number;
}

export type OpenInLogViewer = (target: { readonly chunk_id: string; readonly offset: number }, source?: string | null) => void;

const OpenContext = createContext<OpenInLogViewer | null>(null);

/** The opener of the enclosing scope, or null where no log viewer is mounted beside the pointer. */
export function useOpenInLogViewer(): OpenInLogViewer | null {
  return useContext(OpenContext);
}

/** Holds the one pending request of a Logs tab; the viewer takes it (`onFocusHandled`) once it has accepted it. */
export function LogViewerFocusScope({ children }: {
  readonly children: (scope: { readonly focus: LogFocusRequest | null; readonly onFocusHandled: () => void }) => ReactNode;
}) {
  const [focus, setFocus] = useState<LogFocusRequest | null>(null);
  const [token, setToken] = useState(0);
  const open = useCallback<OpenInLogViewer>((target, source) => {
    const next = token + 1;
    setToken(next);
    setFocus({ chunkId: target.chunk_id, offset: target.offset, source: source ?? null, token: next });
  }, [token]);
  const onFocusHandled = useCallback(() => setFocus(null), []);
  const scope = useMemo(() => ({ focus, onFocusHandled }), [focus, onFocusHandled]);
  return <OpenContext.Provider value={open}>{children(scope)}</OpenContext.Provider>;
}
