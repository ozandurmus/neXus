import { createContext, useCallback, useContext, useMemo, useState } from "react";
import type { ReactNode } from "react";

/**
 * "Open in log viewer" (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9): a typed request that a pointer line
 * hands to the device log viewer mounted beside it in the same Logs tab. Pure React context with zero external imports.
 */
export interface LogFocusRequest {
  readonly chunkId: string;
  readonly offset: number;
  readonly source: string | null;
  readonly token: number;
}

export type OpenInLogViewer = (target: { readonly chunk_id: string; readonly offset: number }, source?: string | null) => void;

const OpenContext = createContext<OpenInLogViewer | null>(null);

export function useOpenInLogViewer(): OpenInLogViewer | null {
  return useContext(OpenContext);
}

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
