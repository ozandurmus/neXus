import { useEffect, useRef, useState, type ReactNode } from "react";
import Box from "@mui/material/Box";
import MuiSkeleton from "@mui/material/Skeleton";

/** A skeleton appears only after this long: a read that finishes sooner never flashes a placeholder. */
export const LOADABLE_SHOW_DELAY_MS = 150;
/** Once a skeleton is on screen it stays at least this long, so it never blinks away. */
export const LOADABLE_MIN_DURATION_MS = 300;

/**
 * The timing of a first load: `showSkeleton` turns on `delayMs` after `loading` begins and, once on, stays on for at
 * least `minMs`. `ready` is the opposite side: the content may be drawn (not loading, and no skeleton still held).
 */
export function useLoadablePhase(loading: boolean, delayMs = LOADABLE_SHOW_DELAY_MS, minMs = LOADABLE_MIN_DURATION_MS): { readonly showSkeleton: boolean; readonly ready: boolean } {
  const [visible, setVisible] = useState(false);
  const shownAt = useRef(0);
  useEffect(() => {
    if (loading) {
      if (visible) return undefined;
      const timer = window.setTimeout(() => { shownAt.current = Date.now(); setVisible(true); }, delayMs);
      return () => window.clearTimeout(timer);
    }
    if (!visible) return undefined;
    const remaining = Math.max(0, minMs - (Date.now() - shownAt.current));
    const timer = window.setTimeout(() => setVisible(false), remaining);
    return () => window.clearTimeout(timer);
  }, [loading, visible, delayMs, minMs]);
  return { showSkeleton: visible, ready: !loading && !visible };
}

/**
 * Placeholder lines. NEVER hatched: the diagonal hatch is reserved for a post-load UNKNOWN, so a loading state can
 * never be mistaken for "the read made no claim". Decorative, so hidden from assistive technology (the live label
 * of `Loadable` carries the state).
 */
export function Skeleton({ rows = 4, rowHeight = 44 }: { readonly rows?: number; readonly rowHeight?: number }) {
  return (
    <Box data-skeleton aria-hidden sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
      {Array.from({ length: rows }, (_, index) => <MuiSkeleton key={index} variant="rounded" animation="pulse" height={rowHeight} />)}
    </Box>
  );
}

/**
 * First-load wrapper. While `loading`: nothing for 150 ms, then a skeleton for at least 300 ms. The `label` is a live
 * status from the first moment (visually hidden), so a screen-reader user hears the load whether or not the skeleton
 * has shown. When the load ends the children replace the skeleton; a failure or empty result is the children's own
 * state panel, not the skeleton's.
 */
export function Loadable({ loading, label, skeleton, delayMs, minMs, children }: {
  readonly loading: boolean;
  readonly label: string;
  readonly skeleton?: ReactNode;
  readonly delayMs?: number;
  readonly minMs?: number;
  readonly children: ReactNode;
}) {
  const { showSkeleton, ready } = useLoadablePhase(loading, delayMs, minMs);
  if (ready) return <>{children}</>;
  return (
    <Box data-loadable="loading">
      <Box role="status" sx={{ position: "absolute", width: 1, height: 1, overflow: "hidden", clip: "rect(0 0 0 0)", whiteSpace: "nowrap" }}>{label}</Box>
      {showSkeleton ? (skeleton ?? <Skeleton />) : null}
    </Box>
  );
}
