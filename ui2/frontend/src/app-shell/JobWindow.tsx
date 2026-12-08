import { useEffect, useState, type ReactNode } from "react";
import Button, { type ButtonProps } from "@mui/material/Button";
import { getJobWindow } from "../auth/adminApi";
import type { JobWindowStatus } from "../contracts/dtos";
import { DISABLED_STYLE } from "../ui-kit/disabledStyle";
import {
  JobWindowContext,
  jobWindowUsable,
  useGate,
  useJobWindow,
  withGateSuffix,
  type Gate,
  type WindowView,
} from "../ui-kit/gateContext";

export {
  JobWindowContext,
  jobWindowUsable,
  useGate,
  useJobWindow,
  withGateSuffix,
  type Gate,
  type JobWindowStatus,
  type WindowView,
};

const unavailable: WindowView = { open: false, label: "Window status unavailable" };
const timeLabel = (iso: string) => new Intl.DateTimeFormat("en-GB", {
  timeZone: "Europe/Istanbul", hour: "2-digit", minute: "2-digit", hourCycle: "h23",
}).format(new Date(iso.replace(/\[.*\]$/, "")));

export function windowView(status: JobWindowStatus, elapsedMs: number): WindowView {
  const open = status.open && Date.parse(status.server_time) + elapsedMs < Date.parse(status.window_end);
  const view: WindowView = { open, label: open ? null : `Next window: ${timeLabel(status.next_window_start)}` };
  return status.admin_window_bypass === true ? { ...view, adminBypass: true } : view;
}

export function JobWindowProvider({ children }: { children: ReactNode }) {
  const [view, setView] = useState<WindowView>(unavailable);
  useEffect(() => {
    let stopped = false;
    let sample: { status: JobWindowStatus; received: number } | null = null;
    const refresh = async () => {
      try {
        const sent = performance.now();
        const status = await getJobWindow();
        if (!stopped) { sample = { status, received: sent }; setView(windowView(status, performance.now() - sent)); }
      } catch { if (!stopped) { sample = null; setView(unavailable); } }
    };
    void refresh();
    const poll = window.setInterval(() => void refresh(), 30_000);
    const tick = window.setInterval(() => {
      if (sample) setView(windowView(sample.status, performance.now() - sample.received));
    }, 1000);
    return () => { stopped = true; window.clearInterval(poll); window.clearInterval(tick); };
  }, []);
  return <JobWindowContext.Provider value={view}>{children}</JobWindowContext.Provider>;
}

/**
 * A window-gated device-job button. With `plane`, a session that does not hold that plane sees it locked with the
 * role reason instead of "Next window" (which would wrongly promise the action opens up at that time).
 */
export function JobButton({ disabled, children, plane, sx, ...props }: ButtonProps & { readonly plane?: string | readonly string[] }) {
  const gate = useGate(plane, { deviceJob: true });
  return (
    <Button {...props} sx={[DISABLED_STYLE, ...(Array.isArray(sx) ? sx : [sx])]} disabled={disabled || gate.locked}>
      {children}{gate.suffix && ` · ${gate.suffix}`}
    </Button>
  );
}
