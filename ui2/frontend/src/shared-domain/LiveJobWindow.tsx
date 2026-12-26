import { useEffect, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Drawer from "@mui/material/Drawer";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";
import { m3, MONO } from "../theme/m3Theme";
import { getJobLive, type ApiError, type JobLiveLine } from "../auth/adminApi";

const POLL_MS = 1000;
/** From this age on the last line's age is shown as a wait. */
const WAITING_AFTER_S = 10;
const SHOWN_LINES = 2000;

interface Live {
  readonly lines: readonly JobLiveLine[];
  readonly hidden: number;
  readonly state: string;
  readonly ended: boolean;
  readonly lost: boolean;
  readonly refused: string;
  /** Server clock minus browser clock at the last answer. */
  readonly skewMs: number;
}
const EMPTY: Live = { lines: [], hidden: 0, state: "", ended: false, lost: false, refused: "", skewMs: 0 };

/**
 * Asks for the job's new lines once a second while the window is open and the job runs. After a failed request it asks
 * again from the last sequence number it holds, so no line is missed and none is shown twice.
 */
function useJobLive(jobId: string | null): Live {
  const [live, setLive] = useState<Live>(EMPTY);
  useEffect(() => {
    setLive(EMPTY);
    if (!jobId) return;
    let closed = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let after = 0;
    let endSeen = false;
    const ask = async () => {
      let next: number | null = POLL_MS;
      try {
        const view = await getJobLive(jobId, after);
        if (closed) return;
        const fresh = view.lines.filter((line) => line.seq > after);
        if (fresh.length) after = fresh[fresh.length - 1].seq;
        const skewMs = Date.parse(view.serverTime) - Date.now();
        // The job's last line can be written just after its final state: ask once more before stopping.
        const done = view.ended && !view.more && endSeen;
        endSeen = view.ended;
        setLive((current) => {
          const all = fresh.length ? [...current.lines, ...fresh] : current.lines;
          const over = Math.max(0, all.length - SHOWN_LINES);
          return { lines: over ? all.slice(over) : all, hidden: current.hidden + over, state: view.state, ended: done, lost: false, refused: "",
            skewMs: Number.isFinite(skewMs) ? skewMs : 0 };
        });
        next = done ? null : view.more ? 0 : POLL_MS;
      } catch (failure) {
        if (closed) return;
        const status = (failure as ApiError | undefined)?.status;
        if (status === 403 || status === 404) {
          next = null;
          setLive((current) => ({ ...current, refused: status === 403 ? "Your role cannot open the live view of this job." : "This job has no live view for you." }));
        } else {
          setLive((current) => ({ ...current, lost: true }));
        }
      }
      if (next !== null) timer = setTimeout(() => void ask(), next);
    };
    void ask();
    return () => { closed = true; if (timer) clearTimeout(timer); };
  }, [jobId]);
  return live;
}

const clock = (at: string) => {
  const time = new Date(at);
  return Number.isNaN(time.getTime()) ? "--:--:--" : time.toLocaleTimeString("en-GB", { hour12: false });
};

const INK: Record<JobLiveLine["kind"], string> = {
  sent: "#8ecbff", answer: "#b9e6a8", note: "#c9ced6", progress: "#9aa3ae", warning: "#ffd98a", error: "#ff9b9b",
};

/**
 * The live window of one running job, in the look of a terminal: output only, nothing can be typed. Shared by every job
 * that writes live lines. The window scrolls with the output unless the person scrolled up.
 */
export function LiveJobWindow({ jobId, title, onClose }: {
  /** The job to follow; null keeps the window closed. */
  readonly jobId: string | null;
  readonly title: string;
  readonly onClose: () => void;
}) {
  const live = useJobLive(jobId);
  const output = useRef<HTMLDivElement | null>(null);
  const [following, setFollowing] = useState(true);
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => { setFollowing(true); }, [jobId]);
  useEffect(() => {
    if (following && output.current) output.current.scrollTop = output.current.scrollHeight;
  }, [live.lines, following]);
  useEffect(() => {
    if (!jobId || live.ended || live.refused) return;
    const tick = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(tick);
  }, [jobId, live.ended, live.refused]);

  const last = live.lines[live.lines.length - 1];
  const lastMs = last ? Date.parse(last.at) : NaN;
  const age = Number.isFinite(lastMs) ? Math.max(0, Math.floor((now + live.skewMs - lastMs) / 1000)) : undefined;
  const status = live.refused ? live.refused
    : live.ended ? `Job ended: ${live.state}`
    : live.lost ? "Connection lost, the job continues. Trying again."
    : age === undefined ? "Waiting for the first line"
    : age >= WAITING_AFTER_S ? `Waiting: last line ${age} s ago` : `Running: last line ${age} s ago`;

  return <Drawer anchor="right" open={jobId !== null} onClose={onClose}
    PaperProps={{ sx: { width: "min(100vw, 900px)", height: "100vh", bgcolor: m3.scLowest, color: m3.onSurface } }}>
    <Stack sx={{ height: "100%", p: 2, gap: 1.5 }}>
      <Stack direction="row" alignItems="center" spacing={1}>
        <Typography variant="h6" sx={{ flexGrow: 1 }}>{title}</Typography>
        {!following && <Button size="small" onClick={() => setFollowing(true)}>Jump to the newest line</Button>}
        <Button onClick={onClose}>Close</Button>
      </Stack>
      <Typography role="status" variant="caption" sx={{ color: live.lost || live.refused ? m3.criticalInk : m3.onSurfaceVar }}>{status}</Typography>
      <Box ref={output} role="log" aria-label="Job output" aria-live="off" tabIndex={0}
        onScroll={(event) => {
          const box = event.currentTarget;
          setFollowing(box.scrollHeight - box.scrollTop - box.clientHeight < 24);
        }}
        sx={{ overflow: "auto", flex: 1, fontFamily: MONO, fontSize: 13, lineHeight: "18px", whiteSpace: "pre-wrap", overflowWrap: "anywhere",
          bgcolor: "#0f1216", color: INK.note, borderRadius: 1, p: 1.5 }}>
        {live.hidden > 0 && <Box sx={{ color: INK.progress }}>+{live.hidden} more earlier lines not shown</Box>}
        {live.lines.length === 0 && live.ended && <Box sx={{ color: INK.progress }}>No lines were recorded for this job.</Box>}
        {live.lines.map((line) => <Box key={line.seq} data-kind={line.kind} sx={{ color: INK[line.kind] ?? INK.note }}>
          <Box component="span" sx={{ color: INK.progress }}>{clock(line.at)} </Box>
          {line.kind === "warning" ? "WARNING " : line.kind === "error" ? "ERROR " : ""}{line.text}
        </Box>)}
      </Box>
    </Stack>
  </Drawer>;
}
