import { useEffect, useRef, useState, type MouseEvent } from "react";
import Box from "@mui/material/Box";
import IconButton from "@mui/material/IconButton";
import Popover from "@mui/material/Popover";
import Tooltip from "@mui/material/Tooltip";
import Typography from "@mui/material/Typography";
import { listNotifications, markNotificationsRead, responsesAreMasked } from "../auth/adminApi";
import type { ConfigurationNotificationView } from "../modules/platform-shared/api";
import { m3 } from "../theme/m3Theme";
import { Icon } from "../ui-kit/Icon";
import { M3Button, StatusChip } from "../ui-kit/M3Widgets";
import {
  FEED_CAPPED, FEED_EMPTY, FEED_SCOPE, FEED_UNKNOWN, MARK_ALL_SCOPE, READ_STATE_SCOPE, badgeLabel, isCapped, kindWords, markFailureWord,
  markedWords, pathSummary, relativeAge, unreadRows,
} from "./notificationFeedModel";
import { useFetchOnMount } from "../ui-kit/useFetchOnMount";

type Outcome = { readonly kind: "none" } | { readonly kind: "pending" } | { readonly kind: "done"; readonly words: string } | { readonly kind: "failed"; readonly words: string };

function FeedRow({ row, canMark, busy, onMark }: {
  readonly row: ConfigurationNotificationView; readonly canMark: boolean; readonly busy: boolean; readonly onMark: (id: string) => void;
}) {
  const unread = row.read_at === null;
  const paths = pathSummary(row.override_paths);
  const now = Date.now();
  return (
    <Box component="li" data-notification-id={row.notification_id} data-unread={unread ? "true" : "false"}
      sx={{ display: "flex", gap: 1.25, alignItems: "flex-start", py: 1, borderTop: `1px solid ${m3.outlineVar}`, listStyle: "none" }}>
      <Box component="span" role={unread ? "img" : undefined} aria-label={unread ? "Unread" : undefined} aria-hidden={unread ? undefined : true}
        sx={{ mt: 0.75, width: 8, height: 8, borderRadius: "50%", flexShrink: 0, bgcolor: unread ? m3.primary : "transparent" }} />
      <Box sx={{ minWidth: 0, flex: 1, display: "flex", flexDirection: "column", gap: 0.25 }}>
        <Typography component="span" sx={{ fontSize: 12, fontWeight: 600, color: m3.onSurfaceVar }}>{kindWords(row.kind)}</Typography>
        <Typography component="span" sx={{ fontSize: 14, color: m3.onSurface, overflowWrap: "anywhere" }}>{row.summary}</Typography>
        <Typography component="span" sx={{ fontSize: 12, color: m3.onSurfaceVar, overflowWrap: "anywhere" }}>
          {paths.count}{paths.shown.length > 0 ? `: ${paths.shown.join(", ")}` : ""}{paths.more ? ` ${paths.more}` : ""}
        </Typography>
        <Typography component="span" sx={{ fontSize: 12, color: m3.onSurfaceVar }}>
          <Tooltip title={row.created_at}><span>{relativeAge(row.created_at, now)}</span></Tooltip>
          {unread ? null : <>{" · Read "}<Tooltip title={row.read_at ?? ""}><span>{relativeAge(row.read_at ?? "", now)}</span></Tooltip></>}
        </Typography>
      </Box>
      {unread && canMark ? <M3Button emphasis="text" disabled={busy} onClick={() => onMark(row.notification_id)}>Mark read</M3Button> : null}
    </Box>
  );
}

/**
 * The notification feed of the rail footer: the bell is a button that opens a list of the newest notifications (the server's
 * cap is 50), with the unread count as a badge. A session that may write is offered "Mark read" per row and "Mark all read";
 * nothing is offered to a masked (aiview) session, which can never write. No role token is read: the server decides each write
 * and a refusal is printed in words. The read state is one per installation (the table has no user column), and the popover
 * says so. The badge counts the loaded rows only, and says `50+` when all 50 loaded rows are unread.
 */
export function NotificationFeed() {
  const { data, error, refresh } = useFetchOnMount(
    () => listNotifications().then((result) => result.notifications ?? []),
    () => "",
  );
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const [outcome, setOutcome] = useState<Outcome>({ kind: "none" });
  const inFlight = useRef(false);
  const mounted = useRef(true);
  useEffect(() => () => { mounted.current = false; }, []);

  const rows = data ?? [];
  const unknown = data === null && error !== null;
  const badge = unknown ? "?" : badgeLabel(rows);
  const unread = unreadRows(rows).length;
  const masked = responsesAreMasked();
  const busy = outcome.kind === "pending";

  const write = async (request: { readonly notification_ids: readonly string[] } | { readonly all: true }) => {
    if (inFlight.current) return;
    inFlight.current = true;
    setOutcome({ kind: "pending" });
    try {
      const answer = await markNotificationsRead(request);
      inFlight.current = false;
      if (!mounted.current) return;
      setOutcome({ kind: "done", words: markedWords(answer) });
    } catch (failure) {
      inFlight.current = false;
      if (mounted.current) setOutcome({ kind: "failed", words: markFailureWord(failure) });
      return;
    }
    refresh();
  };

  const open = (event: MouseEvent<HTMLElement>) => {
    setAnchor(event.currentTarget);
    setOutcome({ kind: "none" });
    refresh();
  };

  return (
    <>
      <Tooltip title="Notifications">
        <IconButton aria-label="Notifications" aria-haspopup="dialog" aria-expanded={Boolean(anchor)} size="small" onClick={open}
          data-notification-bell sx={{ color: m3.onSurfaceVar, gap: 0.5, borderRadius: "16px" }}>
          <Icon name="bell" size={18} />
          {badge ? <StatusChip tone="warn" label={badge} dense title={unknown ? FEED_UNKNOWN : undefined} /> : null}
        </IconButton>
      </Tooltip>
      <Popover open={Boolean(anchor)} anchorEl={anchor} onClose={() => setAnchor(null)}
        anchorOrigin={{ vertical: "top", horizontal: "left" }} transformOrigin={{ vertical: "bottom", horizontal: "left" }}
        slotProps={{ paper: { role: "dialog", "aria-label": "Notifications", sx: { width: 380, maxWidth: "calc(100vw - 24px)", maxHeight: "70vh" } } as object }}>
        <Box sx={{ p: 2, display: "flex", flexDirection: "column", gap: 0.75, color: m3.onSurface }}>
          <Typography sx={{ fontWeight: 600 }}>Notifications</Typography>
          {unknown ? <Typography role="alert" sx={{ fontSize: 14, color: m3.error }}>{FEED_UNKNOWN}</Typography> : null}
          {data === null && !unknown ? <Typography role="status" sx={{ fontSize: 14 }}>Loading notifications…</Typography> : null}
          {data !== null && rows.length === 0 ? <Typography sx={{ fontSize: 14 }}>{FEED_EMPTY}</Typography> : null}
          {rows.length > 0 ? (
            <>
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
                {unread} unread. {FEED_SCOPE}{isCapped(rows) ? ` ${FEED_CAPPED}.` : ""}
              </Typography>
              <Box component="ul" aria-label="Notification list" sx={{ m: 0, p: 0, overflowY: "auto" }}>
                {rows.map((row) => <FeedRow key={row.notification_id} row={row} canMark={!masked} busy={busy} onMark={(id) => void write({ notification_ids: [id] })} />)}
              </Box>
              {!masked ? (
                <Box sx={{ display: "flex", flexDirection: "column", gap: 0.5, alignItems: "flex-start", borderTop: `1px solid ${m3.outlineVar}`, pt: 1 }}>
                  {unread > 0 ? <M3Button emphasis="outlined" disabled={busy} onClick={() => void write({ all: true })}>Mark all read</M3Button> : null}
                  <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{READ_STATE_SCOPE}{isCapped(rows) ? ` ${MARK_ALL_SCOPE}` : ""}</Typography>
                </Box>
              ) : null}
            </>
          ) : null}
          {outcome.kind === "pending" ? <Typography variant="caption" role="status">Marking…</Typography> : null}
          {outcome.kind === "done" ? <Typography variant="caption" role="status" sx={{ fontWeight: 600 }}>{outcome.words}</Typography> : null}
          {outcome.kind === "failed" ? <Typography variant="caption" role="alert" sx={{ color: m3.error }}>{outcome.words}</Typography> : null}
        </Box>
      </Popover>
    </>
  );
}
