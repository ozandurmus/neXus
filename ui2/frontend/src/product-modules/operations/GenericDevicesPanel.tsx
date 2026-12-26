import { useEffect, useMemo, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogContentText from "@mui/material/DialogContentText";
import DialogTitle from "@mui/material/DialogTitle";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import {
  newBusinessHoursAckScope, requestGenericDeviceCheck, requestGenericDeviceRead, type GenericDeviceRow,
} from "../../auth/adminApi";
import { useLocationSearch, writeUrlParams } from "../../app-shell/urlParams";
import { m3 } from "../../theme/m3Theme";
import { describeApiError } from "../../ui-kit/apiErrorText";
import { DataTable } from "../../ui-kit/DataTable";
import { FilterToolbar } from "../../ui-kit/FilterToolbar";
import { PLANE_OPERATIONS, ROLE_LOCK_LABEL, useRoleAllows } from "../../ui-kit/gateContext";
import { M3Button, type CapabilityMenuItem } from "../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../ui-kit/States";
import { nextTableSort, type TableSort, type TableSortState } from "../../ui-kit/tableSort";
import { BulkProgress } from "./generic/BulkProgress";
import { startBulkRun, type BulkRun, type BulkState } from "./generic/bulkRun";
import { TABLE_MIN_WIDTH, genericColumns } from "./generic/columns";
import {
  ACTION_LABELS, SORT_COLUMNS, applyTile, eligibility, kindLabel, orderDevices, refusalFor, searchAndKind, viewFromSearch,
  type BulkAction,
} from "./generic/model";
import { SelectionBar } from "./generic/SelectionBar";
import { Tiles } from "./generic/Tiles";
import { useGenericDevices } from "./generic/useGenericDevices";
import { jobRunning } from "./genericReadWords";

const PAGE_SIZES = [50, 100, 200] as const;

/**
 * Operations > Device health > Generic Devices (PO 2026-12-24): switches, routers, ACI, NetScaler and F5, kept out of Inventory, with
 * whether Overwatch can reach each one. Counted tiles, search, kind filters and sorting (all in the address), one compact row
 * per device and the same three actions for one device or many: the connection check (opens a connection and closes it: no
 * login and no command), the identity confirmation and the read of a Cisco Nexus switch, a Cisco APIC or a NetScaler. The read
 * also runs once a day on its own. Every request is the per-device one, so each device keeps its own admission, job and audit line.
 */
export function GenericDevicesPanel({ pollMs = 3000, refreshMs = 5000 }: { readonly pollMs?: number; readonly refreshMs?: number }) {
  const { data, error, rawError, reload, refresh } = useGenericDevices();
  const view = viewFromSearch(useLocationSearch());
  const canAct = useRoleAllows(PLANE_OPERATIONS);
  const [notice, setNotice] = useState<string | null>(null);
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [size, setSize] = useState<number>(PAGE_SIZES[0]);
  const [page, setPage] = useState({ view: "", offset: 0 });
  const [refreshes, setRefreshes] = useState(0);
  const [run, setRun] = useState<BulkState | null>(null);
  const [leaving, setLeaving] = useState<string | null>(null);
  const handle = useRef<BulkRun | null>(null);
  const held = useRef<{ view: string; order: string[] }>({ view: "", order: [] });

  const devices = useMemo(() => data?.devices ?? [], [data]);
  const running = run !== null && !run.finished;

  // While a job or a check is queued the list refreshes by itself; a bulk run does its own refreshing.
  const busy = devices.some((d) => jobRunning(d) || d.check_requested);
  useEffect(() => {
    if (!busy || running) return undefined;
    const timer = setTimeout(refresh, refreshMs);
    return () => clearTimeout(timer);
  }, [busy, running, data, rawError, refresh, refreshMs]);

  useEffect(() => () => handle.current?.abort(), []);
  useEffect(() => {
    if (!running) return undefined;
    const warn = (event: BeforeUnloadEvent) => { event.preventDefault(); event.returnValue = ""; };
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [running]);

  if (rawError && isRestricted(rawError)) return <RestrictedPanel area="Generic Devices" />;
  if (error && !data) {
    return <StatePanel variant="error" title="Generic Devices could not be read" body={error}
      action={<M3Button emphasis="outlined" onClick={refresh}>Retry</M3Button>} />;
  }
  if (!data) return <Typography role="status" sx={{ p: 2 }}>Loading Generic Devices…</Typography>;

  const narrowed = searchAndKind(devices, view.q, view.kind);
  const matching = applyTile(narrowed, view.tile);
  // The order is taken when the view changes or on Refresh, so a row does not jump while its job ends under the reader.
  const viewKey = JSON.stringify([view.q, view.kind, view.tile, view.sort]);
  const orderKey = `${viewKey}|${refreshes}`;
  const fresh = orderDevices(matching, view.sort).map((d) => d.device_id);
  if (held.current.view !== orderKey) held.current = { view: orderKey, order: fresh };
  else held.current.order = [...held.current.order, ...fresh.filter((id) => !held.current.order.includes(id))];
  const byId = new Map(matching.map((d) => [d.device_id, d]));
  const shown = held.current.order.flatMap((id) => byId.get(id) ?? []);
  const lastOffset = Math.max(0, Math.floor((shown.length - 1) / size) * size);
  const offset = Math.min(page.view === viewKey ? page.offset : 0, lastOffset);

  const chosen: GenericDeviceRow[] = [...shown.filter((d) => selected.has(d.device_id)),
    ...devices.filter((d) => selected.has(d.device_id) && !byId.has(d.device_id))];
  const shownSelected = shown.filter((d) => selected.has(d.device_id)).length;
  const selection = {
    selected,
    toggle: (deviceId: string) => setSelected((before) => {
      const next = new Set(before);
      if (!next.delete(deviceId)) next.add(deviceId);
      return next;
    }),
    all: shownSelected === 0 ? "none" as const : shownSelected === shown.length ? "every" as const : "some" as const,
    toggleAll: () => setSelected((before) => {
      const next = new Set(before);
      const every = shown.every((d) => next.has(d.device_id));
      for (const d of shown) if (every) next.delete(d.device_id); else next.add(d.device_id);
      return next;
    }),
  };

  const open = (deviceId: string) => (running ? setLeaving(deviceId) : openDevice(deviceId));

  const single = async (action: BulkAction, deviceId: string) => {
    try {
      if (action === "check") {
        const answer = await requestGenericDeviceCheck(deviceId);
        setNotice(answer.outcome === "ALREADY_REQUESTED"
          ? "A check of this device is already waiting. The list refreshes by itself."
          : "Check requested. The list refreshes by itself.");
      } else {
        const answer = await requestGenericDeviceRead(deviceId);
        const d = devices.find((row) => row.device_id === deviceId);
        // Contract 4.3: the person is warned, not refused.
        const warning = d?.login_held || d?.login_refused ? " A further refused login counts against the account." : "";
        setNotice(`${answer.outcome === "CONFIRM_REQUESTED" ? "Identity confirmation started" : "Read started"}. The list refreshes by itself.${warning}`);
      }
      refresh();
    } catch (err) {
      setNotice(`${action === "check" ? "The check was not requested" : "The read was not started"}: ${describeApiError(err)}`);
    }
  };

  const rowMenu = (d: GenericDeviceRow): CapabilityMenuItem[] => [
    ...(["check", "confirm", "read"] as const).map((action) => ({
      label: action === "check" ? "Check now" : ACTION_LABELS[action],
      disabledReason: (canAct ? refusalFor(action, d) : ROLE_LOCK_LABEL) ?? undefined,
      onSelect: () => void single(action, d.device_id),
    })),
    { label: "Open", dividerBefore: true, onSelect: () => open(d.device_id) },
  ];

  const start = (action: BulkAction) => {
    const scope = newBusinessHoursAckScope();
    const runId = crypto.randomUUID();
    setNotice(null);
    handle.current?.abort();
    handle.current = startBulkRun({
      action,
      devices: eligibility(action, chosen).can.map((d) => ({ deviceId: d.device_id, name: d.name ?? "UNKNOWN name", vendor: d.vendor,
        loginAccount: d.login_account ?? null, lastLoginAt: d.last_login_at ?? null })),
      send: (deviceId) => (action === "check" ? requestGenericDeviceCheck(deviceId, scope)
        : requestGenericDeviceRead(deviceId, scope, runId)),
      reload: async () => (await reload()).devices,
      wait: () => new Promise((resolve) => setTimeout(resolve, pollMs)),
      onChange: setRun,
    });
  };

  const sort = urlSort(view.sort);
  const kinds = [...new Set([...devices.map((d) => d.vendor), ...(view.kind ? [view.kind] : [])])]
    .sort((a, b) => kindLabel(a).localeCompare(kindLabel(b)));

  return (
    <Stack spacing={1.5} data-testid="generic-devices-panel">
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
        {`Switches, routers, ACI, NetScaler and F5. Each enabled device gets one connection check every ${data.check_interval_minutes} minutes: a connection is opened and closed, with no login and no command. Two failed checks in a row turn a device to "not reachable". A confirmed Cisco Nexus switch, Cisco APIC or NetScaler is read once a day at 06:00 (Europe/Istanbul) and when someone starts it here; its data is stale 24 hours after a missed scheduled read. A draft F5 can be confirmed here; its unit identity stays UNKNOWN and it has no regular or scheduled read yet.`}
      </Typography>
      <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography variant="body2" data-testid="generic-count">
          {`${data.total} generic device${data.total === 1 ? "" : "s"}`}
          {shown.length !== devices.length ? `, ${shown.length} shown` : ""}
        </Typography>
        <M3Button emphasis="outlined" onClick={() => { setRefreshes((n) => n + 1); refresh(); }}>Refresh</M3Button>
      </Stack>
      {error && <Typography role="status" variant="body2">{`The list could not be refreshed (${error}); it shows the last answer.`}</Typography>}
      {notice && <Typography role="status" variant="body2">{notice}</Typography>}
      {devices.length === 0 ? (
        <StatePanel variant="empty" title="No generic device" body="No switch, router, ACI, NetScaler or F5 device is registered." />
      ) : (
        <>
          <Tiles devices={narrowed} selected={view.tile} onSelect={(tile) => writeUrlParams({ gd_tile: tile === "all" ? null : tile })} />
          <FilterToolbar ariaLabel="Search and filter generic devices"
            search={{ label: "Search", placeholder: "Name, address or vendor", value: view.q, onChange: (q) => writeUrlParams({ gd_q: q }) }}
            filters={[{
              id: "kind", label: "Kind", kind: "chips", value: view.kind, defaultValue: "",
              options: [{ value: "", label: "All kinds" }, ...kinds.map((k) => ({ value: k, label: kindLabel(k) }))],
              onChange: (kind) => writeUrlParams({ gd_kind: kind }),
            }]} />
          {run && <BulkProgress run={run} onStop={() => handle.current?.stop()} onClose={() => setRun(null)} />}
          {chosen.length > 0 && (
            <SelectionBar devices={chosen} hidden={chosen.length - shownSelected} running={running}
              onClear={() => setSelected(new Set())} onStart={start} />
          )}
          <Box sx={{ overflowX: "auto" }}>
            <Box sx={{ minWidth: TABLE_MIN_WIDTH }}>
              <DataTable<GenericDeviceRow> ariaLabel="Generic devices" testId="generic-table" maxHeight="70vh" fitColumns
                columns={genericColumns(selection, open)} rows={shown.slice(offset, offset + size)} rowKey={(d) => d.device_id}
                actions={rowMenu} onRowClick={(d) => open(d.device_id)} sort={sort}
                emptyText="No device matches the search and filters."
                page={{ offset, size, total: shown.length, noun: "devices", sizes: PAGE_SIZES, onSize: setSize,
                  onPage: (next) => setPage({ view: viewKey, offset: next }) }} />
            </Box>
          </Box>
        </>
      )}
      <Dialog open={leaving !== null} onClose={() => setLeaving(null)} maxWidth="xs" fullWidth aria-labelledby="generic-leave-title">
        <DialogTitle id="generic-leave-title">Leave the list?</DialogTitle>
        <DialogContent>
          <DialogContentText>A run is going on. What is already queued goes on; nothing more is sent after you leave.</DialogContentText>
        </DialogContent>
        <DialogActions>
          <M3Button emphasis="text" onClick={() => setLeaving(null)}>Stay</M3Button>
          <M3Button emphasis="filled" onClick={() => { if (leaving) openDevice(leaving); }}>Leave</M3Button>
        </DialogActions>
      </Dialog>
    </Stack>
  );
}

/** The page of one device, at its own address. */
function openDevice(deviceId: string): void {
  writeUrlParams({ generic_device: deviceId }, "push");
}

/** The table's sort state, held in the address instead of the component. */
function urlSort(current: TableSort | null): TableSortState<GenericDeviceRow> {
  const write = (next: TableSort | null) => writeUrlParams({ gd_sort: next ? `${next.key}:${next.direction}` : null });
  const first = (key: string) => SORT_COLUMNS.find((c) => c.key === key)?.firstDirection ?? "asc";
  const toggle = (key: string) => write(nextTableSort(current, key, first(key)));
  return {
    sort: current,
    setSort: write,
    toggle,
    apply: (rows) => orderDevices(rows, current),
    header: (key) => {
      const active = current?.key === key;
      return { active, direction: active ? current.direction : first(key), firstDirection: first(key),
        sortDirection: active ? current.direction : false, onClick: () => toggle(key) };
    },
  };
}
