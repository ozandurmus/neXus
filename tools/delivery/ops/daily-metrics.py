#!/usr/bin/env python3
"""Daily delivery metrics from the runner logs (PO 2026-11-24: compare every day with the 11-23/11-24 baseline).

Usage: python3 daily-metrics.py [YYYY-MM-DD ...]   (default: the last 3 days)
       python3 daily-metrics.py --write-wip-limit   (lane-runner.sh, once a day)
       python3 daily-metrics.py --slow <entry.ship> ...   (ship-runner.sh, per shipped batch)
Reads $NEXUS_OPS_STATE/logs/ship-runner.log and lane-runner.log (default ~/Codo/ops-scripts). Counts only; no identifiers.
Stage lead times (PO decision record 2026-12-02 policy 6): every ship entry carries queued_at, harness_done_at,
review_done_at (reviewed items), batch_start_at and live_at; the shipped entries in ship-queue/done/ give per day the
median and p75 of harness, review, queue_wait, batch and total (minutes).
Slow items (PO 2026-12-24: live in 45 minutes): --slow prints one ALERT SLOW line per shipped entry that took longer than
lead_time_target_min (default 45) from the lane's first start in lane-runner.log to live, with the minutes per stage. The
stamps above begin when a lane ends, so the lane's own time was in no metric. It warns; it never holds anything.
WIP limit (decision (4)): --write-wip-limit measures the ship capacity of the last 24 h -- items live per hour of ship
work, the hours being the union of the [batch_start_at, live_at] intervals -- and writes N = round(capacity x
wip_capacity_hours), never below wip_floor, to ship-queue/WIP_LIMIT (first line N, second line how it was computed).
Versioned copy (tools/delivery/ops, 2026-11-24 review): also counts first BLOCKs returned to the author lane
(review_returned) and lane ALERT lines (lane_alerts: held, failed, worktree failed twice); a missing log counts as empty.
Workloads rolled per deploy (module map step 1, 2026-12-02; target median 1-2): ship-runner.sh logs one
"DEPLOY batch/<id>: <n>/<all> ..." line per deploy; deploys counts them, workloads_median is the median n.
"""
import os
import collections
import datetime as dt
import re
import statistics
import sys
from pathlib import Path

STATE = Path(os.environ.get("NEXUS_OPS_STATE") or Path.home() / "Codo/ops-scripts")
L = STATE / "logs"
SQ = STATE / "ship-queue"
STAMP_FORMAT = "%Y-%m-%dT%H:%M:%S%z"
STAGES = ("harness", "review", "queue_wait", "batch", "total")
NAME_PREFIX = re.compile(r"^([0-9]{8}-[0-9]{4}-G[0-9]+-D[0-9]+-|[0-9]{1,5}-)")
PRODUCT = {"p1", "ui", "frontend", "java", "docs", "debt", "ci"}


def kind(name: str) -> str:
    rest = NAME_PREFIX.sub("", name)
    head = rest.split("-", 1)[0]
    return {"state": "state-sync"}.get(head, head)


def fail_class(text: str) -> str:
    t = text.lower()
    if "image_build" in t:
        return "preview-build"
    if "unit tests did not pass" in t:
        return "unit-tests"
    if "still pending" in t:
        return "ci-pending"
    if "checks failed" in t:
        return "ci-check"
    if "graphql" in t or "connection reset" in t or "not merged (" in t:
        return "github-api"
    if "nothing to ship" in t:
        return "nothing-to-ship"
    if "preview e2e" in t and "fail" in t:
        return "preview-e2e"
    if "rebase" in t or "conflict" in t:
        return "conflict"
    return "other"


def read_lines(name: str) -> list:
    try:
        return (L / name).read_text(errors="replace").splitlines()
    except OSError:
        return []


def day_metrics(day: str) -> dict:
    m = collections.Counter()
    fails = collections.Counter()
    start, durations, workloads = {}, [], []
    for line in read_lines("ship-runner.log"):
        if not line.startswith(day):
            continue
        d = re.match(r"\S+ \S+ DEPLOY batch/\S+: ([0-9]+)/([0-9]+) ", line)
        if d:
            workloads.append(int(d.group(1)))
            continue
        g = re.match(r"(\S+ \S+) (SHIPPING|SHIPPED|FAILED) batch/(\S+?):(.*)", line)
        if g:
            t = dt.datetime.strptime(g.group(1), "%Y-%m-%d %H:%M:%S")
            if g.group(2) == "SHIPPING":
                start[g.group(3)] = t
                m["batches_started"] += 1
            elif g.group(2) == "SHIPPED":
                m["batches_shipped"] += 1
                m["items_shipped"] += len(re.sub(r"\(.*?\)", "", g.group(4)).split())
                if g.group(3) in start:
                    durations.append((t - start[g.group(3)]).total_seconds() / 60)
            else:
                m["batches_failed"] += 1
                fails[fail_class(g.group(4))] += 1
        for tag, key in ((" HELD ", "held"), (" B-REVIEW BLOCK ", "review_block"), (" B-REVIEW RETURNED ", "review_returned"), (" B-REVIEW PASS ", "review_pass"),
                         (" CONFLICT ", "conflict"), (" queued lane ", "runner_queued_lanes")):
            if tag in line:
                m[key] += 1
    kinds = collections.Counter()
    for line in read_lines("lane-runner.log"):
        if not line.startswith(day):
            continue
        g = re.search(r" started L\S+ #\d+ (\S+)", line)
        if g:
            kinds[kind(g.group(1))] += 1
        if re.search(r" done .*exit=[12] ", line) or "FAST FAIL" in line:
            m["lane_errors"] += 1
        if " HELD " in line:
            m["lane_held"] += 1
        if " ALERT " in line:
            m["lane_alerts"] += 1
    starts = sum(kinds.values())
    pct = lambda n: round(100 * n / starts) if starts else 0  # noqa: E731
    attempts = m["batches_shipped"] + m["batches_failed"]
    return {
        "day": day,
        "lane_starts": starts,
        "product_pct": pct(sum(v for k, v in kinds.items() if k in PRODUCT)),
        "rework_pct": pct(kinds["fix"] + kinds["port"]),
        "sync_pct": pct(kinds["state-sync"]),
        "refill_pct": pct(kinds["refill"]),
        "batches_shipped": m["batches_shipped"],
        "items_shipped": m["items_shipped"],
        "ship_fail_pct": round(100 * m["batches_failed"] / attempts) if attempts else 0,
        "ci_only_fails": fails["ci-check"] + fails["ci-pending"],
        "held": m["held"],
        "review_block": m["review_block"],
        "review_returned": m["review_returned"],
        "lane_alerts": m["lane_alerts"],
        "conflicts": m["conflict"],
        "lane_errors": m["lane_errors"],
        "ship_median_min": round(statistics.median(durations), 1) if durations else None,
        "deploys": len(workloads),
        "workloads_median": statistics.median(workloads) if workloads else None,
        "fail_classes": dict(fails),
    }


def setting(key: str, default: str) -> str:
    """As ops_setting in ops_lib.sh: NEXUS_<KEY>, then the delivery settings file's last key= line, then the default."""
    value = os.environ.get("NEXUS_" + key.upper(), "").strip()
    if value:
        return value
    path = Path(os.environ.get("NEXUS_DELIVERY_SETTINGS") or STATE / "delivery-settings.conf")
    try:
        for line in path.read_text(errors="replace").splitlines():
            if line.startswith(key + "="):
                value = line.split("=", 1)[1].strip()
    except OSError:
        pass
    return value or default


def parse_stamp(text: str):
    try:
        return dt.datetime.strptime(text.strip(), STAMP_FORMAT)
    except ValueError:
        return None


def entry_stamps(path: Path) -> dict:
    """key -> every parsed timestamp of that key, in file order (a retried item has several batch_start_at)."""
    stamps = collections.defaultdict(list)
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return stamps
    for line in lines:
        key, _, value = line.partition("=")
        if key.endswith("_at"):
            when = parse_stamp(value)
            if when is not None:
                stamps[key].append(when)
    return stamps


def item_stages(stamps: dict) -> dict:
    """stage -> minutes for one shipped item; a stage whose timestamps are missing or out of order is left out."""
    def first(key):
        return stamps[key][0] if stamps.get(key) else None

    def last(key):
        return stamps[key][-1] if stamps.get(key) else None
    queued, harness, review = first("queued_at"), last("harness_done_at"), last("review_done_at")
    batch_first, batch_last, live = first("batch_start_at"), last("batch_start_at"), last("live_at")
    ready = review or harness or queued
    spans = {"harness": (queued, harness), "review": (harness, review), "queue_wait": (ready, batch_first),
             "batch": (batch_last, live), "total": (queued, live)}
    out = {}
    for stage, (a, b) in spans.items():
        if a is not None and b is not None and b >= a:
            out[stage] = (b - a).total_seconds() / 60
    return out


def p75(values: list) -> float:
    data = sorted(values)
    if len(data) == 1:
        return data[0]
    return statistics.quantiles(data, n=4, method="inclusive")[2]


def shipped_items(sq: Path = None) -> list:
    """(live_at, stamps) of every shipped entry (ship-queue/done/*.ship) that carries live_at."""
    rows = []
    for path in sorted((sq or SQ).joinpath("done").glob("*.ship")):
        stamps = entry_stamps(path)
        if stamps.get("live_at"):
            rows.append((stamps["live_at"][-1], stamps))
    return rows


def stage_metrics(day: str, sq: Path = None) -> dict:
    """stage -> (items, median, p75) in minutes for the items that went live on `day` (the stamp's own date)."""
    per_stage = collections.defaultdict(list)
    for live, stamps in shipped_items(sq):
        if live.date().isoformat() != day:
            continue
        for stage, minutes in item_stages(stamps).items():
            per_stage[stage].append(minutes)
    return {stage: (len(v), round(statistics.median(v), 1), round(p75(v), 1)) for stage, v in per_stage.items() if v}


def ship_capacity(now: dt.datetime, sq: Path = None, window_h: float = 24.0):
    """(items per hour of ship work, items, busy hours) over the last `window_h` hours; None when nothing went live."""
    start = now - dt.timedelta(hours=window_h)
    spans = []
    for live, stamps in shipped_items(sq):
        if not (start < live <= now) or not stamps.get("batch_start_at"):
            continue
        begin = stamps["batch_start_at"][-1]
        if begin <= live:
            spans.append((max(begin, start), live))
    if not spans:
        return None
    busy, cur_a, cur_b = 0.0, None, None
    for a, b in sorted(spans):
        if cur_b is None or a > cur_b:
            if cur_b is not None:
                busy += (cur_b - cur_a).total_seconds()
            cur_a, cur_b = a, b
        else:
            cur_b = max(cur_b, b)
    busy += (cur_b - cur_a).total_seconds()
    hours = busy / 3600
    if hours <= 0:
        return None
    return len(spans) / hours, len(spans), hours


def wip_limit(capacity, hours: float, floor: int) -> int:
    if capacity is None:
        return floor
    return max(floor, int(round(capacity[0] * hours)))


def stamped_items(sq: Path = None) -> int:
    """Shipped entries that carry the stamps ship capacity is measured from (batch_start_at and live_at)."""
    return sum(1 for _, stamps in shipped_items(sq) if stamps.get("batch_start_at"))


def write_wip_limit(now: dt.datetime = None, sq: Path = None):
    """Write ship-queue/WIP_LIMIT from the measured capacity; returns the limit, or None when nothing was written.

    Review 2026-12-02: on day one no entry carries stage timestamps, and writing the floor (3) then would stop lane refill
    on the first busy hour. Until wip_min_stamped_items (default 20) shipped items carry the stamps, and on a day nothing
    stamped went live, the file is left as it is: the previous measured limit, else wip_limit/wip_default (ops_lib.sh)."""
    sq = sq or SQ
    now = now or dt.datetime.now().astimezone()
    try:
        need = int(setting("wip_min_stamped_items", "20"))
    except ValueError:
        need = 20
    have = stamped_items(sq)
    if have < need:
        print("WIP_LIMIT kept (%d of %d shipped items carry stage timestamps)" % (have, need))
        return None
    try:
        hours = float(setting("wip_capacity_hours", "2"))
    except ValueError:
        hours = 2.0
    try:
        floor = int(setting("wip_floor", "3"))
    except ValueError:
        floor = 3
    cap = ship_capacity(now, sq)
    if cap is None:
        print("WIP_LIMIT kept (no shipped item with stage timestamps in the last 24 h)")
        return None
    n = wip_limit(cap, hours, floor)
    how = ("capacity_items_per_hour=%.2f items=%d busy_h=%.2f" % cap) if cap else "no shipped item with stage timestamps in the last 24 h"
    sq.mkdir(parents=True, exist_ok=True)
    tmp = sq / ".WIP_LIMIT.tmp"
    tmp.write_text("%d\n%s hours=%s floor=%d computed_at=%s\n" % (n, how, hours, floor, now.strftime(STAMP_FORMAT)))
    tmp.replace(sq / "WIP_LIMIT")
    print("WIP_LIMIT %d (%s)" % (n, how))
    return n


def lane_start(name: str):
    """The lane's first `started` line in lane-runner.log (local time), None when the log does not have it."""
    try:
        with open(L / "lane-runner.log", errors="replace") as log:
            for line in log:
                if " started " in line and name in line.split():
                    return dt.datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S").astimezone()
    except (OSError, ValueError):
        pass
    return None


def slow_line(path: Path) -> str:
    """The ALERT SLOW line of one shipped entry, "" when it met the target or its times are unknown."""
    stamps = entry_stamps(path)
    begin, live = lane_start(path.stem), (stamps.get("live_at") or [None])[-1]
    queued = (stamps.get("queued_at") or [None])[0]
    if begin is None or live is None or queued is None or not begin <= queued <= live:
        return ""
    total, target = (live - begin).total_seconds() / 60, float(setting("lead_time_target_min", "45"))
    if total <= target:
        return ""
    stages = {"lane": (queued - begin).total_seconds() / 60, **item_stages(stamps)}
    parts = ", ".join("%s %d" % (label, round(stages[key])) for key, label in (
        ("lane", "lane"), ("harness", "check"), ("review", "review"), ("queue_wait", "queue"), ("batch", "ship")) if key in stages)
    return "ALERT SLOW %s: %d min from start to live, target %d (%s)" % (path.stem, round(total), round(target), parts)


def main() -> None:
    if sys.argv[1:] == ["--write-wip-limit"]:
        write_wip_limit()
        return
    if sys.argv[1:2] == ["--slow"]:
        for line in filter(None, (slow_line(Path(p)) for p in sys.argv[2:])):
            print(line)
        return
    days = sys.argv[1:] or [(dt.date.today() - dt.timedelta(days=i)).isoformat() for i in (2, 1, 0)]
    rows = [day_metrics(d) for d in days]
    cols = ["lane_starts", "product_pct", "rework_pct", "sync_pct", "refill_pct", "batches_shipped", "items_shipped",
            "ship_fail_pct", "ci_only_fails", "held", "review_block", "review_returned", "conflicts", "lane_errors", "lane_alerts", "ship_median_min",
            "deploys", "workloads_median"]
    print("| metric | " + " | ".join(r["day"] for r in rows) + " |")
    print("|---|" + "---|" * len(rows))
    for c in cols:
        print(f"| {c} | " + " | ".join(str(r[c]) for r in rows) + " |")
    print("| fail_classes | " + " | ".join(", ".join(f"{k} {v}" for k, v in sorted(r["fail_classes"].items())) or "-" for r in rows) + " |")
    stages = [stage_metrics(d) for d in days]
    print()
    print("| stage (minutes: items / median / p75) | " + " | ".join(days) + " |")
    print("|---|" + "---|" * len(days))
    for stage in STAGES:
        cells = ["%d / %s / %s" % st[stage] if stage in st else "-" for st in stages]
        print(f"| {stage} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main()
