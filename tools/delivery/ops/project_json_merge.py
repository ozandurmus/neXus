#!/usr/bin/env python3
"""Three-way merge of the project/*.json planning files for the ship runner.

Lanes close backlog items with `project_queue.py status --set done`, which edits
project/backlog.json, project/archive/backlog_terminal.json and sometimes
project/java_product_plan.json. Two lanes that each close a different item touch
the same lines (the end of an `items` list), so `git apply -3` reports a conflict
and the runner used to queue a whole port lane for it (six on 2026-11-30).

This tool replays the lane's change onto the current batch head structurally:
`items` lists are merged by `id`, objects by key. It refuses (exit 1) when both
sides changed the same item or key differently; the runner then falls back to a
port lane as before.

Usage: project_json_merge.py BASE_REF LANE_REF FILE...
  BASE_REF  merge base of the lane branch and main
  LANE_REF  the lane branch
  FILE      repository-relative paths; the HEAD version is "ours"
Writes each merged file in place (json indent=2, ensure_ascii=False, trailing
newline, as project_queue.py writes them).
"""
from __future__ import annotations

import json
import subprocess
import sys

MISSING = object()


class Conflict(Exception):
    pass


def show(ref: str, path: str):
    proc = subprocess.run(["git", "show", f"{ref}:{path}"], capture_output=True, text=True)
    if proc.returncode != 0:
        return MISSING
    return json.loads(proc.stdout)


def _is_id_list(*values) -> bool:
    return all(
        isinstance(v, list) and all(isinstance(x, dict) and "id" in x for x in v)
        for v in values if v is not MISSING
    )


def merge(base, ours, lane, where: str = "$"):
    if lane == base:
        return ours
    if ours == base:
        return lane
    if ours == lane:
        return ours
    if all(isinstance(v, dict) for v in (base, ours, lane) if v is not MISSING):
        b = base if base is not MISSING else {}
        out = {}
        keys = list(ours.keys() if ours is not MISSING else [])
        keys += [k for k in (lane.keys() if lane is not MISSING else []) if k not in keys]
        for k in keys:
            v = merge(b.get(k, MISSING),
                      ours.get(k, MISSING) if ours is not MISSING else MISSING,
                      lane.get(k, MISSING) if lane is not MISSING else MISSING,
                      f"{where}.{k}")
            if v is not MISSING:
                out[k] = v
        return out
    if _is_id_list(base, ours, lane) and ours is not MISSING and lane is not MISSING:
        b = {x["id"]: x for x in (base if base is not MISSING else [])}
        o = {x["id"]: x for x in ours}
        l = {x["id"]: x for x in lane}
        out = []
        for x in ours:
            v = merge(b.get(x["id"], MISSING), x, l.get(x["id"], MISSING), f"{where}[{x['id']}]")
            if v is not MISSING:
                out.append(v)
        for x in lane:
            if x["id"] in o:
                continue
            v = merge(b.get(x["id"], MISSING), MISSING, x, f"{where}[{x['id']}]")
            if v is not MISSING:
                out.append(v)
        return out
    raise Conflict(where)


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        print(__doc__, file=sys.stderr)
        return 2
    base_ref, lane_ref, files = argv[1], argv[2], argv[3:]
    merged = {}
    for path in files:
        try:
            merged[path] = merge(show(base_ref, path), show("HEAD", path), show(lane_ref, path))
        except Conflict as exc:
            print(f"CONFLICT {path} at {exc}", file=sys.stderr)
            return 1
        except json.JSONDecodeError as exc:
            print(f"UNPARSEABLE {path}: {exc}", file=sys.stderr)
            return 1
    for path, data in merged.items():
        if data is MISSING:
            subprocess.run(["git", "rm", "-q", "-f", "--", path], check=True)
            continue
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        print(f"MERGED {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
