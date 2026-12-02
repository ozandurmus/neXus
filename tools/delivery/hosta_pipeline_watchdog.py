#!/usr/bin/env python3
"""HOST-A pipeline watchdog (docs/design/PIPELINE_WATCHDOG_2026_12_02.md, DRAFT).

Runs every 5 minutes (systemd user timer or crontab, hosta_pipeline_watchdog_install.sh), reads the snapshot the Mac
runners push to ~/pipeline-state/state.json (tools/delivery/ops/pipeline_state.py), applies the rules below and appends
deduplicated alerts to ~/pipeline-state/alerts.jsonl. No credentials, no network except an optional unauthenticated
mail relay named in the settings. Silence: see the design document.
"""
from __future__ import annotations

import json
import os
import smtplib
import sys
import time
from email.message import EmailMessage
from pathlib import Path

# ---- the one settings block (override any key in ~/pipeline-state/settings.json) ---------------------------------
SETTINGS = {
    "state_stale_s": 15 * 60,          # STATE_STALE: snapshot older than this
    "done_not_booked_s": 10 * 60,      # BATCH_DONE_NOT_BOOKED: batch DONE in its .out but still in inflight/
    "inflight_long_s": 90 * 60,        # BATCH_INFLIGHT_LONG
    "lanes_idle_s": 15 * 60,           # LANES_IDLE: no lane running and no runnable brief for this long
    "repeat_failure_n": 2,             # REPEATED_FAILURE: same class this many times ...
    "repeat_failure_window_s": 3 * 3600,  # ... within this window
    "dedup_s": 60 * 60,                # one alert per code+subject per window
    "alerts_keep": 300,                # alerts.jsonl is trimmed to the last N lines
    "mail_relay_host": "",             # empty = no mail (the reason is recorded in the alert)
    "mail_relay_port": 25,
    "mail_from": "",
    "mail_to": "",
}
CODES = ("STATE_STALE", "BATCH_DONE_NOT_BOOKED", "BATCH_INFLIGHT_LONG", "LANES_IDLE", "SWITCH_EXPIRED", "REPEATED_FAILURE")
PAUSE_SWITCHES = {"PAUSED", "PO_HOLD"}


def evaluate(snap: dict | None, now: int, state: dict, cfg: dict) -> list[dict]:
    """Pure rule evaluation. `state` (mutable) carries idle_since between runs. Returns raw alerts (before dedup)."""
    out: list[dict] = []

    def add(code: str, subject: str, detail: str) -> None:
        out.append({"code": code, "subject": subject, "detail": detail})

    gen = int((snap or {}).get("generated_at") or 0)
    if not snap or now - gen > cfg["state_stale_s"]:
        age = f"{(now - gen) // 60} min" if gen else "never received"
        add("STATE_STALE", "snapshot", f"no fresh pipeline snapshot ({age}): Mac runner or Mac down")
        state.pop("idle_since", None)
        return out                      # nothing else in a stale snapshot can be trusted

    for b in snap.get("inflight", []):
        bid = b.get("batch", "?")
        if b.get("done") and b.get("done_at") and now - b["done_at"] > cfg["done_not_booked_s"]:
            add("BATCH_DONE_NOT_BOOKED", bid, f"batch {bid} wrote DONE {(now - b['done_at']) // 60} min ago and is not booked")
        elif not b.get("done") and b.get("started_at") and now - b["started_at"] > cfg["inflight_long_s"]:
            add("BATCH_INFLIGHT_LONG", bid, f"batch {bid} in flight {(now - b['started_at']) // 60} min")

    switches = snap.get("switches", [])
    lane_paused = any(s.get("scope") == "lane-queue" and s.get("name") in PAUSE_SWITCHES for s in switches)
    if snap.get("lanes_running", 0) == 0 and snap.get("runnable_count", 0) == 0 and not lane_paused:
        since = state.setdefault("idle_since", now)
        if now - since > cfg["lanes_idle_s"]:
            add("LANES_IDLE", "lanes", f"0 lanes running and 0 runnable briefs for {(now - since) // 60} min, capacity free")
    else:
        state.pop("idle_since", None)

    for s in switches:
        if s.get("name") in PAUSE_SWITCHES and s.get("expires_at") and now > s["expires_at"]:
            add("SWITCH_EXPIRED", f"{s.get('scope')}/{s.get('name')}",
                f"{s.get('name')} in {s.get('scope')} expired {(now - s['expires_at']) // 60} min ago and is still set")

    seen: dict[str, set] = {}
    for f in snap.get("recent_failures", []):
        if now - f.get("at", 0) <= cfg["repeat_failure_window_s"]:
            seen.setdefault(f.get("class", "other"), set()).add(f.get("batch"))
    for cls, batches in sorted(seen.items()):
        if len(batches) >= cfg["repeat_failure_n"]:
            add("REPEATED_FAILURE", cls, f"failure class {cls} seen on {len(batches)} batches within {cfg['repeat_failure_window_s'] // 3600} h")
    return out


def silenced(silence_text: str, code: str, subject: str, now: int) -> bool:
    """Lines: `CODE [subject] until=<epoch>` ; `*` as CODE silences everything. Expired lines are ignored."""
    for ln in silence_text.splitlines():
        parts = ln.split()
        if not parts or parts[0].startswith("#"):
            continue
        until = next((int(p[6:]) for p in parts if p.startswith("until=") and p[6:].isdigit()), 0)
        if not until or now > until:
            continue
        subj = [p for p in parts[1:] if not p.startswith("until=")]
        if parts[0] in (code, "*") and (not subj or subj[0] == subject):
            return True
    return False


def dedup(alerts: list[dict], last: dict, now: int, window: int) -> list[dict]:
    """Keep one alert per code+subject per window; `last` maps "code|subject" -> epoch (mutated)."""
    fresh = []
    for a in alerts:
        key = f"{a['code']}|{a['subject']}"
        if now - last.get(key, 0) >= window:
            last[key] = now
            fresh.append(a)
    return fresh


def send_mail(cfg: dict, alert: dict) -> str:
    """Returns 'sent' or 'skipped: <reason>'. Unauthenticated relay only; never a credential."""
    if not cfg["mail_relay_host"] or not cfg["mail_to"]:
        return "skipped: no mail relay configured in settings (mail_relay_host / mail_to)"
    try:
        m = EmailMessage()
        m["Subject"] = f"[pipeline-watchdog] {alert['code']} {alert['subject']}"
        m["From"] = cfg["mail_from"] or "pipeline-watchdog"
        m["To"] = cfg["mail_to"]
        m.set_content(alert["detail"])
        with smtplib.SMTP(cfg["mail_relay_host"], int(cfg["mail_relay_port"]), timeout=15) as s:
            s.send_message(m)
        return "sent"
    except Exception as e:  # noqa: BLE001
        return f"skipped: relay error {type(e).__name__}"


def _load(p: Path, default):
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return default


def run(base: Path, now: int | None = None, mailer=send_mail) -> list[dict]:
    now = int(time.time()) if now is None else now
    cfg = {**SETTINGS, **_load(base / "settings.json", {})}
    snap = _load(base / "state.json", None)
    st = _load(base / "watchdog-state.json", {})
    st.setdefault("last", {})
    try:
        silence = (base / "silence").read_text()
    except OSError:
        silence = ""
    raw = [a for a in evaluate(snap, now, st, cfg) if not silenced(silence, a["code"], a["subject"], now)]
    fresh = dedup(raw, st["last"], now, cfg["dedup_s"])
    st["last"] = {k: v for k, v in st["last"].items() if now - v < 7 * 86400}
    alerts_file = base / "alerts.jsonl"
    lines = alerts_file.read_text().splitlines() if alerts_file.exists() else []
    for a in fresh:
        a.update({"at": now, "mail": mailer(cfg, a)})
        lines.append(json.dumps(a, separators=(",", ":")))
    base.mkdir(parents=True, exist_ok=True)
    if fresh:
        alerts_file.write_text("\n".join(lines[-int(cfg["alerts_keep"]):]) + "\n")
    (base / "watchdog-state.json").write_text(json.dumps(st))
    return fresh


def main() -> int:
    base = Path(os.environ.get("PIPELINE_STATE_DIR") or Path.home() / "pipeline-state")
    for a in run(base):
        print(f"ALERT {a['code']} {a['subject']}: {a['detail']} (mail {a['mail']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
