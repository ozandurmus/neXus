# /opt/nexus step D: delete the old deploy copies

status: planned · target: PO approval on/after 2026-11-20

2026-11-14: cutover to /opt/nexus merged (PR 848). Step D deletes the old home-dir tree and bare repo (~360 MB), irreversible: only with PO approval on or after 2026-11-20 (>= 7 days after step C). The old 98 GB export is a separate item (old_export_copies_disposal).

2026-12-24 backlog truth: waits for PO decision. Irreversible delete on HOST-A; needs the PO's approval.
