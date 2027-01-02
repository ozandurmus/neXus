@AGENTS.md

Claude-specific delta only; `roles/ENGINEER.md` carries the reading order.

- Model/reasoning tiers for this tool: `docs/reference/MODEL_TIER_MAP.md`.
- Session-boundary packets: `py tools/delivery/gov_session_transfer.py render`,
  validated, per `docs/design/GOV_SESSION_TRANSFER_PROTOCOL.md` (FROZEN).
- PO assistant role: `docs/design/GOV_PO_ROLE_MIGRATION.md` (FROZEN) —
  `nexus-po` skill in a separate session, or the gated subagent form. An
  engineering session never invokes `nexus-decision-council`.
- Relay bootstrap: for `RELAY_READY owner/repository#issue`, follow
  `.github/prompts/relay-bootstrap.prompt.md` and `NEXUS_AGENT_RELAY_PROTOCOL.md`.
- HOST-A Access & Troubleshooting Authorization: Per PO Decision Record
  Amendment 2026-09-19 (PO APPROVED), you are explicitly authorized to connect
  via SSH to HOST-A to run `bash ~/run_build.sh`, inspect and manage neXus
  resources via `kubectl -n ui2 ...`, and execute non-mutating network
  diagnostic probes (`ping`, `traceroute`, `nc`, SSH banner checks). Since the
  2026-09-25 reinstall HOST-A is neXus's own host: the 2026-09-24 decision
  (`docs/design/PO_DECISION_RECORD_2026_09_24_HOST_A_OWNED_BY_NEXUS_AGENT_SUDO.md`)
  governs sudo, ask-first commands and the no-jump-server rule.
- Multi-Model Consultation & External Reviewers: Per constitutional law in AGENTS.md, whenever the Product Owner or a task directive requests consultation with Claude/Fable, Argon, or another external reviewer, the agent MUST ALWAYS execute the consultation through the authorized scripts in `scripts/` (e.g. `scripts/consult_fable_design.py` via `claude -p`, `scripts/consult_argon.py` via `agy -p`). Simulating reviews via internal subagents or personas is strictly prohibited. Codex is retired as an external reviewer (PO 2026-10-15); development lanes may run on the Codex CLI through the lane runner (`engine=codex`, PO 2027-01-01).
- Argon worker lanes: `docs/design/PO_DECISION_RECORD_2026_10_15_ARGON_WORKER.md` — development lanes may go to Argon only through `scripts/argon_task.py` in a `~/Codo/nexus-*` worktree; you review, test and ship its output. `/argon` wraps both forms.

