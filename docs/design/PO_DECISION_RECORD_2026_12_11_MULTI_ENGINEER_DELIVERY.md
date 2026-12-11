# PO decision record - 2026-12-11: multi-engineer delivery

**Status: RATIFIED - PO DECISION (chat polls, 2026-12-11 ~03:00 +03:00).** Direction for how more than one engineer
(each with their own agent and machine) develops, tests and ships Overwatch in parallel. Builds on
[PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md](PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md)
(D4 merge/deploy decoupling, D6 "the deploy runner moves to HOST-A once the harness and test namespace are stable").

## 1. Why

PO, translated: "Several engineers should each develop a different feature or module in their own environment, in
parallel, without stepping on each other. I cannot be the only builder and deployer; that cannot be managed. I give
one person a task for a day and they work in another module while I work in mine."

Found on 2026-12-11: a second engineer's agent read the repository cold and concluded that development and testing
happen on devices. The entry chain (`AI_START_HERE.md` -> `roles/PO.md`) still described the September 2026 movement
loop and the retired Python product, while the rules that actually run delivery lived only on the PO's Mac
(`~/Codo/ops-scripts`, outside Git). Migration and lane numbers came from local files, so a second machine would
collide.

## 2. Decisions

| # | Topic | Decision |
|---|---|---|
| M1 | Where the delivery rules live | In the repository, under `docs/operations/delivery/`. One start file routes every new session. The September-era `roles/PO.md` and `roles/PO_TAKEOVER_CHECK.md` are SUPERSEDED. |
| M2 | What a newcomer asks for | Exactly two things: HOST-A access and contributor rights on the repository. Everything else comes from the repository. Co-owners reach HOST-A exactly as the PO does: the same HOST-A account, each with their own SSH key added to it; their agents use the same path. No reduced-rights accounts (PO 2026-12-11). |
| M3 | Seats | People the PO shares the project with are co-owners with the security_admin role. Every seat (the PO's own, a peer PO seat, an engineer) is fully capable: develops, tests on HOST-A, and ships through the one shared queue. No seat is "the" builder or deployer. |
| M4 | Numbers | Migration (Flyway V) numbers and lane numbers are reserved through Git (an atomic push of one reservation file on a dedicated ref); the first push wins. No local reservation file. |
| M5 | Ship path | The ship runner (merge + deploy, one at a time) moves to HOST-A as its own container ("shipping container") with set resource limits, below production priority. Any contributor feeds its queue. Temporary on the production host until a separate development/test environment exists. |
| M6 | Provider neutrality | The queue and reservations use plain Git refs and branches only, never a provider feature (labels, merge queue, Actions), because the repository will move from GitHub to the corporate Bitbucket. |
| M8 | Engines and models | The delivery infrastructure supports four lane engines: Codex, Claude Code, Antigravity and Copilot. Which engine and model a seat uses depends on what that person has and prefers. A PO seat opened for the first time asks the person two questions before anything else: which of the four they have and want to develop with, and how many lanes to run in parallel. This re-admits Codex, retired on 2026-10-15. Per-job model choice inside an engine follows `docs/operations/delivery/MODEL_ROUTING.md`. |
| M7 | Unchanged | Development and tests never touch a network device. All tests run in HOST-A's `ui2-test` namespace through `tools/delivery/hosta_test_run.py`; nothing heavy and no test of any kind on an engineer's laptop (2026-11-24 D6, 2026-12-09). |

## 3. Phases

| Phase | Content | State |
|---|---|---|
| 0 | Start file, delivery rules into the repository, stale role files superseded | this change |
| 1 | Git-based reservation for migration and lane numbers; runner paths from settings, no hard-coded user paths; one engine-neutral lane launcher with Codex, Claude Code, Antigravity and Copilot wrappers (today: no Codex wrapper) | lane to brief |
| 2 | Ship runner as a HOST-A container fed by a Git-ref queue; module-scoped deploy | design to draft (DRAFT until the PO approves it) |
| 3 | Task-by-module ownership: a task names its module(s); the harness stops a change outside them unless declared | after phase 2 |

Until phase 1 and 2 are live (interim rule): a second seat develops and tests on HOST-A, commits on its own branch and
pushes it; it asks the pipeline seat (the PO's Mac today) for a migration number before writing a migration, and that
seat queues the branch for shipping.

## 4. Not decided here

The separate development/test environment; the Bitbucket move date; who holds which module.
