# Model routing (PO 2026-11-23: "her birinin amacı ve benchmark değerleri farklı; iş dahilinde kullan")

> **2026-12-22 (PO): every lane runs on Claude, Sonnet by default** (`engine=claude`, `pin_claude=1`, `claude_model=sonnet`).
> The Antigravity and Copilot rows below are history until the PO says otherwise.

Read this before choosing a model for a lane, review or agent. Two separate quotas: Claude Code (Claude models) and
Antigravity `agy` (Gemini models, plus Claude Sonnet/Opus served on Antigravity's own limit). Spreading work over both
keeps either from running out.

## Gemini 4 family (Antigravity; `agy models`)
| Model | Google's stated purpose | Thinking levels (default) | AA Intelligence Index | Price in/out per M (API) |
|---|---|---|---|---|
| Hydrogen | speed and efficiency for everyday coding and agentic work | up to xhigh (high) | 54 (xhigh) | $1.50 / $7.50 |
| Neon | high-performance coding, multi-step reasoning, multimodal, low latency | up to xhigh (high) | 61 (xhigh), highest | $3 / $15 |
| Argon | default for most software engineering and knowledge work; strong app/UI building (Vibe Code Bench 91.9, DeepSWE 77.9) | low-high (medium) | 50 (high) | $2 / $10 (from 2026-12-01: $4 / $20) |
| Carbon | hardest problems: long multi-step coding/debugging, long-horizon agentic work, research; more tokens, slower (Terminal-Bench 65.2 vs Argon 57.1; long context 96.2 vs 84.2) | low-high (medium) | 60 (high) | as Argon |
Benchmark numbers differ between sources (secondary blogs disagree); treat them as approximate. Google's own advice:
start with Hydrogen, move to Neon for harder high-volume work, keep Carbon for the hardest problems.
Our own evidence: Neon xhigh found 10 real holes in a handover design and 7 defects in Phase 1 code (2026-11-23);
Claude models under `agy -p` may stop after one line: briefs must carry the non-interactive instruction.

## Claude family (Claude Code)
| Model | Use |
|---|---|
| Haiku 5.5 | mechanical sweeps, repo search (Explore / repo-search / diff-audit agents) |
| Sonnet 5.5 | tier B pre-merge review (PO decision), port/fix lanes, state sync, backlog/branch reviews |
| Opus 5.5 | PO session, orchestration, council seats, security/contract/root-cause agents, merges |
| Fable | visual UI design judgement (with a scripted review) |

## Routing table (what we use for which job)
| Job | Model | Why |
|---|---|---|
| Estate/UI feature lanes, UI parity refills | Carbon high (agy) | PO 2026-12-02: Argon expires, use Carbon instead |
| Tests-only, tech-debt, small mechanical lanes, backlog refill scans | Hydrogen high (agy) | cheapest, fast, good enough for well-specified work |
| After-the-fact review refills (find defects, write fix briefs) | Neon high (agy) | best reasoning per cost |
| Design/architecture/code reviews of risky changes (claim SQL, deploy, security) | Neon xhigh (agy, consult_argon.py) | best measured reviewer here; PO preference |
| Hardest multi-step debugging, long-context analysis, design drafts | Carbon high (agy) or Opus | frontier depth; use sparingly (slow, token-heavy) |
| Tier B pre-merge review | Sonnet (Claude) | PO decision 2026-11-23 |
| Port/fix lanes, state sync | Sonnet (Claude) | judgement on conflicts; repo truth |
| Tier C changes (security-relevant runtime) | Opus agent + Neon xhigh review, PO-session merge | never unreviewed |
| Search, log sweeps | Haiku agents | keep the PO session's context clean |

## Mechanics
- lane-runner routes by lane name when the meta has no claude_model and lane-queue/ENGINE_CLAUDE is absent:
  `*-debt-*|*-test*|*refill-backlog*` -> gemini-4-hydrogen-high; `*refill-review*` -> gemini-4-neon-high;
  `*refill-ui*|*-estate-*` -> gemini-4-argon-high. An agy quota error makes the runner create ENGINE_CLAUDE (all
  Claude) by itself; delete it when the quota is back. lane-queue/AGY_OFF disables the routing.
- Reviews: `python3 scripts/consult_argon.py --brief B.md --output docs/design/X_LOCAL.md --model gemini-4-neon-xhigh
  --effort xhigh`, run from the worktree that holds the reviewed files (the reviewer cannot read outside it); the
  full report is linked in the output (copy it out; never commit review output with bank context).
- Sources (2026-11-23): Google Cloud Gemini 4 docs; blog.google Argon and Carbon launch posts; Artificial Analysis
  index as reported by vercel.com, aihubmix.com, agentspulse, felloai; earlier DeepMind model cards (2026-11-14).

## 2026-11-24 (PO: "Antigravity geldi ... carbon, neon, hydrogen ... paralelde 3 hat")
lane-runner routes up to 3 parallel Antigravity lanes: debt/test/backlog -> Hydrogen high; reviews -> Neon high (runner effort is high);
ports/fixes/UI -> Neon medium (PO 2026-11-24), delivery-script review fixes -> Neon high; effort follows the model suffix; P1 features -> Carbon high. State-sync stays on Claude Sonnet. Argon is not used.

2026-11-24 night: PO decision record PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md -- lanes 3; planner replaces refill (NO_REFILL until it ships); harness lanes G560-G562.

PO 2026-12-02 16:40: Argon expires; use Carbon wherever this table or a script says Argon (UI lanes). Reviews stay Neon xhigh. agy briefs must never point at files outside the lane worktree (read_file is allowed only for nexus-* worktrees).

2026-12-07 20:00 (PO): Antigravity active again for development; ENGINE_CLAUDE lifted (renamed ENGINE_CLAUDE.lifted-1207). Share stays 2 of 3 lanes on Antigravity, 1 on Claude. Module-structure implementation lanes wait for the UI design language choice (PO: design first).

## 2026-12-11 03:20 (PO: "en uygun ve ucuzunu sen seç; PO rolünün bir parçası") - Copilot sub-agent lanes
The orchestrator chooses the model for every Copilot sub-agent lane (Copilot bills separately; Gemini via Copilot does
not touch the Antigravity quota). Default per job:
| Job | Copilot model |
|---|---|
| search, log sweeps, mechanical edits | gemini-3.8-flash or claude-haiku-5.5 |
| well-specified code lanes (tests, debt, small fixes) | gemini-4-hydrogen |
| port/fix lanes, ops/delivery scripts, planner refill, reviews | gemini-4-neon |
| P1 features and UI lanes | gemini-4-carbon |
| security, failover, contract judgement | claude-opus-5.5 |
A model that causes repeated repair turns on a job class is recorded here and that class moves one tier up.
The two lanes started 2026-12-11 03:0x (G2305 class 53, G2302 refill) run on the agent default (PO: not restarted).
- 2026-12-11 03:5x: gemini-4-carbon as a Copilot general-purpose sub-agent returned an empty result after 114 s with no file written (design lane G2310). Design drafts on Copilot move to claude-opus-5.5 until a Gemini sub-agent is proven to complete multi-step work.

## 2027-01-01 (PO: Codex CLI is a second lane engine for development)

Development lanes only; external reviews are unchanged. A lane asks for Codex with `engine=codex`, `codex_model=` (default
`gpt-6.1-terra`) and `effort=` (default `medium`) in its `.meta`.

| Job | Engine and model |
|---|---|
| well-specified features, fixes and tests | Codex `gpt-6.1-terra` |
| small mechanical lanes | Codex `gpt-6-luna` |
| security, device writes, failover, migrations of security tables, contract judgement | Claude Opus (stays) |
| `gpt-6.2-sol` | used when the account offers it |

Measured 2027-01-01 (codex-cli 0.160.0, business account): `gpt-6.1-terra` and `gpt-6-luna` answer; `gpt-6.2-sol` is refused
("model is not supported when using Codex with a ChatGPT account"). The machine's default model is the refused one, so the
runner always names the model.

- A Codex usage limit or a refused model puts the brief back for Claude Sonnet and rests Codex until the reset time the
  message names, else one hour (`lane-queue/CODEX_RESTS_UNTIL`). Claude lanes are never paused by it; a Claude usage limit
  still lets `engine=codex` lanes start.
- `lane-queue/CODEX_OFF` turns the engine off; waiting `engine=codex` lanes run on Claude Sonnet.
- `lane-queue/ENGINE_CLAUDE` (the Antigravity switch) does not move `engine=codex` lanes.
