# Freeze review brief: FortiGate and Cisco ASA failover execution (read-only), 2026-11-30

You are an independent reviewer for Overwatch, a firewall-operations product for a bank. PO decision 2026-11-30 23:45:
FortiGate and ASA failover execution contracts go to freeze through an external review; the device write command list
is shown to the PO for approval before freeze. Repository: current working directory (origin/main), read-only. Read
AGENTS.md first (network action taxonomy, command gate, UNKNOWN law, vendor semantics law).

Documents:
1. `docs/design/FAILOVER_EXECUTION_ASA_CONTRACT_DRAFT_2026_11_18.md` (DRAFT, "DO NOT IMPLEMENT", open Q3).
2. `docs/design/FAILOVER_FORTIGATE_ASA_DESIGN_DRAFT.md` (DRAFT design; FortiGate has no execution contract yet).
3. For comparison only (shipped and used live): `docs/design/FAILOVER_EXECUTION_PAN_CONTRACT.md` and the Check Point
   executor `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/failover/CpFailoverJobExecutor.java`.
4. ASA real measurement: `docs/design/ASA_FAILOVER_MEASUREMENT_2026_11_13.md`.

Answer:
A. ASA contract: verdict FREEZE / FREEZE_WITH_EDITS / DO_NOT_FREEZE; concrete defects with file:line; the exact edits;
   a recommended answer to each open question (Q3 and any other) with one-line reasoning.
B. FortiGate: what an execution contract must contain, as a section-by-section outline grounded in the design draft,
   the PAN/CP precedent and the readiness executor `FgtFailoverJobExecutor.java`; list every UNKNOWN vendor semantic
   that needs official Fortinet documentation or a measurement before freeze.
C. One table: every device command each vendor's execution would send (exact CLI/API text, read or write, when,
   expected effect, rollback), so the PO can approve the write commands one by one. Mark any command whose semantics
   are not proven by repository evidence or vendor documentation as UNPROVEN.
Do not propose new features. Plain English, concise.
