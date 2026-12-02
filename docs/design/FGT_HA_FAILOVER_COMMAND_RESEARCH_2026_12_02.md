# FortiGate FGCP failover command research (2026-12-02)

**Status:** REFERENCE -- vendor evidence for `FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md` (FROZEN). It authorizes
nothing by itself; the command approval is `PO_DECISION_RECORD_2026_12_02_FORTIGATE_FAILOVER_EXECUTION.md`.

Read 2026-12-02 by the engineering lane from the official Fortinet sources below. Quotations are copied from the page
text; vendor sample serial numbers, user names and host names inside sample output are replaced by `<serial>`,
`<user>` and `<host>` (privacy rule: no device identity in repository text, even a vendor sample). "Loaded verbatim"
means the page text itself was read; "summary" means the page body was only reachable through the fetch tool's
summary of a long page and the wording is not guaranteed to be Fortinet's exact text.

## 1. The production method: `diagnose sys ha reset-uptime`

Source: Fortinet Community, Technical Tip "Restoring HA primary role after a failover using diagnose sys ha
reset-uptime (ha set override disable context)", article 99013 (loaded verbatim; page shows "posted Apr 8, 2011, updated
Apr 16, 2026"):
<https://community.fortinet.com/fortigate-3/technical-tip-restoring-ha-primary-role-after-a-failover-using-diagnose-sys-ha-reset-uptime-ha-set-override-disable-context-99013>

- "The use of 'diagnose sys ha reset-uptime' is only relevant when the cluster is configured with 'set ha override disabled'."
- "'reset-uptime' will reset the HA uptime on the unit where this command is run."
- "The administrator connects to B (current Primary ) CLI and issues the following command:" `diagnose sys ha reset-uptime`
- "This resets B's internal HA uptime, making A the oldest one."
- "It is possible to use 'set ha-uptime-diff-margin' for this (the default remains 5 minutes)."
- "From FortiOS v7.4.0 onward, the command 'diagnose sys ha reset-uptime-primary-only' has been added" ... "'reset-uptime-primary-only' will take effect only if it is applied on the primary unit."
- Override check printed on the page: `show system ha | grep override` (and `set override enable` as the opposite case).
- The page shows **no output and no y/n prompt** after `diagnose sys ha reset-uptime`. Its only sample output is
  `diagnose sys ha dump-by group`, explained as: "'0' is for the device with the lowest HA uptime and '2' is the number of
  times HA uptime has been reset for this device."

Source: Fortinet Community, Technical Tip "Different options to trigger an HA failover (FGCP)", article 144672 (loaded
verbatim; page shows Sep 25, 2023):
<https://community.fortinet.com/fortigate-3/technical-tip-different-options-to-trigger-an-ha-failover-fgcp-144672>

- "In Fortigate HA, the following options exist to test a fail-over:"
- Scenario 2 (override disabled on both units): "reset the uptime on the primary FortiGate with the following CLI command:"
  `diagnose sys ha reset-uptime` -- no output or prompt shown.

Source: Fortinet Community, Technical Guide "Identifying FortiGate HA failover reasons in FGCP and running post-failover
checks", article 229561 (first part loaded verbatim; page shows posted Aug 24, 2026, updated Nov 30, 2026):
<https://community.fortinet.com/fortigate-3/technical-guide-identifying-fortigate-ha-failover-reasons-in-fgcp-and-running-post-failover-checks-229561>

- "The CLI command below should be run only on the current Primary unit if needed, to trigger a failover to the peer unit." `diagnose sys ha reset-uptime`
- "Note that the suffix Primary or Secondary is shown in the CLI prompts on the latest 7.6 FortiOS versions" -- e.g.
  `<host>(Primary) # diagnose sys ha reset-uptime`.
- The HA history records the action as `msg="Reset HA uptime"` (sample line `<2026-08-20 14:18:28> user="<user>" ui=console msg="Reset HA uptime"`).

**Conclusion used by the contract.** `diagnose sys ha reset-uptime`, run on the **current primary**, with HA override
**disabled**, resets that unit's HA uptime; the peer, now the older unit, is elected primary when the uptime
difference exceeds `ha-uptime-diff-margin` (default 5 minutes = 300 s). No confirmation prompt is documented. The
7.4.0+ variant `diagnose sys ha reset-uptime-primary-only` is **not** used (not approved; contract §3 "never sent").

## 2. The testing-only method (NOT used): `execute ha failover set 1`

Source: article 144672 (verbatim), scenario 4, printed as:

```
execute ha failover set 1
Caution: This command will trigger an HA failover.
It is intended for testing purposes.
Do you want to continue? (y/n) y
```

- "This command is intended for testing or troubleshooting purposes."
- "Always ensure to unset the failover flag after testing to avoid unintended behavior."
- Unset: `execute ha failover unset 1`, printed with "Caution: This command may trigger an HA failover. It is intended for
  testing purposes. Do you want to continue? (y/n)y".

The flag stays set until it is unset (the page does not say whether it survives a reboot). Overwatch never sends
`execute ha failover set 1` or `unset 1`; it only reads `execute ha failover status` (approved 2026-11-17) to refuse a
latched flag.

## 3. Primary unit selection

Source: FortiOS 7.6.6 Administration Guide, "HA primary unit selection criteria" (page body reached through the fetch
summary only -- wording not guaranteed verbatim; the selection order itself is a flowchart image):
<https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/996846/ha-primary-unit-selection-criteria>

- "If the HA override setting is disabled on all cluster members" (selection then considers HA uptime before priority).
- "If the difference between HA uptime is more than five (5) minutes (300 seconds)" (the older unit wins).
- "If a cluster member restarts, the HA uptime is reset to zero (0)."
- "Where the <margin> can be from 1 to 65535 seconds (default = 300)."
- Override enabled: "Enable to prioritize priority value over uptime in HA primary unit selection."

Repository design note (unchanged, `FAILOVER_FORTIGATE_ASA_DESIGN_DRAFT.md` §3.2): with override disabled the order is
monitored interfaces up, then HA uptime (difference above the margin), then priority, then serial. The flowchart could
not be read as text: the exact order beyond "uptime before priority when override is disabled" stays as the design
note states it, not re-proven here.

## 4. Verification reads

- `get system ha status` (already approved): the `Primary selected using:` history lines and `Configuration Status:`
  per member `(updated N seconds ago): in-sync` (article 229561, verbatim sample:
  `<serial> (updated 5 seconds ago): in-sync`).
- `diagnose sys ha dump-by group` (approved V247): per-member HA uptime and reset count (article 99013 sample).
- `diagnose sys ha history read` (article 229561: "the first place to start to understand the possible reasons for the
  HA failover"): **not gated and not used** by Overwatch; the contract's command table says so.
- Summary-only (229561, not verbatim): run the status reads "on both primary and secondary units"; with one enrolled
  cluster address Overwatch reads the unit that answers on that address only (contract §4, one-sided evidence).

## 5. Session pickup

Source: FortiOS 7.6.6 Administration Guide, "Session pickup" (summary only, not verbatim):
<https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/955521/session-pickup>

- "When session-pickup is enabled, the FGCP synchronizes the primary unit's TCP session table to all cluster units."
- "However, this is not guaranteed, and under less than ideal conditions, some TCP sessions may need to be restarted."
- "the FGCP does not maintain a session table for UDP, ICMP, or broadcast packets" unless `session-pickup-connectionless`
  is enabled; "active QUIC/HTTP/3 sessions are dropped during HA failover" without it.
- "The session-pickup setting does not affect session failover for sessions terminated by the cluster."
- Default and NAT/proxy behaviour: not stated on the page (UNKNOWN).

Overwatch records `session-pickup`, `session-pickup-connectionless` and `session-pickup-nat` from `show full-configuration
system ha` (check 5) and shows them to the operator; session continuity itself is not evaluated (check 6, the
`diagnose sys session stat` read is not approved).

## 6. Reserved management interfaces (per-unit address)

Source: FortiOS 7.4.4 Administration Guide, "Out-of-band management with reserved management interfaces" (summary only):
<https://docs.fortinet.com/document/fortigate/7.4.4/administration-guide/313152/out-of-band-management-with-reserved-management-interfaces>

- "you can reserve up to four management interfaces to provide direct management access to all cluster units"
- "you can configure a different IP address, administrative access, and other interface settings, for each cluster unit"
- "Configuration changes to a reserved management interface are not synchronized to other cluster units."
- "Reserved management interfaces are not assigned HA virtual MAC addresses."

That such an address stays with its unit when the primary role moves is an inference from these sentences, not a
quoted statement. The estate's one FGCP cluster has **no** per-unit address enrolled (design question Q2 open): the
contract writes to, and confirms on, the one enrolled cluster address.

## 7. UNKNOWN -- measured by tonight's pilot and recorded by the run

| ID | Unknown | How the run records it |
| --- | --- | --- |
| M1 | SSH session behaviour on the cluster address during the role change (prompt returns, session drops, or timeout) | `writeAnswer` and `sessionDropped` in the post-phase "Switch measurement (information)" row (check 11) |
| M2 | Settle time from the write to a confirmed two-member in-sync status with swapped roles | `settleSeconds`, `polls`, `unreachablePolls` in the same row |
| M3 | Exact output of `diagnose sys ha reset-uptime` (empty, a message, or a prompt) | `writeAnswer` (`REPLIED` = prompt came back, `PROMPT_NOT_ANSWERED` = a y/n question seen and never answered, `REFUSED` = CLI error); the text itself is never stored |
| M4 | Whether the unit that answers the cluster address after the switch presents the same SSH host key | A different key fails the trusted connection: every poll counts as unreachable and the run ends `SENT_NOT_CONFIRMED` (OUTCOME_UNKNOWN); no host key is ever accepted automatically |
| M5 | Meaning and unit of the uptime field of `dump-by group` against `ha-uptime-diff-margin` | Recorded as information (`uptimeAboveMargin`, `uptimeSemantics: UNMEASURED_INFORMATION`) as in readiness |
