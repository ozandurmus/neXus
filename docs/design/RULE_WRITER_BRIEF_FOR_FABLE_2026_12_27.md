# Policy editing engine: what was done by hand, and the design question

## Status

DRAFT. Evidence and question for the design; authorizes nothing.

## 1. What the Product Owner asked (2026-12-27, translated)

- "I select a rule, it gave me proposals, I took the 12 lines, and it is plain what rules will be written. I must be able to select
  them and say: write the rules. It must put them above the narrowed rule, in two clicks."
- "A separate rule writing engine could be written, and called from several places, from here first."
- "The disable and delete engine we wrote can be used here in a working state."
- "Let us design the architecture with Fable 5.2. What did we do, for which rules did we write what, what did we use while writing,
  how were the rules written, what was done while writing, how did the script run: make one design of it."
- "The purpose of Policy Insights was to find how the best rule analysis is done without a review supported by artificial
  intelligence." New screens are extras beside it. "Refactoring of the screen is possible, but a screen change must be proposed and
  it must be said what it solves." Existing screens keep their name, place and behaviour.

### The scope he set after that (2026-12-27, translated; it decides where it differs from the lines above)

- "I do not expect it to understand and read this text in the first place. That needs artificial intelligence; for that I come to
  you. What I want now is an engine that turns the output of a narrowing into rules and writes them."
- "Later this engine will also be used to write rules from the requests that come from the request screen."
- "It should not be like a rule delete engine and an add engine. It should be like one engine inside Policy that writes, edits and
  manipulates a policy. It must be usable for delete, disable and writing a new rule."
- "It must be able to define a rule with a time limit."
- "It must manipulate the comment field in the format we want."
- "When it creates an object, a format must be applied."

- "Should its container be separate? One day it may be expected to write 400 rules a week. At some point it can depend on the map: a
  request comes, draw the path, learn in which rule it has to be written, and have the rule written."

So: ONE policy editing engine with closed operations (add, disable, enable, delete, change the comment, set an end date, and what
else the four scripts did, for example move), several of them in one job. No interpretation of free text and no language model anywhere
in it: its input is structured. The formats for comments and for names of rules and objects are SETTINGS of the installation, with
closed placeholders, never code. The disable and delete jobs that exist become operations of this engine without losing a safety
rule, a proof or a screen name.

## 2. What was done by hand (four scripts for the Check Point management server, 26-27 December)

The scripts were made in chat from an analysis, copied to the management server and started there by the Product Owner with
`mgmt_cli login -r true`. Overwatch itself wrote nothing. State of proof: tried on a mock of the manager. On the real manager the
parts below marked "real" were seen; no complete run through publish was reported back.

| Script | Source of the new rules | New rules | Other work |
|---|---|---|---|
| A | traffic log of 94 days for ONE broad rule, narrowed by hand | 13 rules above that rule | 7 new groups of addresses |
| B | a reviewed table of a large policy | 48 rules, each above its own broad rule | 122 notes in the comments, 2 rules moved, 1 group of networks, 1 time object |
| C | a second reviewed table | 9 rules, each above its own broad rule | 6 notes |
| D | B and C together, written into a CLONE of the policy | 57 rules | 113 notes, 2 moves |

### 2.1 What the rows of the input say

One new rule = the UID of the old rule, then source, destination, service, negated field, time. Each cell is a list of closed words:

| Word | Meaning | Used for |
|---|---|---|
| `=` | the same objects as the old rule, by UID, with its negation | the side that is not narrowed (most rules narrow only one side) |
| `old:<name>` | one object that the old rule already has | keep 1 to 9 of the old objects, for example only the secure web service |
| `ip:` `net:` `tcp:` | an address, a network, a port or port range | what the log or the reviewer named |
| `grp:` | a group | the networks behind this firewall instead of Any (35 of 57 rules); long address lists of the log |
| negated field | the listed networks are EXCLUDED | "internet only": every destination except the private networks (2 rules) |
| time object | the rule ends by itself | unencrypted web access allowed for six more months; the same old rule got a second new rule, without an end, for the secure port |

Patterns seen: (1) Any on one side becomes a group of the networks behind the firewall; (2) Any on one side becomes a few servers;
(3) Any service becomes the ports seen; (4) a huge port range becomes the ports seen; (5) one old rule becomes two new ones, one with
an end date; (6) Any destination becomes "everything but private networks"; (7) from a log: many small rules, one for each group of
sources, destinations and services that talk to each other (13 rules covered 96.4 percent of 22.7 million connections).

### 2.2 How a cell became an object

- Address: search hosts by the exact address (not by name). Several hosts with the same address: one that is not a collision
  name first. None: a new host `H_<address>`. Real: the manager answers "Multiple objects have the same IP address" when an object of
  another kind (gateway, load balancer) has it; only this one warning may be passed over. That other object is never put into the
  rule, because it opens further addresses.
- Network: by address AND mask. None: `N_<network>_<mask>`.
- Port: names in use (`TCP<port>`, `TCP_<port>`, `A_tcp_<port>`, `tcp<port>`), each accepted only when its port is the wanted one. None: a new
  service with "match for any" switched off. A name that is taken with another port stops the run.
- Group: must not exist, or must have exactly the wanted members; otherwise stop.
- Time object: must not exist, or must have the same end; read back after creation.
- Found or created objects are remembered during one run. New objects are counted and listed in the check run.

### 2.3 How a rule was written

- Place: `position.above` the UID of the old rule, never a number (numbers move with every new rule).
- Taken over from the old rule: tracking, captive portal setting, the untouched cells and their negation. Always: accept, enabled.
- Refused for a person to look at: the old rule is disabled, is not an accept rule, or has a VPN, content or time condition.
- Name: `OCO-<first part of the old rule's UID>` plus a word when one old rule gets two; comment `OCO:<request number>`. The name makes a
  second run harmless: a rule that is already there is passed over.
- A checksum of the old rule's cells on the day of the analysis: when it changed since, a warning (not a stop).
- The old rule is never changed, disabled or deleted; at most a note is added at the end of its comment (`OCO:Disable`,
  `OCO:Review`), older text is kept.

### 2.4 How a run went

1. `check`: read-only session, reads all rules, resolves every object, prints each new rule and each object that would be new.
2. `write <request number>`: the whole policy is read; group and time objects; the rules; the notes; the moves.
3. The whole policy is read again and compared with the expected order: every new rule directly above its old rule, all others in
   their old order. A difference stops.
4. The old state is saved to a file. The person types one word to publish. Anything else, and every error or interruption before
   it, discards the session.
5. Publish must answer "succeeded". Otherwise the script says "result unclear" and must not be started again.
No policy installation.

### 2.5 What went wrong or was learnt

- Real: a read-only sign-in is refused when it carries a session name.
- Real: the order check of script B stopped a run and everything was discarded: the manager can put a rule moved down inside its
  section one place too low. The place is now read after each move, and the move is repeated.
- Real: a cloned policy has new UIDs for every rule. The clone was matched by content and order.
- Real: the clone had 1,602 more enabled rules than the original of the day.
- The input came from two spreadsheets and a log by way of a person: the same question ("which rule becomes which rules") was answered
  three times by hand.
- The first proposal of the product for the log gave 32 rules (exactly what was seen); by hand 13. The practical proposal of the
  product (findings that can be switched off) now does what was done by hand.

## 3. What the product has today

- `Narrow this rule from a log` inside the rule window and in the Broad findings of Policy Insights: upload, exact and practical
  proposal, tick rules, CSV, or a cleanup run for approval (exact proposal only). It writes nothing.
- The `change` module (`ui2-change`, not yet installed): rule change jobs that disable, enable, delete and create a STORED rule again,
  Panorama and Check Point: list check, approval by one administrator, encrypted copy, ledger row before each change, one lock or
  own session, proof by comparison, partial commit or publish, live view, restart handling, vendor switches, server lock.
- `RuleComparison`, `RuleListResolver`, `policy_rule_index`, stored policies with objects of both vendors.
- Commands approved by the Product Owner: P1-P9 and C1-C7 of `PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md`. `add-access-rule` (C6) and
  `set` plus `move` (P8) are approved only from a stored copy. Creating objects is not approved for either vendor. Install and push
  are out.

Read: `RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md` (FROZEN), its decision record, `RULE_CHANGE_JOBS_DESIGN_2026_12_26.md`,
`PO_DECISION_RECORD_2026_12_26_PRACTICAL_NARROWING_FROM_A_LOG.md`, `POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md`,
`PO_DECISION_RECORD_2026_12_26_RULE_DECISIONS.md`, and in the code `RuleTighteningAnalysis`, `RuleTighteningPractical`, `PolicyRuleTightening.tsx`, the packages
`service/change`, `worker/rulechange` and `platform/rulechange`.

## 4. The question

Design ONE policy editing engine that several places of the product call: the narrowing result inside a rule first, then the existing
rule change jobs, later the request screen. At most 520 lines, plain words, tables where they help. Status line
`DRAFT -- DO NOT FREEZE`. Do not repeat this brief. Answer:

1. **Architecture.** The parts, what each one knows, and the path from a proposal to a proven rule on the manager. Is it a new kind of
   rule change job, or do the rule change jobs become a caller of it? How does the FROZEN contract grow into it without a second engine and
   without loosening anything? Does it stay in the `change` module while it is shown inside Policy? Decide, and give the strongest argument against your own choice. Name what is
   reused as it is, what is extended, what is new, with the class or package.
   **Own program and growth.** `ui2-change` is already a program and container of its own (own database role, own network rules, one
   copy, no incoming connection); it is the only one that may send a write. Say whether the engine stays exactly there, what runs in it
   and what must stay outside. Then 400 rules a week, coming unevenly (assume 150 in one day, several requests for one policy, three
   managers): one job per manager at a time, one lock or session, approval, policy reads and publish or commit times. Where is the
   real limit, and how are waiting orders collected into one publish or commit without losing who asked for what? What happens to
   the others when one rule of such a batch is refused?
   **From a request to a place.** Today `PathEngine` (service, `pathanalysis/engine`) and `AccessPathEngine` with `RulePlacement`
   (platform-core, `accesspath`) answer which firewalls a flow crosses and which rule answers it. Design the seam only: a PLANNER that
   turns "source, destination, service, until when" into order forms (which managers and policies, which rule it goes above, or "an
   existing rule already allows it", or "widen this rule", or "cannot be told") and hands them to the engine. The writing engine must never
   need the map, and a path that is not proven must never lead to an automatic place. Say what the order form needs today so that
   the planner can be added later without changing the engine, and name what in the path engines is missing for it.
2. **The order form.** The closed list of operations every caller sends, with the fields of each, built from the words of 2.1; which
   operations may stand in one job and in which order they run. No free text, no command, no
   object name from the browser. How narrowing, a cleanup run, the list of rule improvements, the rule change
   screen and later the request screen each fill it (the request screen itself is not designed here).
3. **From a value to an object**, for Check Point and Palo Alto: find, choose between equals, name, create, group, take back.
   Which steps of 2.2 stay, which were wrong or too narrow. Shared and global objects. Limits of name and description lengths.
4. **Writing a rule**, both vendors: place, columns taken over, name, comment, the same request twice, several rules above one rule and
   their order, an old rule with a VPN, content, time, profile or install-on condition.
   **Rules with a time limit:** end date of a new and of an existing rule, reuse of time objects, what the vendors differ in, time zone,
   what happens and who is told when the end comes near or has passed.
   **Formats:** one settings page for the comment format (new text before or after the old text, replace a word such as `OCO:Review`,
   request number, date, person, expiry), rule names, and names of hosts, networks, ranges, services, groups and time objects per
   vendor; closed placeholders, a preview on examples, what happens at the length limit, characters a vendor refuses and a name
   that is taken. Give the default values that reproduce what the scripts wrote.
5. **Proof before publish or commit:** that no new rule opens more than the old rule opens today, that no earlier rule already covers it
   or denies it, that the order is right, that nothing else changed. What is computed, on which data.
6. **The two clicks.** The exact words and fields on the narrowing result and on the one confirmation page. What is added to
   existing screens and which problem each addition solves; nothing existing is renamed, moved or removed.
7. **After the writing:** how the person learns that the new rules carry the traffic, and how the old rule is then disabled by the
   existing job. Taking everything back.
8. **Failures**, each with how it is noticed and what the person sees.
9. **New requests for approval**, one row each: vendor, exact request, why, what it can break, and the official documentation it needs. Mark
   `UNKNOWN` what you cannot support from the repository; do not fill it from memory.
10. **Smallest first version** that writes the ticked narrowing proposals as rules in two clicks, then the steps after it, each at most 45 minutes of work, with
    its test, and the way to the first real rule (three test rules per vendor that match no traffic).
11. **What you would refuse or do differently** from the wish, plainly.
12. **At most six decisions for the Product Owner**, each with choices, for, against and your recommendation.
