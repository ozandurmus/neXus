# PO decision record -- 2026-12-27: policy editing engine

## Status

RATIFIED -- PRODUCT OWNER DECISION, 2026-12-27 (chat and three polls). Section 1 holds his answers, section 2 what may be built now.
This record approves no command and no write to a manager. The design drafts named below are not authority.

## 1. Decided by the Product Owner

1. **One engine** inside Policy that writes, extends, changes, disables and deletes rules, not one engine to delete and one to add. It
   reads no free text and holds no artificial intelligence. It runs in the separate change program. Its first caller is the narrowing
   result; the request screen follows later.
2. **Comments.** A new rule carries the request number. On an existing rule the engine keeps the old text, adds one space and then the
   number. For a narrowing he types the number on the screen. The narrowed rule gets a label at the end of its comment.
3. **Object names** as in the scripts used so far: `H_<address>`, `N_<network>s<mask>`, `TCP<port>`.
4. **End date.** 14 days before the end and on the day a mail goes out; a prepared disable waits for his approval.
5. **Add or new.** Normally the request is added to the similar existing rule. When that would open more than the request, a new rule is
   written: "Tabiki yeni kural yazılır, kural yazmanın amacı minimum yetki prensibini korumak". Two lists of labels, selectable in the
   settings: rules that are passed over and get a new rule instead; rules that do not count as existing access.
6. **Place** of a rule without a related rule: above the lowest blocking rule. A blocking rule further up: stop and ask him.
7. **Requests.** On every firewall of the path, per source, destination and port: where access exists nothing is written, where it is
   missing it is written. Approvals are given in the request system. Which system, and how its approval is proven, is open.
8. **No installation** by this engine. Commit to Panorama or publish on Check Point is its end.
9. **Both proposals** of a narrowing may be written, the exact and the practical one, and a narrowing must offer several levels
   ("daraltma önerilerini bir kaç seviyede yapabilmeli").
10. **First part: yes.** Check Point first.

## 2. What may be built now

- On the narrowing result a button `Write these rules…` and a page that shows every rule, object, name, comment and place exactly as it
  would be written. The write button of that page stays off. Nothing is sent to a manager and nothing is stored.
- The parts behind it: the closed order form, the name and comment formats, the proof that no new rule is wider than the old one, and
  the plan made from the stored policy.
- More levels of a narrowing beside the two that exist. The two existing proposals keep their name, content and place; the one shown
  first stays the same. No level may ever allow more than the old rule does, and each states what it opens beyond the traffic seen.

| Level | Content |
|---|---|
| Exact | as today: only what the log shows |
| Exact without noise (new) | the exact rules of what is left after the findings that leave traffic out; no unseen combination |
| Practical | as today |
| Fewest rules (new) | networks in place of several addresses of one known network, and stronger merging |

## 3. Needs his decision later

Version 2 of the frozen rule change job contract and each new request, before the first write; orders without a second approval (the
request system, its proof, the limits, the hours); three test rules before the first real one.

## Working papers (not authority)

`RULE_WRITER_ARCHITECTURE_FABLE_V2_2026_12_27.md` (DRAFT), `RULE_WRITER_REVIEW_2026_12_27.md` (DRAFT), `NSPM_RESEARCH_2026_12_27.md` (DRAFT),
`RULE_WRITER_VENDOR_FACTS_2026_12_27.md` (DRAFT).

### Amendment 2026-12-27: settings page for formats and labels

Product Owner, 2026-12-27, asked whether a settings page of its own, "Policy editing formats", may be built beside the rule change
settings: "Evet, yap". It holds the formats of object names, rule names and comments and the two label lists of section 1, point 5.
The page stores settings only. It approves no command and no write to a manager; the write button of the preview page stays off.
