# Policy editing engine, round 2: the Product Owner's answers and the research

## Status

DRAFT. Question for the design; authorizes nothing.

## 1. What to do

Read your first version (`docs/design/RULE_WRITER_ARCHITECTURE_FABLE_2026_12_27.md`), the first brief
(`docs/design/RULE_WRITER_BRIEF_FOR_FABLE_2026_12_27.md`), `docs/design/NSPM_RESEARCH_2026_12_27.md` (how Tufin, AlgoSec, FireMon and Skybox do
it) and `docs/design/RULE_WRITER_VENDOR_FACTS_2026_12_27.md` (official documentation of both vendors). Write the SECOND version as one whole
document that replaces the first: keep what stands, change what the answers below change, replace an `UNKNOWN` only where the vendor
facts carry a link with certainty "documented". At most 600 lines, plain words, status `DRAFT -- DO NOT FREEZE`. Begin with a table "What
changed against version 1 and why" (at most 20 rows).

## 2. The Product Owner's answers (2026-12-27, translated). They decide.

1. **Comment.** "Our format is to put one space after the END of the existing comment and write the request number. It will already be in the
   request that comes from the request system. If it is done from narrowing, I must be able to enter the OCO number there, on the
   screen. The rule that was narrowed must get a label x at the end of its comment; every new rule must carry this number in the
   comment. Also when something is added to an existing rule, it goes to the end of the existing comment."
   So your decision 5 is answered: the label on the narrowed rule is ON. Its text is a setting. Your concern (a comment change moves the
   rule into 60 days of waiting) must be solved on the side of the lists: a change of nothing but the comment, made and proven by
   this engine, is not a change of the rule. The same must hold for the 180-day rule of Policy Insights.
2. **Object names.** As the scripts: `H_<address>`, `N_<network>s<mask>` (for example `N_192.0.2.0s24`), `TCP<port>`, time object
   `T-<yyyymmdd>`; the group names were chosen by hand. The setting stays changeable.
3. **End date.** When the end comes near and on the day itself a mail goes out and a prepared disable waits for his approval. Nothing is
   disabled by itself.
4. **Approval of requests.** "When this goes live, the needed approvals will already have been given. It will go and do it directly."
   So an order that comes from the request system with its approval runs without a second approval in Overwatch. Design what makes this
   safe: how Overwatch knows that the approval is real and belongs to exactly this content, the limits inside which an order may run
   by itself (kinds of operation, size, risky ports, Any, protected places, rules per day), what falls out of them and waits for a
   person, the stop button, the record. Narrowing, disable and delete started by a person keep their approval. This needs its own ratified
   decision before it is switched on; name it as a decision to come, not as given.
5. **Add to a rule or write a new one.** "Normally it must be added into the existing rule. But when the rule carries certain labels it can
   pass over the existing rule and write a new one. And when certain labels are on a rule, it must not count that rule as an existing
   rule and must open a new rule all the same. Example: I have planned to narrow a rule, a new request comes, but because the rule I
   plan to narrow covers it, no new record would be opened. These must also be selectable in the engine."
   So two selectable lists of labels: (a) "do not extend this rule", (b) "does not count as existing access". This answers your refusal of
   widening: `EXTEND_RULE` becomes an operation of the engine for basis `REQUEST`. Give its proof: what exactly the extension opens (a new
   member in one cell opens the product with the other two cells, not only the requested flow), when it is refused, and when only one of
   the three cells may differ. Say where labels are read from for both vendors (comment word, tag, name) and that the label the engine
   itself writes at narrowing belongs to list (b) by default.
   Mind the place: a rule passed over because of (b) still matches the traffic. The new rule must stand ABOVE it, or it never
   gets a hit and the later narrowing cuts the request off.
6. **Place without a related rule:** above the lowest blocking rule. Say how that rule is found per vendor and layer and what happens when a
   wider accept rule stands above it, when the blocking rule is inside an inline layer, and for Panorama pre and post rules.
7. **A blocking rule above** cuts the requested access: stop this request, name the rule, ask a person. The others go on.
8. **Request flow.** "It measures the path; with source, destination and port it first checks on every firewall of the chosen path whether the
   access exists; where it does not, it writes." Per firewall AND per part of the request: a request with two ports, one open, writes only
   the other. Checked again right before writing. The request is finished only after the policy is installed and the check says
   "allowed".
9. **Install.** "There is no policy installation now. When the policy install engine is built I will set it to certain dates by schedule. What
   we do now is commit on Panorama, or publish; the installation is with us." So leave the hand-over point to the later install
   engine (`POLICY_INSTALL_MODULE_DESIGN_2026_12_26.md`, DRAFT) and build nothing of it.
10. **Purpose and screens.** The engine is one engine inside Policy. Existing screens keep their name, place and behaviour. The tab names of
    today change back this morning: `Policy Insights` (first) and beside it the extra `Rule improvements` (you call it Plan).

## 3. From the research

Say for each borrowed idea which product does it and what you leave out on purpose. In particular: how others decide between extending and
adding, choose the place, name objects, collect several tickets into one publish or commit, treat a failed rule in a batch, and close
a request. Where the known complaints of those products would hit this design too, say so.

## 4. Also correct

- Your step list has fifteen steps for the first version. Order it so that the Product Owner can try something early: name after which step
  he can see the confirmation page with real stored data and nothing written, and after which step the first test rule can be written.
- The decision to refuse a whole order because one operation of it was refused: check it against 8 (one request, several
  firewalls of several managers): an access that is half written on the path.
- At most six decisions remain for the Product Owner. Do not ask again what section 2 answers.

## 5. From the vendor facts, to be weighed

- Check Point recommends 100 changes or fewer in one publish (more than 500 is possible, no hard limit). The Product Owner chose 500 rules
  as a changeable default for disable and delete. A new rule with its objects is several changes. Propose a default for the engine.
- The end of a time object or schedule stops NEW connections only; running ones continue. The screens must say so.
- A Panorama setting can reverse which of two objects with one name wins; it is read before a name is resolved.
- Names of Palo Alto objects: the documentation lists no period. `H_<address>` holds periods. Test it before it is relied on; name the fallback.
- Check Point access rules may have no tags. Labels must therefore work as words in the comment for both vendors.

## 6. The place of artificial intelligence

The engine and the analysis have none. Later a separate layer may read their data, find out with the inventory service, IPAM and monitoring
products what a server does, and suggest rules. For this design it is one more caller: it may only hand in the same closed order form
as a proposal that a person approves. Name what the form needs for that and nothing more.

From the research, to be weighed: Tufin's "Legacy" mark is the nearest thing to list (b) of section 2 point 5; the documented Tufin faults
(duplicate rules on Check Point, a rule placed below the cleanup rule, everybody's pending changes committed) become tests of this design.
