# Devil's advocate consultation: rule change jobs

You are the devil's advocate. Read `docs/design/RULE_CHANGE_JOBS_DESIGN_BRIEF_2026_12_26.md`, then the files its section 4 names. Read only;
change nothing. Do not be polite and do not balance: attack the plan.

1. Give the ten most likely ways this feature causes an outage, opens the network or loses evidence in a bank. For each: the exact
   chain of events, how likely, how bad, how it would be noticed, and the cheapest control that breaks the chain.
2. Attack these ideas in particular: the one-click delete of a job's disabled rules; pasted rule numbers; the shared Panorama
   candidate; the commit scoped to one admin; the declared-but-not-verified install or push; batches of 500; one person who
   requests, approves and runs; a stored account with write rights on the managers; the live view of raw commands and answers.
3. Which proposed speed-ups are unsafe, and why?
4. Is this feature worth building at all, compared with keeping the scripts? Give the strongest case against, then what would change your mind.
5. Which controls are theatre: they cost the user clicks and stop nothing?
6. The three conditions without which you would veto the first production write.

Answer in plain English, with file paths as evidence where you use the repository. No real host names, addresses or accounts.
