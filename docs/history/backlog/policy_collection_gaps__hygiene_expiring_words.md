# Hygiene: the expired class counts expiring rules, the screens say so - done when the column, chip, menu and prompt name both

status: done · target: ui2/frontend/src/screens/PolicyHygieneSummaryTable.tsx, PolicyHygieneTab.tsx, PolicyContainerPrompt.tsx

2026-12-01: Wording only. The `expired` finding class holds two facts: a stored schedule already past its end and a
schedule that still runs but ends within 14 days. The fleet summary column now reads "Expired or expiring" with a hover
title saying a counted rule may still be active; the Hygiene tab chip and class menu read "expired or expiring (schedule
ended or ends within 14 days)"; the container prompt sentence says "expired or expiring". The class key, the API and every
count are unchanged and the screen never splits a number it does not have. The per-rule badge in the rule viewer is not
part of this change. Automated validation only, no real-environment claim.
