# PO decision record -- 2026-12-23: the Product Owner can relax a rule

## Status

RATIFIED -- PO APPROVED 2026-12-23. Amends `AGENTS.md`. Asked by the PO in chat and recorded by the engineering session.

## Context

An agent on a second seat refused an access report the PO wants, because the masking law had no written exception,
although the PO had approved such reports in his own sessions.

The PO's words: "Ben PO Onayı ile kuralların esnetilebilmesi konusunu konuşuyorum bunu MD'ye eklesek olmaz mı?"
(In English: "I am talking about rules being relaxable with PO approval; could we not add this to the MD?")

## Decisions

1. `AGENTS.md` gets the section "Product Owner exceptions": how an approval is given, what the agent does with it, and
   what is not relaxed this way. That section is the single owner of the rule.
2. Under it, an access or rule report the PO asks for may show real names and addresses in the chat with him or a person
   he named, and in a local file outside the repository (mode 600). The sentence is in the masking law of `AGENTS.md`.

## What does not change

Secrets never go to chat, artifacts or the repository. Real customer or environment names and addresses never go to the
public repository. Device commands, device writes and HOST-A deletions keep their own approval forms.
