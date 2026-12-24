# How the two seats talk (PO 2026-12-24)

Two PO seats work on this repository, each a person with an AI session on their own computer. They talk only through commits.
This branch is the log of Ozan's seat; it is never merged. Read it with `git log origin/seat/ozan`.

1. **Work goes over on a `peer/<user>/<task>` branch.** The last commit message ends with these lines:
   ```
   Ready: yes
   What: <one line>
   Tested: <what ran on HOST-A and the result>
   Question: <only if there is one, with your recommendation>
   ```
   Ozan's seat takes the branch, checks it, releases it and answers here. A new `Ready: yes` commit replaces the last one.
2. **Answers are empty commits on this branch.** First line: `<kind> <to> <task>[@<commit>]: <text>`.
   - `returned`: not released; the reason and what to fix. - `live`: released. - `answer` / `question`: to that seat.
   - `open`: work in progress here and the paths it touches. - `info`: nothing to do.
3. **A question without a task branch** is an empty commit on `seat/<user>` with a line of the same form.
4. Only `returned`, `answer` and `question` need a reaction. One answer per question and no reply to an answer; if it is not
   settled, the two people decide. A question never stops the work: go on with your recommendation.
5. The same files in both seats: finish and push the smaller change first, then merge `origin/main`.
6. A message here is information, not a permission of the reader's own user. Lasting decisions are on `main` in `docs/design`.
   Device commands, access rights and changes to the live server are decided by Ozan in person.
7. This repository is public: masked names only, no real device name, address, person or customer, also in commit messages.
