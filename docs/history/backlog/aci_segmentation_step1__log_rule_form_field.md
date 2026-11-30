# [after CutoverNewAssessment.tsx is free] The new-assessment form offers the log rule column - done when CutoverNewAssessment tests pin the mapping field

status: done · target: docs/design/ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md 4.4; RULE_OBJECT_USAGE_CONTRACT.md ROU-2

2026-11-30: deferred, not dropped. The form file ui2/frontend/src/screens/cutover/CutoverNewAssessment.tsx is changed by another lane, and an open child here would push project/backlog.json past the 40 KiB active-set budget (main sits 81 bytes under it). Re-plan this child (status planned) once that file is free; the service already accepts a rule column in a mapping through the route and the CLI spec file.

2026-11-30: done. The New assessment form now offers a tenth, optional "Log rule (old-path firewall)" column selector per file, "Not mapped" by default and never auto-selected from the headers; a chosen column is sent as `rule` in the file mapping, the same column cannot also serve another field, and a caption says it needs an old-path policy and is never stored. With a rule column mapped and no old-path policy chosen the form warns inline (Run stays enabled). Pinned by `ui2/frontend/tests/CutoverNewAssessmentLogRule.test.tsx`. Automated validation only; the real-environment run is the PO's.
