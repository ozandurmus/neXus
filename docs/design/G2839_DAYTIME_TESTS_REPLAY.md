# Replay of the related test selection on the last 60 landed items (2026-12-25)

**Status: EVIDENCE, not a contract.** Behind `PO_DECISION_RECORD_2026_12_25_DAYTIME_TESTS_OF_THE_CHANGE.md`. Static
analysis of each item's diff; no test was run. "Java ran" is the count in the item's real check report. "Now" counts
test annotations (Java) or test calls (frontend) of what would be selected, so parameterized tests count once;
frontend "before" is counted the same way, and `vitest related` is approximated by the static import graph.
`-` = no frontend run. Failures are those the check reports, logs and repair briefs still hold.

| item | set | Java ran | Java now | frontend before | frontend now | recorded failures |
|---|---|---:|---:|---:|---:|---|
| G2785-D24 | related | 7874 | 1015 | 5314 | 4852 | - |
| G2808-D83 | related | 7881 | 1041 | - | - | - |
| G2826-D101 | related | 13126 | 5233 | 5304 | 4842 | - |
| G2812-D87 | related | 13119 | 1487 | 5305 | 4843 | - |
| G2817-D92 | related | 135 | 134 | - | - | - |
| G2821-D96 | related | 135 | 135 | - | - | - |
| G2819-D94 | related | 7866 | 991 | - | - | - |
| G2783-D22 | related | 135 | 135 | 5303 | 1013 | - |
| G2818-D93 | wide | 13102 | 13102 | 5296 | 5296 | - |
| G2814-D89 | related | 13106 | 1525 | 5295 | 200 | - |
| G2807-D82 | related | 134 | 134 | 5273 | 376 | - |
| G2824-D99 | related | 134 | 134 | - | - | - |
| G2815-D90 | related | 13035 | 1997 | 5243 | 200 | AiviewNonGetRoutesSweepTest (integration, as before) |
| G2816-D91 | related | 13079 | 1284 | 5251 | 200 | - |
| G2781-D56 | wide | 13022 | 13022 | 5244 | 5244 | - |
| G2782-D21 | related | 7820 | 1051 | 5264 | 4816 | - |
| G2809-D84 | related | 134 | 134 | - | - | - |
| G2763-D38 | wide | 13014 | 13014 | 5251 | 5251 | LocalMechanismTest (wide set) |
| G2806-D81 | related | 134 | 134 | 5257 | 4791 | previewMasking (selected) |
| G2805-D80 | related | 9512 | 2817 | - | - | - |
| G2780-D19 | related | 134 | 134 | 5251 | 789 | - |
| G2813-D88 | related | 13012 | 1235 | 5243 | 200 | - |
| G2811-D86 | wide | 8209 | 8209 | - | - | - |
| G2810-D85 | related | 12996 | 1199 | 5231 | 200 | - |
| G2801-D76 | related | 12941 | 1469 | 5218 | 4761 | - |
| G2776-D15 | related | 134 | 134 | 5240 | 1418 | - |
| G2776-D51 | related | 12947 | 1162 | 5205 | 200 | - |
| G2791-D66 | wide | 12952 | 12952 | 5206 | 5206 | CrossModuleHandoffPostgresIntegrationTest (integration, as before) |
| G2772-D11 | wide | 10048 | 10048 | 5229 | 5229 | - |
| G2803-D78 | wide | 12887 | 12887 | 5204 | 5204 | - |
| G2804-D79 | related | 134 | 134 | - | - | - |
| G2800-D75 | related | 134 | 134 | 5216 | 354 | - |
| G2784-D59 | related | 7737 | 1241 | - | - | - |
| G2802-D77 | related | 1450 | 183 | - | - | - |
| G2799-D74 | related | 12895 | 1641 | 5204 | 200 | - |
| G2792-D67 | related | 12901 | 3007 | 5205 | 378 | - |
| G2788-D63 | wide | 12901 | 12901 | 5190 | 5190 | - |
| G2772-D47 | related | 8959 | 1297 | 5171 | 377 | - |
| G2789-D64 | wide | 12814 | 12814 | 5174 | 5174 | tool tests (unchanged) |
| G2760-D35 | wide | 12822 | 12822 | 5180 | 5180 | - |
| G2785-D60 | wide | 12822 | 12822 | 5170 | 5170 | - |
| G2793-D68 | wide | 12813 | 12813 | 5170 | 5170 | - |
| G2790-D65 | wide | 8079 | 8079 | 5183 | 5183 | - |
| G2780-D55 | wide | 12826 | 12826 | 5171 | 5171 | - |
| G2797-D72 | related | 134 | 134 | - | - | tool tests (unchanged) |
| G2779-D54 | wide | 12780 | 12780 | 5165 | 5165 | - |
| G2771-D46 | related | 12779 | 1441 | 5165 | 373 | - |
| G2759-D34 | wide | 12786 | 12786 | 5168 | 5168 | DisabledClickLint (wide set) |
| G2767-D06 | related | 7614 | 967 | - | - | - |
| G2795-D70 | wide | 12773 | 12773 | 5164 | 5164 | tool tests (unchanged) |
| G2796-D71 | related | 7592 | 966 | - | - | - |
| G2786-D61 | wide | 8006 | 8006 | 5150 | 5150 | - |
| G2787-D62 | wide | 12724 | 12724 | 5148 | 5148 | - |
| G2778-D53 | wide | 12724 | 12724 | 5149 | 5149 | - |
| G2764-D03 | wide | 8037 | 8037 | 5162 | 5162 | - |
| G2794-D69 | related | 133 | 133 | - | - | - |
| G2777-D52 | wide | 12671 | 12671 | 5149 | 5149 | - |
| G2775-D50 | related | 12693 | 1145 | 5148 | 200 | - |
| G2783-D58 | wide | 12676 | 12676 | 5148 | 5148 | - |
| G2774-D49 | related | 12665 | 1162 | 5148 | 200 | - |
