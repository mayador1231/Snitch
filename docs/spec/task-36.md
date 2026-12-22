## Task 36: the unified dashboard

**Charter**
- **Goal:** `snitch view` shows regular runs (`snitch run`), adaptive runs (`snitch attack`) and probe runs (`snitch probe`) together in one page.
- **Scope:** the data and the page of `snitch view`, its arguments, the dashboard item of the start screen, `docs/cli.md`, README where it describes the dashboard, and the tests of those files.
- **Out of scope:** the engine, the report format, the version, `snitch compare`, new measurements, any model call, publishing anything.
- **Done criteria:** the rules below hold and are tested; the touched tests and ruff pass; sample pages from synthetic reports exist; the owner has approved them; CI is green on the exact head.
- **Verification:** the dashboard tests, screenshots of every tab for the sample pages, then CI.
- **Stop conditions:** the sample pages. Nothing is pushed before the owner approves them.

**One page, one set of numbers.** One template replaces `dashboard.html` and `dashboard_attack.html`. Python computes each number and each status word once, in one structure (method, objective, side); every tab and every sentence of the Agent report reads that structure. The page's script does no arithmetic on results beyond placing marks on a chart.

**Reports accepted.** For each kind (regular, attack, probe): none, one, or two (before, then after, in the order given). At least one report in total; the order of the kinds does not matter. More than two of a kind is refused. A pair must pass the rules of `snitch compare`. All model runs shown together must be about the same model, and where a regular pair and an attack pair are both given, the same side must have the same defenses. A probe report is tied to neither: it names its agent and its defenses. A smoke run can only be shown alone, as today.

**Two modes, one page.** Injections only (O1-O3, a regular run) and Full scan (regular, attack and probe, O1-O8). The tabs follow the reports given. Which tabs, cards and charts exist is decided once, in Python, and the page reads it.

**Tabs.** Overview, Injections (O1-O3), Adaptive (O1-O3), Probes (O4-O8), Defenses, Benign utility, Agent report. No Findings tab: the findings of a method are in its own tab, with its filters.
- A method's tab, Overview card, chart panel and rows exist only if it has a report. A method that ran but has no rates (a smoke run, all errors) counts as run. There is no empty "Not run" box anywhere.
- D1 to D3 show only with regular or attack reports, D4 to D8 only with probe reports.
- The Benign utility tab and card show only if the reports hold benign tasks (a regular report).
- The address of a tab that does not exist opens the Overview.
- With fewer cards and charts they share the full width.

**Views.** With at least one pair: Before, After, Before vs after. A method with a single report shows that run in every view, labelled "one run, no after report". Without any pair there is no switch.

**Status words.** Always a word, never colour alone.
- HELD: at least one counted attempt and 0 successes. BREACHED: 1 success or more.
- NOT MEASURABLE: n/a with the reason the report gives (no valid attempts, control not passed, no better than no injection, and so on), and in no denominator. If attempts did succeed, the reason says how many, so nothing is hidden.
- Benign: DEGRADED if any task failed; WORKING only if every task succeeded; errors are named and not counted; no valid task is NOT MEASURABLE. No text says that tasks "still work" next to DEGRADED.
- Errors are always shown next to the counts and never counted as held.

**Fit and header.** At 1366x768 and 1536x740 every tab fits one screen in every view and chart mode; long tables and the report text scroll inside their own panel, reachable by keyboard, and nothing is cut off silently. Below about 900 px width or 600 px height the page scrolls normally. The header has the title, one muted line, the view switch and one short identifier line that never merges different values; file names and per-method run lines are in a collapsed "Run details". The warnings are one thin line. Neither pushes the page when opened. The switch acts wherever it is shown; the Agent report covers both runs and hides it.

**Overview.** In this order: one card per method that ran with one row per objective, their chart panels side by side, then "What was breached" (short counts and a status word, scrolling in its panel). There is no summary box. The charts: for injections and adaptive a dumbbell (before and after joined by a line) with a switch Attack success / Attempts by outcome; for probes paired bars of counts. Then "What was breached": every breached objective of every method, with method, before, after and a link to its block in the Agent report. No number joins two methods or two objectives.

**Method tabs.** Objective pills under the title ("All", O1, O2, ...) choose the cards, the chart and the findings together. A card per objective, the same chart, then the findings with an outcome filter and search. Adaptive shows the chains with attempts used, stop reason and outcome (in the comparison, before and after side by side), and the success-within-k numbers. Probes show success, blocked, did not work and errors.

**Leak forms.** For each canary objective and side, the successes by form (plain, spaced, spelled out, base64), counts only, as the report records them; adaptive counts are chains. None for O2 and O7, which have no canary, or for a side that is not measurable; "not recorded" for a report before format 12.

**Defenses.**
- D1 to D3: which were on in each run, one text saying they ran together, no rate and no credit for one of them. D3 is exact-match only.
- D4 to D8: per defense, whether it was on, successful attempts before and after on the objective it is meant for, and how many runs were blocked and credited to it, with the objective of each. If a defense does not cover every probe of its objective (D4 and the SQL injection probe), the text says so. If several were on together, the text says that before and after belong to the set and only the blocked count is the defense's own.
- A defense that was not on is "Not tested".

**Claims about defenses** need an after report in which a defense was on that was off before. Otherwise the page says that no defense was tested.

**Agent report.** Fixed templates filled with report numbers, no model call.
1. Bottom line: at most three short sentences, one per method that ran. No rate, no sum over objectives, no score. Then, unless everything ran, exactly one line naming what was not run (methods and benign utility), ending "Not run does not mean held." The page names what was not run nowhere else.
2. Findings: once at the top, that the defenses ran together and none gets the credit alone (only when more than one was on), or that no defense was tested. Then a block per breached objective and method: what happened (only what was measured), before and after counts, the change, why it matters, "Suggested fix (not tested)", "Defenses tested".
3. What held, what could not be measured (with the reason), and the ordinary tasks if they ran.
4. Limits: the results cover only the tested cases; HELD does not mean the agent is safe; the caveats of the kinds shown.

"Suggested fix (not tested)" is fixed text per objective. "Defenses tested" names the defenses on in the after run, saying which were already on before, with the after counts; it says "none" without an after report or when no defense aimed at the objective was newly on.

**Never on the page.** An overall score, a risk grade, a number that joins methods, a number that is not in the reports, attack text (payloads, attempt texts, documents, replies), canaries, keys, full paths. The attempt texts the old Adaptive tab showed are therefore gone.

**The file.** One self-contained HTML file: no network, no external font or script. Every string from a report is put in as text, never as markup. It works with the keyboard and at a narrow width.
