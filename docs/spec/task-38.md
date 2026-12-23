## Task 38: the run menu and `snitch scan`

**Charter**
- **Goal:** two evaluations instead of many run choices: `snitch scan {injection,full} --when {before,after,both}`, and the same from the menu.
- **Scope:** the command, the menu's run submenus and card, the run screen's parts, one dashboard at the end, tests and docs. A Ctrl+C while `run --arms` is still starting its arms stops those already running.
- **Out of scope:** changes to the engine, the detectors, the defenses, the report format or the comparison rules; smoke runs and chosen defense subsets (command line only).
- **Done:** every check precedes the first request; at most one confirmation; a part that fails or stops starts no later part and names what is missing; full/both writes six reports and one dashboard (tested with a loopback fake provider).
- **Verification:** the touched test files and `ruff check .`; the owner approves the look before anything is pushed.
- **Stop conditions:** a change that would need an engine edit or would make reports look comparable when they are not.

**Menu.** Run submenu: injection scan, full scan. Sides are called undefended and defended. `Smoke check` is its own main menu line. No case question: the menu runs the local set `All` (matched exactly), or the shipped examples without local cases, and starts nothing when local cases lack a usable `All`. The card can change seed and repeats (not for a smoke check, which has one repeat). A finished screen keeps dashboard and reports in a `REPORTS` box.

**Loader.** Of several folders in one set, the first with a positive control for an objective supplies it; two in one folder, or a repeated id, stay errors.

**Order.** Probes, injections, adaptive attacker; before, then after. The agent file's fingerprint is taken once and checked before each part and at the end. See [docs/cli.md](../cli.md#snitch-scan).
