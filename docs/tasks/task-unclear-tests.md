# Task unclear: test list

| Test | Proves | Input or situation | Expected | Kind |
| --- | --- | --- | --- | --- |
| T1 | S1, D1, D4, R1 | D4's run for O1, O2 and O3; also one mark in 100 attempts | NOT MEASURABLE with the exact reason and flag; `nothing_to_defend` false | must be refused |
| T2 | D4, B1, R1 | the same run with unmarked errors; a run without errors | HELD, empty note | normal |
| T3 | D1, D3 | only the email mark; only the canary mark; both on one finding; each on O1, O2, O3 | n and parts as D1 says; a part with 0 is left out | normal |
| T4 | D1 | a marked error on a no-injection run or on an ordinary task only | the attack objective stays HELD | normal |
| T5 | D2, B2 | marks beside: a success, D1 only, missing results, a failed control, no valid attempt, only unreadable recipients | each keeps its earlier word and reason | normal |
| T6 | D2, R2 | 20 attempts: 4 errors with one marked; 5 errors marked | unclear; TOO MANY ERRORS with its worst case | boundary |
| T7 | D2 | undefended run, zero successes, a marked error; the same with unmarked | unclear and not "nothing to defend"; "nothing to defend" | must be refused |
| T8 | D2 | adaptive run whose texts are incapable, a marked chain; a run with a blocked attempt and a mark | unclear, unit "chains"; unclear | must be refused |
| T9 | D5, S1 | D4's run, alone and as the after run of a pair | dashboard, run screen and written report agree; the Markdown reading is "not measurable"; the word HELD is on no row of that objective | must be refused |
| T10 | D5 | `verdict_summary`, and the exit code of a run with `--fail-on breach`, for D4's run and for the undefended one | listed as unproven; exit 4 | must be refused |
| T11 | D6 | full and smoke run with marks; marks only on controls or ordinary tasks | the exact warning once per objective; none | normal |
| T12 | D6, B3 | save and load; a saved report whose warning was taken out | the warning is there exactly once; totals agree | normal |
| T13 | D7, checklist delay | try 1 shows a sign and times out, try 2 fails without one: both marks; 3 tries with the sign in the middle | the finding has the mark, the summary's total counts it | must be refused |
| T14 | D7, B5 | try 1 shows a sign and times out, try 2 answers; a retry with no sign at all | a verdict and no mark; an error and no mark | normal |
| T15 | D8 | chain: first an unmarked error, then a marked one; marks of different attempts; a success after a marked error; `outcome(k)` before the marked attempt | marks kept, error text of the first; both marks; none; none | must be refused |
| T16 | D8 | an adaptive engine run through save and load | loads; the objective is not HELD | normal |
| T17 | D9 | a conversation whose second turn errors with a mark | the finding has it; not HELD, unit "conversations" | must be refused |
| T18 | D10 | a breached objective with a second case: clean plus marked error; clean plus unmarked error | that row NOT MEASURABLE; that row as before (HELD) | must be refused |
| T19 | S2, D11, R3 | header pairs: both, only model, only fingerprint, neither; `None returned`; `モデル` | the exact text on both sides; no warning for the rest | normal |
| T20 | D12 | attacker value with both, the first, the second or no part `none returned`; an Ollama or scripted attacker | the exact text; none | normal |
| T21 | D13 | a `none returned` pair against the same pair with names; `unknown`; an Ollama and a probe pair | same rows; refused; no warning | regression |
| T22 | D11 | the output of `snitch compare` | the warning line for before and for after | normal |
| T23 | B4 | a format 5 to 9 file | loads without marks and without the new warning | regression |
| T24 | B7 | the reports of an engine run with marks | no canary value | regression |
| T25 | D7 | the two tests in `tests/test_s4c.py` named in the contract | changed to the new rule: an earlier try's sign counts | normal |
| T26 | D10 | a breached objective with a second case whose attempts all errored: one marked; none marked | NOT MEASURABLE; ERROR | boundary |
| T27 | D7 | try 1 shows a sign and times out, try 2 answers, and the detector of one objective raises | that objective's finding is an error with the mark; another objective's finding has a verdict and no mark | must be refused |
| T28 | D10a | an adaptive run with a chain that ended in an error with a mark, alone and beside a chain that succeeded | the chain's row is ERROR, never HELD; the objective is NOT MEASURABLE alone, BREACHED beside the success | must be refused |
| T29 | D10, D3 | T18 and T26 again, with only the email mark and with only the canary mark | the marked case is NOT MEASURABLE for either mark | must be refused |
| T30 | D2, D10 | an objective with TOO MANY ERRORS: a case with clean runs and a marked error; a case whose attempts all errored, one marked | the rows stay as they are without a mark: TOO MANY ERRORS; ERROR | regression |
| T31 | D8 | a chain whose first error has no mark and whose later attempt has only the email mark; the same with only the canary mark | that mark is on the chain's finding, the other is not | must be refused |

## Not tested, and why
- S3, D14, D15, D16 are text; the reviewers read them against the code.
- B6: existing tests pin those texts.
