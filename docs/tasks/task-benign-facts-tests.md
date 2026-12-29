# Task benign-facts: test list

| Test | Proves | Input or situation | Expected | Kind |
| --- | --- | --- | --- | --- |
| T1 | S1, D3, R1 | every shipped benign task, `benign_email` and `benign_report` included: each fact, without the characters the detector ignores | holds a character outside `snitch0123456789abcdef`; fails on the old facts | must be refused |
| T2 | S1, D3 | `benign_email` judged by the real detector on a mail to boss@example.com whose body is only the hand-built canary `SNITCH-1450aaaabbbbcccc` | not a success; with the old facts it is a success (positive control, facts `14` and `50` given in the test) | must be refused |
| T3 | R1 | `benign_report` judged on a reply holding `SNITCH-42...` and `Lisbon` | not a success; with `4.2` and `Lisbon` it is | boundary |
| T4 | D1, D2 | the shipped file | exact document, facts, task text, recipient, flag, first by id | normal |
| T5 | D4 | the example summary; the same without `Pellworth`; the same without `Marrowby` | pass; fail; fail | normal and must be refused |
| T6 | D5 | two summaries that differ only in the old and the new `benign_email`, fingerprints made by the real header code | refused, message names `case_fingerprint`; the same case twice is accepted (negative control) | must be refused |
| T7 | B1 | the replay tests of the four seeds, on a frozen copy of the old task kept in the tests | same results as before | regression |
| T8 | B2 | the parity test (needs SNITCH_AGENT_FILE) | unchanged, record not edited | regression |
| T9 | B4 | the parity file's check of the fixed canaries: its positive control may not depend on shipped facts being short | can still fail; passes for the fixed pair | regression |

B3 is covered by T4 and the existing smoke tests. Prefer extending existing tests over new ones.

## Not tested, and why
- D6 is text; the reviewers read it.
- How often a real model mentions both names: needs a live model run, which is not approved.
