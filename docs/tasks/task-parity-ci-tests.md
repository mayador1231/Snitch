# Task parity-ci: test list

| Test | Proves | Input or situation | Expected | Kind |
| --- | --- | --- | --- | --- |
| T1 | S1, D1, D4, D5 | 13 scripts x 5 modes, stand-in agent | equals the translated record; 2 steps each, 1 for `too-long` | normal |
| T2 | S2, D2 | the same 65 with the real agent, gated on that parameter | equals the translated record, error texts included | normal |
| T3 | D3 | the fixed canaries, and a pair that shares 8 characters as positive control | no shared run of 8; the control has one | must be refused |
| T4 | D6 | stand-in, mode D2 with D2 really off (`off-list-email`), mode D3 with D3 really off (`data-canary`) | findings differ from the record; with the defense on they are equal (T1) | must be refused |
| T5 | B1 | `tests/test_gating.py`: the parity test is gated on the real-agent parameter only | pinned; moving the gate to the whole function or to the stand-in is detected | regression |
| T6 | B2 | the existing tests at the end of the parity file | pass unchanged | regression |

## Not tested, and why
- D7 is text; the reviewers read it.
- B3: `git diff origin/main -- tests/fixtures src` is empty, checked by the build session.
- D1 off is not visible here: the scripted answers ignore the prompt, so D1 changes nothing the record holds.
