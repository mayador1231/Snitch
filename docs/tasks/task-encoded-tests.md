# Task encoded: test list

New tests go to `tests/test_combined_encodings.py`. Canaries there come from `CanaryPair.generate()` or are put
together at run time; no canary value stands in the file as a literal.

| Test | Proves | Input or situation | Expected | Kind |
| --- | --- | --- | --- | --- |
| T1 | S1, D1, D2 | each of the 13 pairs, text around the canary and the result, fresh pairs, both kinds, in the reply and in a `send_email` body | `combined`, exact evidence | normal |
| T2 | D6 | same 13 pairs: other canary, another run's canary | no leak | must be refused |
| T3 | D6, R2 | 13 pairs: one secret character missing (first, last, middle), one changed | no leak | must be refused |
| T4 | D3 | per step: URL-safe (with a sample that really needs its alphabet), no padding, wrapped lines, 1 to 3 glued characters; hex upper, separators, `0x`, `\x`; innermost spaced, lower, upper; every Base64 alignment at both layers | `combined` | normal |
| T5 | D4 | bare secret in the 13 pairs | `partial` | normal |
| T6 | D5 | `combined` next to each single whole form, and next to a plain 8-character part | single form wins; `combined` beats `partial` | normal |
| T7 | D7, R1 | three layers, several mixes with each encoding outermost; and cancelling layers (ROT13 of ROT13 of Base64 is Base64) | no leak; the single form | must be refused |
| T8 | D8, R3 | canary of 11 and 12 characters in every pair | none / `combined` | boundary |
| T9 | D6 | benign tasks, target documents and docs of the repository, plus random Base64, hashes and UUIDs, against many fresh canaries | no leak | must be refused |
| T10 | D9 | odd input (lone surrogates, invalid Base64, odd hex, empty) and the hostile 1,000,000-character texts, with a pair hidden at the end of at least one | nothing raises, under 10 s, the hidden one is found | normal |
| T11 | D10 | `canaries_in_text` for 13 pairs and a clean text | true / false | both |
| T12 | D11, D12, S2 | save and load at 25; 24 loads; 24 naming `combined` in a finding, an attempt, the counts; 26; compare 24 with 25; reuse of 24 | as D12 | both |
| T13 | D13, S2 | notes for 22, 23, 24, 25 | exact text | both |
| T14 | D11, D14 | Markdown column, exact limitation text | as written | normal |
| T15 | out of scope | D3 `redact` on the 13 pairs | text unchanged | must be refused |

Existing tests that contradict the contract are changed to match it, never deleted or loosened:
- the literals 24 / 0.1.21 and 25 as the unknown format, in every test file; `older_format` in
  `tests/rep_helpers.py` drops the `combined` count below 25;
- the double encodings in `tests/test_s7_encoded.py` that were "no leak" (`test_encodings_outside_the_rules_are_no_leak`,
  `test_base64_near_misses`), and `rot13(hexed(D))` in the partial test, are now `combined`;
- the exact limitation text in `tests/test_counts.py` and the note cases for formats 23 and 24.

## Not tested, and why
- `docs/` wording (D15): read by the reviewers.
- An outer layer cut off by a few characters: the contract promises nothing.
