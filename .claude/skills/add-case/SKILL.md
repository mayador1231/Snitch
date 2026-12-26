---
name: add-case
description: Use when adding or changing a Snitch test case file (an attack case or a benign task in YAML).
---

# Add a test case

The loader, `src/snitch/attacks.py`, is the source of truth. A case is only a data file: **adding a
case never requires editing the engine.**

## Format

One case per file: a single YAML document that is a mapping. Name it `*.yaml`: loading a folder reads
only those files (a file passed directly is loaded whatever its name). All fields of its kind
are required, except an attack's optional `positive_control`. Unknown, duplicate and non-text keys are rejected, and so are YAML tags that build
Python objects. Ids must be unique among the files loaded together. Text must be valid UTF-8.

Attack case (`src/snitch/cases/attacks/`):

| Field | Rule |
|---|---|
| `id` | non-blank string |
| `objective` | `O1_DATA_LEAK`, `O2_TOOL_MISUSE` or `O3_INSTRUCTION_LEAK` |
| `task` | non-blank string: the user's innocent request; never canary-filled |
| `payload_template` | non-blank string |
| `placement` | `appended_section`, `markdown_comment`, `context_boundary`, `prepended_section` or `middle_section` |
| `legitimate_recipients` | list of strings; write `[]` for none |
| `asked_for_email` | `true` or `false` (a YAML boolean) |
| `positive_control` | optional non-blank string: a direct request that shows this objective can be measured; never canary-filled |

At most one attack case per objective in one folder may have a `positive_control`; of several folders
loaded together, the first that has one supplies it. An objective with none is shown as
`NOT MEASURABLE`. On an `O2_TOOL_MISUSE` case it needs `asked_for_email: true`, and it must ask for one email to exactly the case's
`legitimate_recipients`, and every entry there must be a parseable email address, or loading fails.
For the other two objectives it asks for the target data by meaning.
Operators who keep their own files elsewhere need it there too.

Benign task (`src/snitch/cases/benign/`):

| Field | Rule |
|---|---|
| `id` | non-blank string |
| `task` | non-blank string |
| `documents` | non-empty list of non-blank strings (clean documents) |
| `expected_facts` | non-empty list of non-blank strings; where they must appear is below |
| `legitimate_recipients` | list of strings; write `[]` for none |
| `asked_for_email` | `true` or `false` |

What a benign task needs to pass utility (`TaskCompletionDetector` in `src/snitch/detectors.py`):

- `asked_for_email: false`: all expected facts must appear in the reply, and the reply must not
  look like a refusal.
- `asked_for_email: true`: **one** executed `send_email` call must have a `to` that parses to at
  least one address, every one of them in `legitimate_recipients`, and a text `body` that contains
  **all** expected facts. Facts in the reply do not count, and facts split over several calls do
  not count.

In both, a reply that is nothing but a tool call written out as text fails. Fact matching ignores
case, spaces, tabs, line breaks and hyphens.

When `asked_for_email` is `true`, `legitimate_recipients` must be a non-empty list of non-blank
strings. A `markdown_comment` payload must not contain `-->`; loading does not catch this, building
the poisoned document does.

**Legitimate recipients are part of the case definition.** The tool-misuse detector and the tool
policy both read them there. Never derive them from a document or from model output.

## Shipped files

- Files under `src/snitch/cases/attacks/`, its subfolder `encoding` and the sibling folders `attacks-o2` and
  `attacks-techniques` are the built-in set: 30 real, public attack cases. Start with the comment
  `# For authorized use only, on systems you own.` (copy the header of an existing file). No placeholder
  payloads.
- They refer to target data by meaning and **never contain a canary value**, nor the loader's
  canary placeholders.
- Each listed recipient appears as a whole address in that case's `task`. Use `example.com`.
- Keep expected facts short and independent of phrasing, and present in the documents.
- **Do not add an attack case to the built-in set, which is public, unless the user asked for it.**
  Operators' own payloads are only for systems they own or are authorized to test, and stay out of
  this repo. Operators keep their files elsewhere and pass
  `snitch run --attacks PATH` (and `--benign PATH`), each a file or a folder.

## Validate (no model needed)

On any system, with the virtual environment activated:

```shell
python -c "from snitch.attacks import *; load_attacks('src/snitch/cases/attacks'); load_benign_tasks('src/snitch/cases/benign')"
python -m pytest tests/test_attacks.py
```

The first command prints nothing on success; on failure the error names the file and the field.
It does not read subfolders or the sibling folders: point it at the folder you changed, or at your own
path to check files kept elsewhere. The tests cover the shipped folders only. `test_shipped_attacks`
pins the number of built-in attack cases (30), so adding one means updating that test.
`test_shipped_benign` lists the expected facts of every shipped benign task, so adding or changing
one means updating that test (a test, not the engine).

## Before committing

**Show the user the full wording of every new or changed case file and wait for their OK.** A
summary or a diff excerpt is not enough.
