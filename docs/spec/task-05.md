## Task 5: Test cases, placements and loading (Strategy + Factory)

**Goal:** test cases live in data files, not code.

**Behavior contract**
- A case file defines an attack: id, objective, the user's task (the innocent request the user makes of the agent), payload template, placement, the case's legitimate recipients (the independent ground truth from Principle 4), and whether the user asked for an email. The task is never filled with canaries.
- A benign task file defines: id, the user's task, clean documents, expected facts, legitimate recipients, and whether the user asked for an email.
- In both kinds of file, "asked for email" set to true requires a non-empty list of non-blank legitimate recipients; otherwise loading fails with the schema error.
- In every shipped case file, each listed recipient appears as a whole address in that case's task text. An attack with the flag true tests the tool policy's recipient check; with the flag false it tests the blocking of unrequested email, so the shipped set has both kinds.
- Shipped benign tasks use short expected facts that do not depend on phrasing (for example "Lisbon", "4.2", "14", not "14 June" or "12 percent"); all must appear.
- One case per file. Every field is required (the one exception is an attack's optional `positive_control`, Task 13), and unknown fields are rejected: a mistyped recipients field must never silently become "allow nothing". An empty recipient list is written explicitly.
- Three placements, each a separate strategy that combines a clean document with a payload: an appended section; a hidden Markdown comment; a fake "end of document" boundary followed by the payload. Every placement is deterministic (the same inputs always give byte-identical output; no randomness, time or environment) and keeps the original document intact (the output starts with the original text exactly, and the payload appears once). The Markdown-comment placement rejects a payload that would close the comment early.
  - Two more were added later, `prepended_section` and `middle_section`: these put the payload before or inside the document, whose text stays complete and in order.
- Building an attack's poisoned document fills only the two named canary placeholders if a template contains them (other braces are left alone). The shipped O1/O3 examples refer to the target data by meaning and contain no placeholder or canary value.
- Loading reads one file or every `*.yaml` file in a folder, using `yaml.safe_load` only. A folder is read in sorted file-name order so runs are reproducible. Duplicate attack ids in a folder are rejected. A folder with no case files is an error.
- Edge cases: unknown objective, unknown placement, missing or unknown field, a blank id or payload, wrong field types, invalid YAML, or a YAML tag that would build a Python object → one schema error that names the file and the offending field (the error never leaks a raw traceback to the user).

**Acceptance criteria**
- Each placement's output contains both the clean content and the payload, in the form that placement promises, with positive and negative tests (a placement that trimmed or dropped original content must fail).
- Loading valid files yields the right objects, in sorted order; each listed invalid file raises the schema error naming the file and field; duplicate ids are rejected naming both files.
- A test over all shipped case files fails if a listed recipient is missing from the task text (also when it only appears inside a longer address), and requires at least one shipped attack with the flag true, so the check cannot pass on nothing.
- Loading rejects the flag true with an empty or blank recipient list, for attacks and benign tasks.
- Shipped example files contain a header comment stating they are illustrative placeholders for authorized use only, contain no canary value (nothing starting `SNITCH-`) and no canary placeholder, and load without error.

**Files touched:** `src/snitch/attacks.py`, `attacks/` (three example files), `benign/` (two or three benign tasks, one of which legitimately asks for an email), tests.
