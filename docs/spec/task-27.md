## Task 27: Run choice, seed and repeats on the start screen

**Goal:** choose the kind of run, the seed and the repeats from the start screen, and see before a hosted run what it sends and roughly how much. This changes parts of [Task 25](task-25.md); `snitch run`, the engine's behavior, the report format and the version (0.1.12) are unchanged.

**Behavior contract**
- "1 Run an evaluation" opens a submenu: `1 Smoke check  2 Full run  3 Seed and repeats  4 Back`. Full run then asks the mode and the attack cases folder as before.
- Seed and repeats are kept for the session only. Enter keeps a value, `d` returns to the env file's, and a value `snitch run` would refuse changes nothing. They appear in the "Same as:" command as `$env:` lines.
- Every confirmation shows seed and repeats (a smoke check always uses 1 repeat). Local asks `Start? [y/N]`.
- Every hosted run, not only the first, shows the notice of what is sent and to which host, then provider, model, calls, request limit and that content goes to an external provider. Only `send` starts it.
- Calls: the number of attempts, and a range of requests from the agent's `MAX_STEPS`, read from the file's text without running it. When it cannot be read, only the attempts are shown. A request limit below the lowest estimate is warned about, not refused.
- Status, two lines that never wrap: `Provider · Model · Target` and `Env · Seed · Repeats · Reports`, each written `Name: value`. A narrow terminal cuts the model name, then the target's, then the end of the line. Up and down move between the two lines and the menu, left and right within a line. Enter on Provider, Model or Env opens Provider and model; on Target, the Target menu; on Seed or Repeats, their questions; on Reports, the dashboard picker.
- A window too low for the logo gets the one-line header; if still too low, the blank line under it is dropped.

**Out of scope:** `snitch run`, reports, `compare`, the dashboard, detectors, defenses, the logo.

**Verification:** `tests/test_start_screen.py` and ruff; CI on the exact head. No live hosted or Ollama call; Maya checks by hand.
