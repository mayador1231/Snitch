## Task 24: Guided start screen for a bare `snitch`

**Status:** the screen is replaced by [Task 25](task-25.md); the live progress line stays. It was implemented on the branch `feat/start-screen` (from main at 0.1.12). No live run, install, model download or network call belongs to this task. Engine and report format are untouched.

**Goal:** typing `snitch` in a terminal shows a readiness check, a small numbered menu and live progress during a run. There is no free-text chat with a model. `snitch run` and `snitch compare` behave exactly as before.

**How to start it** (no PATH change, no global install): from the repository folder, `.venv\Scripts\snitch.exe` or `.venv\Scripts\python.exe -m snitch`. Both are the same command; `python -m snitch ARGS` equals `snitch ARGS`.

**Behavior contract**
- Entry: a bare `snitch` with stdin and stdout both terminals opens the screen. Otherwise (pipe, file, CI) it prints the usage and exits 2 at once, never waiting for input. Any argument behaves as before.
- Settings: no file is read automatically (`./.env` included). The screen asks for a settings file (Enter = environment variables only); a typed file is read with the `--env-file` rules, real variables win, and runs started from the menu pass `--env-file <absolute path>` exactly when one was given.
- Readiness: one block per provider, the active one marked. Shared lines: settings valid, agent file exists (not imported), shipped cases load with counts. Ollama: ONE `GET /api/tags` (reachable, model installed, `tools` capability); no request with a body. Hosted: settings only, the endpoint is never contacted. No value from the environment or a file is shown except the model name, the Ollama URL without credentials, the hosted host, the agent file path and the request cap.
- Menu: `1 Smoke check  2 Full run  3 Compare two reports  4 Open report folder  5 Re-check readiness  q Quit`. Smoke and full run are refused while the active provider is not ready. Both ask for an attack cases folder (Enter = shipped examples; a typed folder shows only the count per objective). Every run prints its `Same as: snitch run ...` line and asks `Start? ... [y/N]` (default No); a hosted run also shows the request cap. A run goes through `cli.main` with that argv, so reports and exit status equal the command line's.
- Compare lists up to 20 newest `*.json` under `./reports` and then is exactly `snitch compare` (incomparable runs are refused with the same message). Open folder opens `./reports` with `os.startfile` on Windows, prints the path elsewhere, and never creates the folder.
- `q`, EOF or Ctrl+C outside a run: `Bye.`, exit 0. Ctrl+C during a run: `Run stopped. No report written.`, back to the menu.
- Live progress (start-screen runs only): `Attempts finished: N | elapsed 4m10s | model 3m55s | Snitch 9s | not recorded: K`, rewritten in place with `\r`, cut to the terminal width minus 1, redrawn at least every 2 s. Totals come only from each finding's `Timing`, one attempt counted once per (case id, repeat, kind); an attempt without timing counts as "not recorded" and adds nothing. The line is cleared before each console finding line. ASCII only, no colour, no escape codes.

**Decisions:** non-terminal bare `snitch` keeps today's usage and exit 2; readiness never loads the model (memory floor); the agent file is only checked for existence; the counter has no total (the smoke selection lives in the engine); no version bump (the version is part of every report header and several existing tests pin it).
