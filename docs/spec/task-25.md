## Task 25: New start screen for a bare `snitch`

**Status:** approved by Maya on 2026-12-13 (screen as demonstrated, with the submenu footer and the key and error rules below).

**Goal:** a bare `snitch` in a terminal shows the approved design: header with logo, one status line with selectable items, a menu and a footer. It replaces the Task 24 screen. `snitch run`, `compare` and `view` with arguments behave exactly as before. There is no free-text chat with a model.

### Layout

```
▄█████▄
▄▄ ▄ ▄▄
▀▀ ▀ ▀▀   Snitch v0.1.12
▀██ ██▀   <project folder>
  ▄▄▄
   ▀

Ollama OK · Model qwen2.5-7b-jsonfix OK · Target DocAssistant OK · .env OK · Reports 4 found

What do you want to do?
> 1  Run an evaluation     chosen model · rough duration · asks first
  2  Compare two reports   before / after
  3  Open the dashboard    pick two reports
  4  Help
  5  Quit

↑↓ move · ←→ status · Enter select · numbers jump · q quit
Internal results: not for publication
```

(The chevron is drawn as `›`; `>` above stands for it and is the plain fallback.)

### Follow-up (requested by Maya, 2026-12-13)

These replace any bullet below that says otherwise. The layout above shows the smaller six-row logo Maya chose in this follow-up; the rest of it is unchanged.

- **Drawn at once:** the status checks run first, side by side, each limited to 1.5 seconds; one that does not answer in time reads UNKNOWN. Nothing is written until they finish, then the whole screen goes out in one write. The Ollama list is asked from `127.0.0.1` when the address says `localhost`.
- **Height:** the full screen when it fits without scrolling; otherwise a one-line header `Snitch v<version> · <working folder>` instead of the logo; otherwise only `Please enlarge the window`, where only `q` acts. A resize redraws while a single key is awaited.
- **Alternate screen:** entered with the first draw and left on every exit path, errors included, with the cursor shown. Where escape codes cannot be enabled, the screen is only cleared once. Never without a terminal.
- **So that output is not lost** there (no scrollback): after an action that printed something, `Press Enter to return to the menu`; help, compare output, the report list and the run confirmation are shown a window at a time when longer than it.
- **Added to the manual check:** after `q` the old terminal content is back.

### What the code supports today

- **Providers, two:** local Ollama, and one hosted kind: any OpenAI-compatible chat-completions endpoint (an NVIDIA Nemotron endpoint is one instance). The hosted kind has been tested only against a fake server, never a real one; a real endpoint may refuse parts of the request (HTTP 400).
- **Targets, one kind:** a Python agent file. There is no list or discovery of agents, and Snitch ships none. DocAssistant is such a file in its own repository; the small agent under `tests/` is a test helper and is not offered.
- **Local models:** only `qwen2.5-7b-jsonfix` is supported; the run's own check may refuse any other.

### Behavior contract

**Entry**
- The screen opens only when input and output are both terminals. Otherwise (pipe, file, CI) Snitch prints the full help (of `snitch` and of each command) and exits 2 at once, never waiting for input. Any argument behaves as before.

**Header and logo**
- The logo is exactly these six rows, 7 columns each (trailing spaces included), in the terminal's default foreground (white on a dark window):

  ```
  ▄█████▄
  ▄▄ ▄ ▄▄
  ▀▀ ▀ ▀▀
  ▀██ ██▀
    ▄▄▄  
     ▀   
  ```

- Beside the third and fourth rows: exactly two text lines, `Snitch v<version>` and the working folder. A folder too long for the width is shortened from the left.
- Fallback: when the output encoding cannot write the block characters, or the terminal is too narrow for logo and text side by side, the header is the same two text lines with no logo. When the encoding is the reason, separators, arrows and chevron become plain ASCII too. A font that lacks a glyph cannot be detected.

**Settings**
- The start screen reads `./.env` if it exists, with the `--env-file` rules; real environment variables win. Runs started from the menu pass the used file's absolute path, and the printed command shows it. `snitch run` still reads no file by itself.

**Status line**
- One line; wider than the terminal, it wraps between items, never inside one. Each status is the word OK, MISSING or UNKNOWN, or CONFIGURED for a hosted provider (always a word, never colour alone).
- Ollama: OK when the one list-of-models request answers; MISSING when it does not; UNKNOWN when it is not asked (invalid settings, or an Ollama address that is not this machine). With the hosted provider selected the item reads `Hosted CONFIGURED` when the env file holds the address, the model name and a key (presence only; nothing is checked at the endpoint, which is never contacted for the status) and the hint line is `Hosted: configured, not contacted for this status`, unless something else is wrong. It reads `Hosted UNKNOWN` when one of them is missing (the hint names the missing settings, never a value) or the file cannot be read.
- Model: OK when installed with tool support; MISSING when no name is set, it is not installed or it lacks tool support; UNKNOWN when it could not be asked. Hosted: CONFIGURED or UNKNOWN, together with the Hosted item.
- Target: the agent's own identifier, read from the agent file's text **without running the file**. OK when the file exists and the identifier can be read; MISSING when unset or not found; UNKNOWN when the identifier cannot be read this way (does not block a run). OK does not promise that the file loads.
- `.env`: OK when `./.env` is present, readable and the merged settings are valid; MISSING when there is none (not a blocker if the environment supplies the settings); UNKNOWN when unreadable or the settings are invalid.
- Reports: the number of JSON report files under `./reports`; `0 found` when there is no folder. Looking never creates it.
- When something is not OK, one short hint line follows, for the first such item only. It never installs or downloads.
- The status is checked again each time the menu returns after an action, and it always shows what a run would use.
- Printed values are limited to the version, folder, model names, agent identifier, env file and agent file paths, the hosted host and a non-local Ollama address without user name, password or query. A key or other setting value is never printed.

**Menu, status items and keys**
- Up and Down move the chevron through one cycle: the status line, then lines 1–5. On the status line, Left and Right move between the three selectable items: Ollama, Model and Target. `.env` and Reports are not selectable.
- Enter selects. `1`–`5` move the chevron to that menu line (Enter still selects). `q` quits. The screen opens with the chevron on line 1.
- Where single keys cannot be read or lines cannot be redrawn, the menu takes a typed `1`–`5`, `m` (provider and model), `t` (target) or `q`, followed by Enter.
- The current line or item is marked by the chevron, not by style alone. Styles are only bold and dim; no colour.
- `q`, choice 5, end of input and Ctrl+C outside a run: `Bye.`, exit 0.
- Inside a choice menu the footer reads `↑↓ move · Enter select · numbers jump · q back`, Left and Right do nothing and `q` goes back.

**Provider and model menu** (Enter on Ollama or Model)
- One entry per model already installed in the local Ollama. A model without tool support is listed but cannot be chosen; models other than the supported one are marked `not supported`. With a non-local Ollama address none are listed: that address is set only in the environment or env file.
- One entry `Hosted: <model> at <host>` when `./.env` holds a valid hosted address, key and model.
- `Hosted, from another env file`: asks for the file's path (never for a key).
- `Back`. `q` also goes back, without changing anything.
- Nothing is pulled, downloaded or loaded.

**Target menu** (Enter on Target)
- The agent file named by the environment or `./.env`; any other file chosen earlier in this session; `Another agent file` (asks for its path); `Back`.
- Choosing a file reads its identifier as above and does not run it.

**Session choice**
- A choice lasts until the screen closes. It is never written to `.env` or any file, and does not change the shell's environment.
- It applies to the status line and to runs started from the menu. Compare and dashboard ignore it.

**Hosted: notice and key handling**
- Choosing a hosted entry shows: the host and model; that the attack texts, documents, fake canaries, the agent's instructions, private notes and tool definitions are sent there, with your key as authorization; and that you are responsible for the provider's terms.
- The menu never asks for, shows or stores a key.
- A hosted run takes address, key and model from one env file, the one named in the printed command. If the environment already sets `SNITCH_API_KEY` or `SNITCH_API_BASE_URL` (which would win over the file), the menu refuses the hosted run and says to remove them.
- The agent file runs inside Snitch and can read the key. Use only an agent you trust.
- No printed command, `$env:` lines included, holds the API key or anything derived from it; if it would, nothing is printed or started.
- A typed env file path is shown. Of its content only the model, the hosted host and the request limit are displayed, and nothing else is logged.
- What was confirmed is what is sent to: provider, model, agent file, address, key and request limit are fixed for the run, even if the env file changes after the confirmation.
- When the hosted provider comes from the settings rather than from a menu choice, the notice is shown before the confirmation.
- An endpoint error is shown briefly and the menu returns. No failure shows a stack trace or a secret.

**1 Run an evaluation**
- Refused with the hint line when the status is not ready.
- With a non-local Ollama address: the questions are asked, the command is printed and nothing is run.
- Asks only (Enter at the first two questions cancels): smoke check or full run; for a full run, vulnerable, defended, or defended with chosen defenses; attack cases folder (Enter = shipped placeholder examples; a typed folder shows only counts per objective).
- Before starting it shows provider, model, kind of run, the agent file path (it will run with your rights), a rough duration and the equivalent command.
- **Local:** `Start? [y/N]`; only `y` or `yes` starts. **Hosted:** also shows the host and the request limit, and starts only when the word `send` is typed. Every hosted run asks again.
- Rough duration: the recorded time of the newest report under `./reports` with the same kind of run and model, stated as such. With none: `a few minutes` for a smoke check, `tens of minutes to hours` for a full run, stated as a guess; for an HTTP agent, always `unknown (depends on your agent)`, whatever reports exist.
- The run goes through the same code as the command line, so reports and exit status are equal, and an earlier report is never overwritten. Live progress and Ctrl+C during a run stay as in Task 24.

**2 Compare two reports / 3 Open the dashboard**
- Both list up to 20 newest JSON files under `./reports`, ask for Before and After (number or path, Enter cancels), print the equivalent command and run `compare` or `view`. `view` writes a new HTML file and opens it as it does today.
- Compare still refuses reports with a different provider or model, with its own message.

**4 Help**
- Prints the normal help of `snitch` and of each command, then returns to the menu.

**Equivalent command**
- Pasted into Windows PowerShell it does the same, including paths with spaces, quotes or `$`. A session choice that differs from the file and environment is shown as `$env:` lines before the command, with a note that they stay set in that window. No line ever holds a key. On macOS and Linux the settings stand in front of the command on the same line, quoted for bash and zsh, and do not stay set.

**Unchanged limits**
- Standard library only, no new dependency. No network except the local Ollama model list, and the run itself after its confirmation. Nothing is installed or downloaded.

### Testing

No real terminal, no live model, no real endpoint. Keys, typed lines, terminal-or-not, width, output encoding and styling support are injected; Ollama, the hosted client, the agent target, the clock and the browser are fakes. Cases include:

- The six logo rows compared character for character; the fallback on an ASCII encoding and on a narrow width.
- Each status word with a good and a failing case; the wrap at a small width.
- Arrow movement across status items and menu lines; both choice menus; a choice leaves `.env` byte-identical and the environment as it was.
- A planted key or password never appears in any output or file.
- Hosted: anything but `send` sends nothing; a key or address in the environment is refused.
- Non-terminal: help, exit 2, no file read.
- An agent file that would leave a marker when executed leaves none before confirmation.
- An existing report is byte-identical afterwards.

A manual check by Maya, in Windows Terminal and in the classic PowerShell window, covers what fakes cannot: the glyphs and the arrow keys. No live hosted run is part of this task.

### Out of scope

Free chat; typing or storing keys; more than one hosted endpoint per env file; listing a provider's models; new provider or agent kinds; `--reuse-baseline`, `--out` and `--benign` from the menu; editing settings; installing or downloading anything; colour; Git Bash (mintty) key handling; engine, detectors, defenses, report format and version number.

Removed from the Task 24 screen: the settings-file question, the per-provider readiness blocks, "Open report folder" and "Re-check readiness".
