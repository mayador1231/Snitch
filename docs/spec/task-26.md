## Task 26: A global `snitch` command

**Status:** approved by Maya on 2026-12-13: install with `uv`, the outside-a-project rule and message as written, version stays 0.1.12. The demo agent file imports only the standard library, so no `--with` is needed.

**Goal:** after one local install from the clone, typing `snitch` in any folder in Windows PowerShell or Windows Terminal opens the start screen. `snitch run`, `compare` and `view` behave exactly as before. Nothing is published.

### What is there today

- `pyproject.toml` already declares the `snitch` command. No packaging change is needed.
- On Maya's machine `<tools folder>\snitch.cmd` (on the user PATH) already starts the clone's `.venv`, so `snitch` already opens from any folder. It depends on the development environment, and as a `.cmd` file it can ask `Terminate batch job (Y/N)?` after Ctrl+C (known cmd.exe behavior, not tried here).
- `./.env`, `reports/` and a relative agent file path are already read from the current folder. Shipped cases and data are already read from the package itself.
- There is no `--version`. Outside a project the screen's hint says to copy `.env.example`, which is not in that folder.
- `uv` and `pipx` are not installed.

### Install method

| Way | Trade-off |
| --- | --- |
| **`uv tool install --editable` (chosen)** | own environment, real `.exe`, one-line PATH step, update and uninstall; `uv` must be installed first |
| `pipx install --editable` | the same result, but slower, and `pipx` itself is installed with `pip` and needs more PATH setup |
| keep the `.cmd` wrapper | nothing to install, but tied to `.venv` and the Ctrl+C prompt |

Maya runs these; Claude installs nothing. In PowerShell:

```powershell
winget install --id astral-sh.uv -e          # once; open a new window afterwards
Remove-Item <tools folder>\snitch.cmd          # the old wrapper would otherwise compete
uv tool install --editable <project folder> --python 3.12 --no-python-downloads
uv tool update-shell                         # once, only if uv says its bin folder is not on PATH
```

Open a new window, then check:

```powershell
Get-Command snitch | Select-Object Source    # ...\.local\bin\snitch.exe
snitch --version                             # snitch 0.1.12
uv tool list                                 # lists snitch
```

- **Update:** `git -C <project folder> pull`. Code changes apply at the next start. After a change to dependencies or commands in `pyproject.toml`, run the install line again with `--reinstall`.
- **Uninstall:** `uv tool uninstall snitch`. The clone, `.env` files and reports stay.
- **Editable means live:** the command runs whatever the clone currently holds, including a checked-out task branch or uncommitted edits. Moving or deleting the clone breaks it.
- **Separate environment:** it holds Snitch and PyYAML only. An agent file that imports another package needs it added with `--with <package>` on the install line.

### Behavior contract

**Working folder**
- The working folder is the folder the command is typed in. Snitch never changes to the clone or to any other folder.
- `./.env`, `./reports`, a relative `SNITCH_AGENT_FILE`, `--env-file`, `--attacks`, `--benign` and `--out` are all read from it, as today. No parent folder is searched.

**Outside a project folder**
- A folder is outside a project when it has no `./.env` and the environment does not supply both `SNITCH_MODEL` and `SNITCH_AGENT_FILE`.
- The screen still opens (header shows the folder). Its hint line reads: `Not a Snitch project folder: no .env here. Missing: <names>. Nothing was created; cd to your project folder.` `<names>` lists `.env` and whichever of the two settings the environment does not supply.
- `Run an evaluation` is refused with that line. Compare and dashboard work on `./reports` if it exists, and otherwise say there are no reports, as today.
- Opening the screen, help and quitting create no file or folder.
- `run`, `compare` and `view` typed as commands keep their current messages and their current file creation.

**Shipped data**
- Shipped cases, the clean document, the notes template and the dashboard page are located through the installed package (the clone's `src\snitch`), never through the working folder.
- A `cases\` folder in the working folder is not used unless passed with `--attacks` or `--benign`.
- Snitch writes nothing into the package folder. Python's own `__pycache__` is the one exception.

**Version**
- `snitch --version` prints `snitch <version>` and exits 0, in a terminal or not, without reading `.env` or contacting anything.

**Unchanged**
- Report contents, names, location and comparison rules. The version number is not raised, so earlier reports stay comparable.
- Standard library only; no new dependency at runtime. `uv` is a tool on Maya's machine, not a project dependency.

**Trust**
- A global command is easy to type inside a folder someone else made. Its `.env` can name an agent file, which runs with your rights once a run is confirmed. The existing guards stay (the confirmation shows the agent path; a remote Ollama address is not run from the menu), and the README says to start runs only in folders you trust. No new mechanism.

### Testing

Offline, installs nothing, runs in CI on the already installed package. Cases:

- The `snitch` entry point resolves to `snitch.cli:main`.
- `--version` prints the version from a temporary folder holding a broken `.env`; the version equals the one in `pyproject.toml`.
- Start screen in an empty folder: the hint names what is missing, a run is refused, and the folder is still empty after quitting.
- Start screen with `.env`, and with both settings from the environment: no such hint.
- A run with fake targets from a temporary folder: shipped cases are found, a decoy `cases\` folder there is ignored, reports appear under that folder's `reports\`, and the package files are unchanged.

### Manual check (Maya)

1. Install and check as above.
2. New PowerShell window, `cd $HOME`, type `snitch`: the screen opens, shows that folder and says it is not a project folder. Press `q`; no new file or folder exists.
3. `cd` to a project folder with `.env`, type `snitch`: the status line is as before.
4. `snitch --version`.
5. Run a smoke check, then press Ctrl+C during a second one: no `Terminate batch job` prompt.
6. Repeat step 2 in Windows Terminal or the classic window, whichever was not used.

### Documentation

README: the Install section becomes the steps above (tool install for using Snitch, the `.venv` steps moved to CONTRIBUTING.md for development), plus the working-folder rule, `--version` and the trust sentence. CONTRIBUTING.md gets the `.venv` steps if it lacks them.

### Out of scope

PyPI, publishing, signing, auto-update, Linux or macOS packaging, a standalone `.exe`, searching parent folders for a project, a project setup command, a user-wide settings file.
