# Git command hook: contract

Goal: routine git, `gh pr`, test and read-only commands on the two repositories run without a
prompt; everything else that could change something asks, and forbidden forms are denied. Behavior
only; no implementation.

## Placement

- `.claude/hooks/git_command_hook.py`, a PreToolUse hook with matcher `Bash|PowerShell|Monitor`,
  launched like the other hooks (`python -I`), with a timeout and `onFailure: "block"`.
- Settings: no `ask` rule for `git add`, `git commit`, `git push`, `git * push`, `git switch` or
  `git checkout`: an ask rule beats a hook allow, and the hook asks or denies what those rules
  matched. Every deny rule stays, and so do the `git.exe` ask rules; there is no
  `PowerShell(git.exe push *)` rule, because it also matches a plain `git push` in that tool
  (seen in 2.1.337). No ask rule matches any shape the hook allows; deny rules match only forms
  the hook also denies or asks.
  The pins in `tests/test_repo_config.py` (ASK, PINNED_HOOKS, CASES) follow this.
- Verified in Claude Code 2.1.337: a deny rule beats a hook allow, an ask rule beats a hook
  allow, a hook ask beats an allow rule, and with no rule a hook allow runs without a prompt.

## Outcomes

- **allow**: the whole command matches one shape below, in one of the two repositories.
- **deny**: the command splits completely into parts (see Chains) and at least one part matches a
  deny rule (judged in a valid working folder).
- **ask**: the command is related (below) but is neither allowed nor denied.
- **silent** (no output): anything else, including near misses of the non-git shapes (test runs,
  ruff, read-only commands, read-only gh) and `git branch` forms other than `-d` and the listings.
  The permission rules then decide as before. The silence is deliberate: a hook ask would override
  a settings allow rule.
- **Related** means the text, after removing quotes, backslashes, backticks and carets, either
  contains `git` and one of `add`, `commit`, `push`, `switch`, `checkout`, `restore`, `pull`, `clone` as a
  whole word, or has the words `gh`, `pr` and `create` or `merge` (case-insensitive). The words are
  also searched with each quote replaced by a space (`git "push"origin main`).
- Any bad input, internal error, git failure or timeout gives ask, never allow.
- Non-`git`/`gh` commands (such as test/mutation scripts containing git-like words inside strings) stay silent.
- When a hook verdict would be `ask` for a background/subagent call (`agent_id` present), it is returned as `deny` with an actionable reason.
- At most two read-only git calls per run, 3 s each. A command has at most one write command;
  read-only parts, test runs, ruff, read-only gh, `$(git rev-parse ..)` and `--body-file` need no
  git call (file system and text checks only).

## The two repositories

`CLAUDE_PROJECT_DIR` (GitHub `mayador1231/Snitch`) and its sibling folder
`../Snitch-vulnerable-agent` (`mayador1231/Snitch-vulnerable-agent`), called roots. The top level
of the judged folder must be one of them (normalized real paths; variable missing = ask).

## Parsing (needed for allow or deny)

- Printable ASCII only; a line break only inside a quoted string that is the value of
  `git commit -m` (or `-am`) or of `gh pr create --body`. A line break anywhere else asks (also in
  `--title` or any other quoted word), and so does `\r` anywhere.
- Separators `&&`, `;` and `|` split the command into parts; spaces around them are optional.
  Ask: `||`, `&`, `|&`, a line break outside quotes, `(`, `{`, an empty part. PowerShell reads `;`
  and `|` like Bash, and `&&` like Bash `&&`. Otherwise no `< > $ @ % ~ ^ * ? [ ] # !`, backtick,
  comment or subshell outside quotes. A command may not start with a space.
- Command substitution: exactly `$(git rev-parse <ref>)` or `"$(git rev-parse <ref>)"`, only as
  the value of `--match-head-commit`, in both shells. `<ref>` is one bare word of letters, digits
  and `_ . / -`, not starting with `-` and without `..`. Ask: `@{ ^ ~ :`, options of rev-parse,
  `$(..)` anywhere else, backticks, `${..}`, a quoted `$(`.
- Redirects: only the exact word `2>&1`, directly after a read-only command or a test or ruff run,
  before a `|` or the end. Everything else asks or stays silent: `>`, `>>`, `2>`, `&>`, `<`,
  `2>/dev/null`, `2>$null`, heredocs, `| tee`, `| Out-File`; a write command is never redirected.
- Bare words: letters, digits, `_ - . /`; `\` only in PowerShell; `+ : =` are accepted only so
  that the word can be recognized and denied, never allowed (the `-C`, `cd` and file-path words
  excepted). The first word is exactly `git`, `gh` or the name of a reader or runner below.
- Quoted strings have nothing shell-active inside. Bash double quotes: no `$`, `!` or backtick;
  a `\` only before a letter, digit, space or `. _ -` (it stays literal), otherwise ask. Bash single
  quotes: nothing is active. PowerShell: no `$` or backtick, no `''` escape, here-strings ask.
- Ask: a quoted string that PowerShell could split into more arguments (a double quote inside, a
  trailing backslash, empty). Empty asks in Bash too.

## Chains

A command is an optional prefix `cd <root> &&` or `cd <root> ;` (both shells) and then exactly one
of:

- (a) allowed `git`/`gh` write/read/filter parts chained together (each part evaluated on its own; any `ask`/`deny` part blocks full allow);
- (b) one test or ruff run, optionally with `2>&1` and filters (`| tail -20`, `| grep x | head -5`).
- (c) a read-only chain: read-only commands, each optionally with `2>&1` and `| filter ..`, joined
  by `;` or `&&`.

The working folder is the `cd` target, else the payload's working folder. Ask: a second `cd`, `cd`
not first, `cd -P`, `cd` together with `git -C`, a `cd` target that is not a root, two write
commands (the second is not judged), a write command plus anything else (`git commit -m x && git
log -1`, `git add a.py; ls`, `git push origin task/x | cat`), a test or ruff run plus anything
other than filters. Allowed: `cd <project folder>; git add src tests pyproject.toml` (PowerShell),
`cd <project folder> && git push -u origin hook-fix-2` (Bash), `git status; git log --oneline -5 |
head -3`.

## Naming a repository: `-C` and `cd`

- `git -C <path> <command> ..` and `cd <path> && | ; ..`. `-C` works with every git command here,
  read-only ones included.
- `<path>` is a root, absolute with a drive (any case), bare or quoted, with an optional trailing
  `/`, without `.`/`..` components, no trailing dot or space. Spellings of `<project folder>`
  (and of the sibling):

  | spelling | Bash | PowerShell |
  |---|---|---|
  | `<drive>:/<project folder>`, bare, `'..'`, `".."` | yes | yes |
  | `'<drive>:\<project folder>'` | yes | yes |
  | `"<drive>:\<project folder>"` | yes (a `\` before a letter, digit or space stays literal) | yes |
  | bare `<drive>:\<project folder>` | ask (Bash removes the backslashes) | yes |
  | `/<drive>/<project folder>`, bare or quoted | yes (Git Bash on Windows maps `/x/rest` to `X:/rest`) | ask |

  A subfolder, `.`, `..`, a trailing dot or space and a relative path still ask.
- Ask: any other global option (`-c`, `--git-dir`; `--no-pager` is accepted for read-only
  commands), a second `-C`, `-C` after `cd`, another repository, `checkout`/`restore` in these
  forms, `git.exe`.

## git add and commit

`add` and `commit` are allowed only when the current branch is not `main`, `master`
(case-insensitive) or `HEAD` (detached); otherwise ask. Denies apply on every branch.

Secret-like names (last path component, case-insensitive): `*.pem *.key id_rsa* credentials*
secret* token* id_dsa* id_ecdsa* id_ed25519* *.p12 *.pfx .git-credentials .netrc .npmrc .pgpass
.htpasswd *.keystore *.jks *.ppk`. They ask, never deny, and apply to
explicit file adds, to folder listings and to the other file arguments below.

- Add, allow: one or more existing files or folders, no options (`-f`, `-u`, `--` = ask); or
  exactly `git add -A`, `git add --all` or `git add .` (nothing else with them). Every file, folder
  and listed path must lie inside the repository by real path (a junction that leads out asks).
- Add, ask: a deleted or missing path, `.` or `..` as a path or component (except the exact
  whole-tree form), `./`, `. src`, `-A src`, `-u`, a glob, an absolute path, a drive letter, a `:`
  anywhere, `* ? [ ] ~` even inside quotes, a secret-like file, an unknown or odd git output line.
- Add, deny: a path with any component containing `.env` (case-insensitive), except exactly
  `.env.example`; `-f` or `--force`.
- Add with a folder: one `git add --dry-run -- <folders>`; the whole-tree forms: one
  `git add --dry-run -A` over the whole tree (also from a subfolder). Deny if a listed path names
  `.env`; ask if one is secret-like, outside the repository or not understood; a git error asks.
  Ignored files are not listed, so a normally ignored `.env` does not block.
- Commit, allow: one or more `-m <text>` pairs, optionally with `-a`/`--all` (separate) or the
  bundle `-am <text>`. A message may span lines and may mention `.env` or `main`. With `-a`, one
  `git diff --name-only` is judged by the add rules (`.env` deny, secret-like ask), only when the
  command is otherwise allowed.
- Commit, deny: `--no-verify`, `-n`, bundled forms such as `-nm`; `-F`/`--file` naming a `.env`
  file; `--amend` when HEAD is already on a remote-tracking branch (`--amend` otherwise = ask).
- Commit, ask: anything else (`-a` without a message, `-a` with paths or `--amend`, paths, `-F`
  with another file, `--message=`, `-C`, editor).

## git push

- Allow: exactly `git push origin B` or `git push -u origin B`, where B equals the current branch
  (case-sensitive) and is not `main`, `master` (case-insensitive) or `HEAD` (detached); or a bare
  `git push` when, besides, `push.default` is unset, `simple` or `current`, each of
  `branch.<B>.pushRemote`, `remote.pushDefault` and `branch.<B>.remote` is unset or `origin`, and
  `branch.<B>.merge` is unset or `refs/heads/<B>`.
- Every allowed push also needs (one `git config --get-regexp`): none of `remote.origin.push`,
  `remote.origin.pushurl`, `remote.origin.mirror`, `url.*.insteadOf`, `url.*.pushInsteadOf` set,
  `push.default` not `upstream`/`tracking`, and exactly one `remote.origin.url` that is the GitHub
  repository of that folder (`https://github.com/mayador1231/<name>[.git]`,
  `git@github.com:mayador1231/<name>[.git]` or `ssh://git@github.com/mayador1231/<name>[.git]`,
  any case, optional trailing `/`).
- Deny: `--force`, `-f`, `--force-with-lease`, `+refspec`, any refspec with `:`, `--delete`, `-d`,
  `--tags`, `--follow-tags`, `--all`, `--mirror`, `--prune`, `--no-verify`, destination
  `main`/`master`, any remote other than `origin`, and bundled flags with `f` or `d`.
- Ask: another non-main branch, `git push origin`, `git push -u origin`, a bare push with an
  upstream, `matching` or another `merge` setting, any other flag, a current branch starting with
  `refs/`, any of the settings above.

## git switch, pull, branch, checkout, restore (on any current branch)

- Allow `git switch <b>`: b is an existing local branch, exact case (`main` included).
- Allow `git switch -c <new>`: no start point or other flag; letters, digits, `_ . / -`, starting
  with a letter, digit or `_`; not `main`, `master`, `head`, and not starting with `refs/`,
  `heads/`, `tags/` or `remotes/` (any case).
- Allow `git pull --ff-only` alone (using the branch's configured remote and merge settings when
  pushing to `origin` is allowed), or `git pull --ff-only origin` and `git pull --ff-only origin <b>`:
  b is a bare name with the `switch -c` characters, not starting with `-`, no `:` or `+`; `main` is
  fine on any branch.
  Ask: `+main`, `a:b`, `--rebase`, another remote, bare `git pull`, or a branch configured for
  another remote.
- Allow `git clone <root> <target>`: `<root>` is one of the two repositories and `<target>` is an
  exact non-existing path strictly inside the temp folder (and not inside `<root>`), with no
  options or extra arguments. Anything else asks (or denies if forbidden).
- Allow `git branch -d <b>` / `--delete <b>`: exactly one bare name, not `main`/`master`/`head`,
  not the current branch, with the `switch -c` name rules, in one of the two repositories. Whether
  it is merged is git's own check. Other mutating `git branch` forms (`-D`, `-df`, `--force`, `-m`,
  a new name) stay silent and so still prompt.
- Deny: switch/checkout `-f`, `--force`, `--discard-changes` (and bundles with `f`), switch
  `-C`/`--force-create`; pull `-f`/`--force`.
- Ask: everything else, so every `checkout` (also `checkout -- f`) and every `restore`.

## Read-only commands

- Git: `git [-C <root>] [--no-pager] status|log|diff|show|rev-parse ..` and the listing forms of
  `branch`: none, `-a`, `-r`, `-v`, `-vv`, `--show-current`, `--merged [ref]`, `--no-merged [ref]`,
  `--contains <ref>`. The working folder must be inside one of the roots by real path with no other
  `.git` between (file system check). Ask or silent: `--output*` (also an unambiguous prefix such
  as `--out`), `--no-index`, `--ext-diff`, `--git-dir`, `--work-tree`, global `-c`, any word with
  `:`, any word naming `.env`. `git log --grep commit` and `git diff src/add.py` are allowed.
  Also ask: `--help`, `-h` (and `-hh`), `-O*`, `--orderfile*`, `--textconv` (also like `--ext-diff`,
  a configured filter can run a program), or an unambiguous prefix of the long ones.
  Path rule: every word that is not an option asks if it is absolute (`/..`, `\..`), has a `..` or
  `.git` component, or contains a glob character `* ? [ ]` (git expands them as pathspecs;
  `main..HEAD` is one component and fine). A word containing `.` or `/` is also name-checked
  (secret-like) whether or not the file exists, so `origin/task/x` and `--grep token` stay allowed
  but `git log -p id_rsa.pub` asks. After `--`, and for any word that names an
  existing file, the file-argument rules below apply (inside the repository by real path, no `.git`
  component, no secret-like name). Quoted words are the words the shell hands to git, so
  `git branch --merged '-d'` is not a listing.
- Readers (both shells): `cat [-n]`, `head [-n N|-N]`, `tail [-n N|-N|-f]`,
  `grep [bundle of -EFivnclowqhH] [-e P] [-A|-B|-C N] <pattern> [files]`,
  `ls [bundle of -1aAlhrtRS] [paths]`. PowerShell also `Get-Content|gc|type <file> [-Tail N|
  -TotalCount N]` and `Get-ChildItem|gci|dir [path]`; after a `|` only, `Select-Object -First N|
  -Last N` and `Select-String [-Pattern] <p> [-SimpleMatch] [-NotMatch] [-CaseSensitive]`.
  Silent: `grep -r -R --recursive -d -f --include`, every other option. A quoted word that starts
  with `-` asks in every reader and cmdlet: Bash strips the quotes (`grep '-r' x .` is the flag
  `-r`), PowerShell cmdlets keep it positional. A pattern that starts with `-` is given only with
  `-e` (its value may be quoted). Quoted words that do not start with `-` stay allowed. In pytest
  and ruff runs any word starting with `-` that is not on the list asks, whatever the paths.
- File arguments (readers, pytest and ruff paths, `--body-file`): bare or quoted; relative to the
  working folder (`.` is fine) or absolute (a drive, or in Bash `/x/`); the real path must be inside
  one of the roots or equal to one. Ask or silent: globs, `~`, `:` (except the drive), `..`, a
  `.git` component, a secret-like name. A component naming `.env` (except `.env.example`) denies.
  `ls`, `gci` and `dir` without a path list the working folder, which must then be inside a root.
- Read-only gh, in a working folder inside a root: `gh pr view [n|branch] [--comments] [--json F]
  [--repo R]`; `gh pr checks [n|branch] [--required] [--watch] [--repo R]`; `gh run list [--branch b]
  [--limit N|-L N] [--workflow w] [--json F] [--repo R]`; `gh run view [id] [--log|--log-failed]
  [--job id] [--verbose] [--exit-status] [--json F] [--repo R]`. F is one bare field name or a quoted
  list of letters and commas; R is absent or one of the two repositories. Silent: `--web`,
  `--jq`/`-q`, `--template`/`-t`, every other `gh run` or `gh pr` action.

## Test and ruff runs

- Interpreter: exactly the spellings of the settings allow list: `.venv/Scripts/python[.exe]`,
  `./.venv/Scripts/python[.exe]`, PowerShell also `.venv\Scripts\python[.exe]` and
  `.\.venv\Scripts\python[.exe]`, plus `python -m pytest` and `pytest`. The working folder must be
  one of the roots itself.
- A word starting with `@` (quoted) asks for pytest and ruff: both read arguments from an `@argfile`.
- pytest arguments: `-q -v -x`, `--tb=short|line|no|long|auto`, `-k <expr>` (quoted or bare;
  letters, digits, `_`, space, `( ) . -`), and existing paths with optional `::Name` parts of
  letters, digits and `_`. Silent: `-m`, `-p`, `-c`, `-o`, `--rootdir`, `--basetemp`, anything else.
- ruff: `ruff`, `.venv/Scripts/ruff[.exe]` or `<python> -m ruff`, then `check [--fix] [paths]` or
  `format [--check|--diff] [paths]`; paths exist and follow the file-argument rules. Else silent.
- Allowed: `.venv/Scripts/python -m pytest tests/test_git_hook.py -q -k "push and not slow" 2>&1 |
  tail -20` (both shells), `.venv\Scripts\python -m pytest tests -q 2>&1 | Select-Object -Last 20`
  (PowerShell).

## gh pr create and merge

Run in one of the two repositories, also after a `cd <root>` prefix. Long flags in the space form,
none repeated.

- Create, allow: `--head` equal to the current branch (not `main`, `master`, `HEAD`, omitted by default) and `--repo`
  the GitHub name of that same folder's repository (any case). Optional: `--title`, `--body` (may
  span lines), `--body-file`, `--base main`, `--draft`; not `--body` and `--body-file` together.
  Omitting `--repo` is allowed when neither `GH_REPO` nor `GH_HOST` is set and `origin` passes the
  repository push check.
  `--body-file <path>`: an existing regular file whose real path is strictly inside that folder's
  repository or strictly inside the real temp folder; the file-argument rules apply (`.env` deny,
  secret-like ask). Ask: `-`, a missing file, a Git Bash `/tmp/..` path.
- Merge, allow: `gh pr merge <number> --squash --match-head-commit <40 hex | $(git rev-parse <ref>)>
  [--repo <one of the two>]`, in any order. `--repo` is optional; without it `gh` takes the
  repository from `origin`, so the push origin check applies (one `remote.origin.url` that is this
  folder's GitHub repository, no `url.*.insteadOf`, `push.default` not `upstream`), and neither
  `GH_REPO` nor `GH_HOST` may be set in the hook's environment, or it asks. Ask: `--admin`, `--auto`,
  `--delete-branch`, `--merge`, `--rebase`, a missing `--squash` or `--match-head-commit`.
- Everything else with `gh pr create|merge` asks. Other `gh` commands are silent, read-only ones
  as above.

## Monitor

Monitor counts as Bash, but its shell is not confirmed: a command is judged only when the Bash and
PowerShell readings give the same answer, otherwise ask if it is related and silent if not. So a
command with `&&` (which Windows PowerShell 5.1 lacks), a `/d/` path or a bare-backslash path is
not judged there. Chains with `;` and `|` are. A Monitor with only a `ws` source has no command:
silent. A Monitor with neither field asks.

## Known limits

- `gh pr merge` cannot verify CI or review: an allowed merge runs with no prompt. The project
  rule that merging needs the owner's approval is then only a rule that people and agents follow.
- `git switch` and `git pull` can overwrite an ignored local `.env` if the target branch tracks
  one, and can replace the live hook and settings.
- `git branch -d` deletes a squash-merged branch that is not in main (the commits stay on origin).
- The `/x/` mapping assumes the default Git Bash mounts. The `;` after `cd` trusts the existence
  check of the target.
- Profile settings (`GH_REPO`), shell functions and aliases named `cat`, `head`, `grep`, `git`,
  `gh` or `cd` are not seen.
- Secret-like detection is by file name only.
- `cat nul`, `cat con` and other Windows device names are not recognized (they read nothing useful,
  but may block).
- `ls -R` and `Get-ChildItem` list names only, never contents; a listed `.env` name is not a read.
- `git commit -a` judges the names `git diff --name-only` lists (unstaged changes); files already
  staged were judged when they were added, or not at all if staged outside the hook.
- `--body-file` accepts any regular file under the temp folder (the owner's choice), not only
  files the agent wrote.
- pytest runs repository code (the settings already permit it). The settings rule
  `python -m pytest *` still lets `-m slow`, `-p` and `-c` run unprompted: left unchanged, the
  owner decides separately.
- Git config is not inspected beyond the push keys above (`push.followTags`, pull settings,
  aliases, `diff.external` for read-only git).
- Only the commands above are judged for `.env` access; others rely on the deny rules. A compound
  or unparsable command that names `.env` asks, it is not denied.
- `git commit` records whatever is already staged; git's own hooks run as usual, in the sibling
  repository too.
- The amend check uses local remote-tracking refs; an unfetched remote push is not seen.
- A hook that cannot start blocks every Bash and PowerShell call (`onFailure: "block"`).
- A separate worktree is neither of the two folders, so it always gets ask.

## Live check required before merge

In a real Claude Code session with the committed settings: a multi-line `git commit -m` in both
shells; `gh pr merge .. --match-head-commit "$(git rev-parse HEAD)"`; `cd <root>; git push -u
origin <task>` in PowerShell; a `/d/...` path in Bash; `pytest .. 2>&1 | tail -20`; `git status |
grep x`; `gh run view <id> --log | grep error`; and the never-allow forms (force and `+` pushes,
tags, `--admin`, `.env`, `checkout -- f`, `restore`, a second write command, redirects) still
prompt or are denied.
