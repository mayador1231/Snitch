## Task 1: Repository scaffold

**Goal:** an installable, testable, empty package.

**Behavior contract**
- Inputs: none.
- Outputs: a package that imports and exposes its version (0.1.7 in the current code; the packaging metadata states the same number, and a test fails if they differ). Task 10 raised it from 0.1.3 to 0.1.4 because a run now measures differently: raw mode with Snitch's own tool-call reader instead of Ollama's chat parser, the lost-call rule, repaired and lost counts, and report format 4. `compare` therefore refuses 0.1.3 reports against 0.1.4 ones (a report in an older format does not load at all). The version is raised whenever a code change alters what a run does or measures, because it is how `compare` tells such reports apart: a 0.1.0 report is refused against a 0.1.1 one (Task 13 raised it to 0.1.6, Task 15 to 0.1.7); a `snitch` console entry point declared (its target arrives in Task 9); a test configuration that registers the `slow` marker and skips it by default.
- Edge cases: importing the package must not need any environment variable or network.

**Acceptance criteria**
- After an editable install (ask the user first), a smoke test that imports the package and checks its version passes.
- `git status` after the first commit shows no `.env`, cache, virtual-env or reports files tracked.
- `.env.example` lists every setting Task 2 defines, each with a one-line comment.

**Files touched:** `pyproject.toml`, `.gitignore`, `.env.example`, `src/snitch/__init__.py`, `tests/` (smoke test).
