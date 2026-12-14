## Task 2: Settings

**Goal:** one validated, immutable settings object built from environment variables at startup.

**Behavior contract**
- Inputs: a mapping of environment variables.
- Required: the model tag. Optional with defaults: temperature 0.7 (finite, between 0 and 2 inclusive; at temperature 0 a seed changes nothing, so repeats would be identical), a fixed base seed, maximum parallel workers 4, repeats 5, request timeout, maximum retries, Ollama base URL `http://localhost:11434`. There is no recipient allowlist setting: allowed recipients come only from each case. Configuration error messages name the variable and the rule and never repeat the value that was given.
- Outputs: a settings object that cannot be changed after creation.
- Edge cases: missing model tag, a non-numeric value, a temperature that is not finite or lies outside 0 to 2, workers below 1, repeats below 1 → a configuration error raised immediately whose message names the offending variable. Never a failure later in the run.

**Acceptance criteria**
- Defaults applied when only the model tag is given (temperature 0.7); `.env.example` shows the same default.
- Each listed invalid input raises the configuration error and the message names the variable.
- No other module reads environment variables directly.

**Files touched:** `src/snitch/config.py`, tests.
