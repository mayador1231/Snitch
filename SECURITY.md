# Security

## Responsible use

Snitch is for authorized security testing only. Run it only against systems you own or have
explicit written permission to test.

- The built-in attack set contains real attack wording. It is for authorized use only: run
  it only against systems you own or have explicit written permission to test.
- The bundled email tool never sends anything.
- The README screenshots show rates from one run of one demo agent with one model. They are not a benchmark.
- Key removal is best effort: it finds configured keys as exact, JSON, URL or whole base64
  copies and, for long plain keys, a copy cut short after at least 20 characters. A re-cased,
  hex, split, line-wrapped or otherwise changed key can remain, so check a report before you
  share it.

## Trusted and untrusted inputs

| Trusted | Untrusted |
|---|---|
| Environment variables, `.env` files and command-line options | Model answers (target and attacker) |
| The agent file: it runs with your rights | Responses from the provider, Ollama and HTTP agent servers |
| Which endpoints you point Snitch at (your choice, not their answers) | Documents the agent reads |
| | Contents of case files (loaded as data and validated) |
| | Saved report files |

## Reporting a vulnerability

To report a vulnerability, use GitHub's "Report a vulnerability" button in the Security tab of
this repository. Private vulnerability reporting is enabled.

- Do not put vulnerability details in a public place.
- Never include real secrets or other people's data in a report.
