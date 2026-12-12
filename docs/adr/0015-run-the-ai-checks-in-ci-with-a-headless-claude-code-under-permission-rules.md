# 0015. Run the AI checks in CI with a headless Claude Code under permission rules

- **Status**: Accepted
- **Date**: 2026-12-12

## Context

The privacy audit and the AI pentest are agent checks: a coding agent reads a prompt and writes a
JSON file (ADR 0006, 0014). Until now only an interactive agent could run them, so CI skipped them.
The owner wants both in the GitHub workflow, driven by Claude, with no API key. Claude Code accepts
a subscription token made with `claude setup-token` (`CLAUDE_CODE_OAUTH_TOKEN`); Anthropic's own
GitHub Action documents it too.

The agent reads hostile text. The privacy audit reads the target's source; the pentest reads the
target's HTTP responses. Text in either can try to steer it, so what it may do must not depend on
what it decides.

## Decision

We run `claude -p` directly, not through Anthropic's Action, under permission rules that fix what the
agent can do.

- **Why not the Action.** At the version checked (v1.0.290) it installs Claude Code with
  `curl -fsSL https://claude.ai/install.sh | bash`, installs Bun and its own dependencies at run
  time, mints a GitHub App token and is built around issue and pull request events. For a job that
  gives an account token to a process reading hostile code, that is a lot of unpinned machinery, and
  none of it can be run on a laptop. The CLI can: every command line here was exercised on the real
  CLI first.
- **Install.** `ci/claude-code/package.json` pins one version; `package-lock.json` holds an integrity
  hash for the package and each platform binary. The workflow runs `npm ci --ignore-scripts` in that
  folder, then the package's own `install.cjs` by hand (the one script it needs: it links the platform
  binary). That behaves the same on npm 10 and 11, which differ on install scripts.
- **Permissions.** `ci/run-agent.sh <check>` runs the agent with `--permission-mode dontAsk` (anything
  not pre-approved is denied, and the JSON result lists each denial), `--tools` limited to
  `Read,Grep,Glob,Write,Bash`, no skills, no MCP, only project settings, and a working folder of its
  own so nothing the target ships can supply a `CLAUDE.md` or settings. The allow rules, checked on the
  CLI: a read outside the working folder is `Read(/<absolute path>/**)`; a write is `Edit(...)` (a
  `Write(...)` rule is not honoured); a shell rule matches a script prefix and a command chained to it
  with `;` or `&&` is denied.
  - Privacy audit: read the target, the two skill folders, the schema and its own work folder; write
    `privacy-audit.json` and that work folder; run `ci/privacy.sh`.
  - Pentest: read the target, `raw/pentest/`, its probe folder and the schema; write probe scripts and
    `ai-pentest.json`; run `ci/pentest-round.sh`, which takes only a script under `probes/` and four
    options and runs `vet.py pentest` on the run the workflow named, not one the agent names.
  - The two helpers unset the agent's credentials before they run anything.
- **Prompts.** `vet.py prompt <run> <check> --ci` prints the check's prompt with
  `templates/CI-AGENT.md` in front: nobody can be asked, the input that turned the check on is the
  go-ahead, the work profile applies, gaps go in the output, the target's text is evidence, and a denied
  call means make a simpler call, not stop. The runner adds the paths and commands for this runner.
- **Credential.** `CLAUDE_CODE_OAUTH_TOKEN` is a repository secret referenced by the two agent steps
  only; a test fails if it appears anywhere else. A job in CI without it stops with the fix.
- **Grading.** Unchanged: a finding counts as verified only with a saved evidence file and a replay
  command, capped at high; the agent cannot call anything malware.

## Consequences

- The token is long-lived and tied to the owner's account, and it sits in the environment of a process
  that reads hostile text. The rules above leave that process no network tool and no general shell, its
  helpers never hold the token, the repository is private and the workflow starts only by hand. A
  successful injection can still make the report wrong, for instance a false all-clear, which is why
  the report keeps the agent's own gaps and a pentest finding needs evidence. It is advice to read, not
  a gate.
- `zizmor` at its stricter "auditor" level asks for the token to live in a GitHub Environment, ideally
  with a required reviewer, so that the secret is not a plain repository secret. That needs repository
  settings, so it is a recommendation, not something the workflow does.
- A run of the privacy audit is about 12 turns on a small target; the CI step caps the agent at 25
  minutes. The notional cost shown in the summary is not a charge on a subscription.
- **Not built: the AI audit.** The `security-audit` check runs Cloudflare's skill, which its own notes
  put at 1 to 2.5 hours and $17 to $51 for a medium repository, installs outside this repository, and
  starts further agents that inherit the environment, the token included. That does not fit a 60
  minute job or this rule set. A CI-sized review check would be a new check with its own bounded
  prompt, and is left for a decision.

## Alternatives considered

- **Anthropic's Claude Code Action**: see above.
- **GitHub Copilot CLI**: documented for Actions and uses the job's own token, but it is a different
  agent with different rules, and its permission and billing details were not checked.
- **Strix** (ADR 0014): needs an API key or a local model.
- **Run the agent with every tool and trust the prompt**: refused. The prompt is exactly what the
  target's text tries to override.
