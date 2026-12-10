# 0006. Run jq-vet agent checks through the driving agent and a finish step

- **Status**: Accepted
- **Date**: 2026-12-10

## Context

Some reviews of a third-party repository are done by an AI skill, not a scanner. The first is
Cloudflare's `security-audit` skill. It audits a whole repository with many sub-agents and can
cost tens of dollars and hours. `vet.py` is a plain Python runner with no model access. The
coding agent that drives `vet.py` has the model, the skills and the user. ADR 0004 reserved
`kind: agent` for this.

## Decision

We will let the coding agent run these checks, and keep `vet.py` the only thing that decides
the verdict.

- A check with `kind: agent` has `skill` (the skill id to load) and `prompt` (a text with the
  `{src}`, `{out}`, `{repo}` and `{vet}` placeholders) in place of `run`. It still has `output`
  and `parse`, and the plan rules for `enabled`, `stage`, `when`, `requires` and `env`.
- `vet.py run` does not run it. Until its output file exists it has the new status `PENDING`,
  which counts as a coverage gap. The result carries the rendered prompt, and `report.md`
  lists each pending check with its skill and prompt.
- `vet.py finish <out dir>` reads `results.json`, loads the same config files as the run,
  parses the outputs of pending checks that now exist, and recomputes the verdict and the
  report. A missing output stays `PENDING`; an unparseable one is `ERROR`. It changes nothing
  when run again.
- A new `ai-audit` stage is only in a new `deep` profile (`full` plus `ai-audit`). Agent checks
  ship with `enabled: false`, so cost never comes as a surprise.

## Consequences

- The agent must follow the SKILL's loop: run, act on each pending prompt, finish. A run left
  half-done says so: `CANT_TELL` with the pending checks listed.
- `results.json` records the config files of the run, so `finish` grades the agent's output
  the same way. Moving or deleting those files breaks `finish` for that run.
- Agent output is graded like a tool's: classify, suppress, merge and policy all apply.
- `vet.py` never installs or calls a skill. Whether the skill is trustworthy is the user's
  call. jq-vet can vet the skill's own repository first.

## Alternatives considered

- **`vet.py` calls a model or an agent CLI itself**: it would need keys, a harness and
  permissions, and would hide a costly run inside a scanner run.
- **A separate report for AI findings**: the user would have to merge two verdicts by hand,
  and suppressions and policy would not apply to them.
