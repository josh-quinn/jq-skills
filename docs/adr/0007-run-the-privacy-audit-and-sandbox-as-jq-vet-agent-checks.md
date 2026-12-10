# 0007. Run the privacy audit and the sandbox as jq-vet agent checks with structured output

- **Status**: Accepted
- **Date**: 2026-12-10

## Context

The owner's question before trying a tool on a work laptop has two halves: is the author or
the supply chain hostile, and where does my data go. `jq-vet` answered the first half. The
second half already has two skills: `jq-privacy-audit` reads the code and writes a report with
a verdict, and `jq-privacy-sandbox` runs the code in Docker with planted fakes behind a
recording proxy. Both write Markdown for people, which `vet.py` cannot grade. The sandbox runs
the target's code, which its skill allows only after the user says yes. ADR 0004 reserved
`kind: sandbox` for this case.

## Decision

We will run both skills as `kind: agent` checks (ADR 0006), each with a structured output
that `vet.py` parses and grades like any other check. There is no new kind, and the reserved
`sandbox` kind is removed.

- **Stages and profiles.** A `privacy` stage holds `privacy-audit` and a `sandbox` stage holds
  `sandbox`. The profiles are `quick` = static; `full` = reputation, static, privacy;
  `deep` = full plus sandbox and ai-audit. Both checks ship on.
- **Consent.** An agent check can set `consent: true`. The printed `PENDING` line, the plan
  and `report.md` then say "needs your go-ahead: runs the target's code in Docker", and the
  SKILL tells the agent to ask the user before every such run. Only an agent check can set
  it, because `vet.py` runs a tool without asking anyone. `requires` and `when` apply to agent
  checks as to tools: without `docker` the sandbox is `SKIPPED` and a coverage gap, and it is
  `NA` unless the fact `sandbox_installable` holds (a root `package.json`, `pyproject.toml`
  or `setup.py`, exactly what `sandbox.py` can install from a folder).
- **privacy-audit output** is `privacy-audit.json`, which must match
  `jq-vet/schemas/privacy-audit.schema.json`: the verdict, findings with title, severity
  (blocker, decide, note), `file:line` evidence, optional host and detail, and coverage gaps.
  `vet.py` checks it against the schema and checks that the verdict follows from the worst
  finding. A file that fails either check is an `ERROR`. A blocker becomes high with the tag
  `privacy-blocker`, and the default policy blocks on that tag. A decide finding becomes
  high, so it needs a decision, and a note becomes low. A verdict of Can't tell, or any coverage gap,
  makes the check a coverage gap. Parsers now return their findings with a list of gaps.
- **sandbox output** is `sandbox-summary.json`, which `sandbox.py run` and `report` now write
  beside `sandbox-report.md`. A planted fake sent anywhere but its own service is critical
  malware. Text given to the tool and sent to the tool's own service is expected use. A
  connection around the proxy is high malware. A DNS lookup outside the proxy, or a blocked
  request to an unknown, telemetry, exfiltration, AI or storage host, is high. A TLS refusal
  is low. A failed install, a log with no exit code, and a run that exits 126 or 127 are
  `ERROR`, because none of them exercised the tool. The parser sets these severities, not
  `classify`, because they follow from how the sandbox works. A later layer can still
  re-grade them with `classify`.
- **Reports.** A check can name its own report for people, as `report:`, a path under
  `{out}`. Once the check has run, `report.md` has one section per stage after the decision
  list, such as Privacy and Sandbox, that links to it. The verdict stays first.

## Consequences

- `full` now always has a pending agent check. A full run that the agent leaves half done is
  `CANT_TELL` until the privacy audit is finished.
- A privacy blocker gives `DO_NOT_USE`, as malware does. On a work laptop, sending personal
  data out without telling the user is as disqualifying as hostile code. A user who disagrees
  removes the matcher in a config layer.
- The privacy-audit JSON schema is a contract with the agent. A field rename breaks earlier
  runs for `finish`.
- The sandbox parser reads the keys of `summarise()` in `sandbox.py`. Changing that function
  needs the parser and its fixture changed with it.
- A config that used `kind: sandbox` is now a config error instead of a skipped check.

## Alternatives considered

- **A `sandbox` kind that `vet.py` runs itself**: `vet.py` cannot ask the user, and running
  the target's code without a yes breaks the sandbox skill's one rule.
- **Grading the existing Markdown reports**: parsing prose is fragile, and a format change in
  a skill would silently change a verdict.
- **Severities for the sandbox as `classify` entries in `vet.yaml`**: `classify` re-grades a
  scanner's rule list, and these severities are fixed by what the sandbox measures. Check
  files have no `classify` field, and adding one only for this check is not worth it.
