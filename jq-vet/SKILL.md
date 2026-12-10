---
name: jq-vet
description: Run a configurable security-vetting pipeline against a third-party repository (a CLI, library or web app, by local path or git URL) before the user installs or runs it, and report a verdict. The runner reads the repo without running it and uses existing scanners (OpenSSF Scorecard, osv-scanner including OSV malicious-package advisories, guarddog, semgrep, trivy, zizmor). It chooses checks from what the repo contains, records every check's result including the ones that could not run, and hands a privacy audit (where the user's data goes), a Docker sandbox run (with the user's go-ahead) and an optional AI audit to the agent through other skills. Use this whenever the user wants to vet, scan, security-check or "is it safe to try" a GitHub repo or project, asks whether a tool is OK for the work laptop, or wants a repeatable vetting run they can configure. For a privacy question alone, jq-privacy-audit is enough.
---

# Vet a third-party repository

The user wants to know whether a repository is safe enough to install or run. There are five
stages: **reputation** (how the project is run, from OpenSSF Scorecard), **static** (known
vulnerabilities, malicious-package advisories, malware heuristics on the dependencies and on the
target's own code, code patterns, workflow security), **privacy** (where the user's personal
data goes, read from the code), **sandbox** (the target installed and run in Docker with fake
data behind a recording proxy) and **ai-audit** (a full AI security review). You, the agent,
run the last three with other skills. Nothing from the target runs except in the sandbox, and
only after the user says yes. Web-app scans are not here yet.

## Run it

```sh
V="uv run --no-project --with pyyaml python -I <this skill's directory>/scripts/vet.py"
$V list                                  # checks, on or off, and whether each tool is installed
$V run <path-or-git-url> --dry-run       # the plan: what will run, and why the rest won't
$V run <path-or-git-url> --profile full  # see the profiles below
$V finish <out dir>                      # after you run the pending agent checks of a run
```

| Profile | Stages |
|---|---|
| `quick` (default) | static |
| `full` | reputation, static, privacy |
| `deep` | full, plus sandbox and ai-audit |

Before a full run, export `GITHUB_TOKEN` for Scorecard (for example `GITHUB_TOKEN=$(gh auth token)`).
`list` shows any missing tools. Suggest how to install them (`brew install osv-scanner trivy
scorecard`; the Python tools run through `uvx`, so `uv` is enough), and don't install them
without asking.

The target, a URL or a local git repository, is shallow-cloned into the run folder with git
hooks, submodules and LFS turned off. Only the committed HEAD is vetted: uncommitted changes,
ignored files such as `node_modules/`, and stray worktrees are left out, and the original folder
is never touched. The report records the commit SHA. A folder that is not a git repository is
refused with a message that says how to commit a copy of it.

Other options: `--only ids`, `--skip ids`, `--enable ids` (comma-separated), `--config FILE`
(repeatable), `--out DIR`, `--json`.

## Read the result

The run prints a short summary and writes `report.md`, `results.json` and `raw/` (each tool's
own output) to `<data_dir>/vet/<target>/<date>/` or the `--out` folder. The verdict comes
first:

| Verdict | Meaning |
|---|---|
| `DO_NOT_USE` | A finding matched a blocker rule. By default only two kinds block: findings tagged `malware`, which are signs that the author or supply chain is hostile, and privacy-audit blockers (`privacy-blocker`), such as personal data sent somewhere without telling the user. |
| `NEEDS_DECISION` | No blocker, but some findings matched a decide rule (by default, high or critical severity, such as known CVEs). |
| `CANT_TELL` | Nothing flagged, but at least one check that applied could not run or could not cover everything (error, timeout, a missing tool or token, a pending agent check, or a privacy audit that says Can't tell). |
| `NO_ISSUES_FOUND` | Every check that applied ran, and none flagged anything. This is not proof of safety. |

Tell the user the verdict and the findings behind it in plain words: what the finding is, where
it is (file and line), and whether it affects them. A vulnerable dev dependency in a test
folder is a different risk from one in the shipped CLI, so read the location before you judge.
When several checks report the same advisory for the same package (osv-scanner and trivy often
do), or the same rule at the same line with the same message (guarddog's per-language code scans
do), the report lists it once with every check that found it. `results.json` keeps each check's
raw findings, and the merged list under `merged_findings`. Always pass on the **Coverage gaps**
section. A clean verdict with gaps is not clean. If a check reports ERROR, quote its stderr tail
from the report. Don't explain it away. When the privacy audit or the sandbox has run,
`report.md` has a Privacy or Sandbox section that links its full report. Point the user to it.

## Agent checks

A check with `kind: agent` is run by you, not by `vet.py`. After `run`, each such check is
`PENDING`, a coverage gap, and `report.md` has a **Pending agent checks** section with the
skill to load and the rendered prompt. The shipped ones:

| Check | Profiles | What it does |
|---|---|---|
| `privacy-audit` | full, deep | `jq-privacy-audit` on the clone. It writes its report and `privacy-audit.json`, which must match `schemas/privacy-audit.schema.json`. |
| `sandbox` | deep | `jq-privacy-sandbox`: installs the target and runs a few of its commands in Docker. Needs `docker` and a target the sandbox can install. Its reason says **needs your go-ahead**. |
| `security-audit` | deep, off | Cloudflare's skill. It can cost money and hours, and its notes give the cost. Turn it on with `--enable security-audit` only when the user asks for it. |

For each pending check:

1. Check that the named skill is installed. If it is not, tell the user and stop. Never install
   it yourself.
2. If its reason says it needs the user's go-ahead, ask the user before every run. Say what
   will be installed and run, and that it runs the target's code in Docker on this machine. If
   the user says no, leave the check pending and say so.
3. Load the skill and follow the prompt. The prompt says what the run may send out and what
   needs the user's approval. Do the privacy audit before the sandbox: the sandbox reads its
   work folder.
4. Run `$V finish <out dir>`. It reads each output that now exists, recomputes the verdict and
   rewrites `results.json` and `report.md`. A check with no output yet stays `PENDING`, and an
   output it cannot parse, or a sandbox that never got the tool running, is an `ERROR`. Running
   it again changes nothing.

## Change what runs

Everything is data. The layers, later winning, are the built-in `vet.yaml`, then
`$TOOLS_CONFIG/vet/config.yaml` (default `~/.config/jq-tools`, read if present), then each
`--config FILE`, then the command-line flags.

- **Add a check** by dropping `<id>.yaml` into a folder listed under `check_dirs:`, or define it
  inline under `checks:`. The fields are `stage`, `kind` (`tool` or `agent`), `when` (facts that
  must all hold), `requires` (binaries), `env`, `run` (for a tool, an argv list using `{src}`,
  `{out}`, `{repo}` and `{vet}`, this skill's folder), `skill` and `prompt` (for an agent, the
  skill to load and a text with the same placeholders), `consent` (an agent check that runs the
  target's code), `output`, `parse` (`sarif`, `scorecard`, `guarddog`, `privacy-audit` or
  `sandbox`), `report` (a report for people under `{out}`, linked from `report.md`), `stdout`
  (the tool prints its output), `timeout`, `enabled` and `notes`. See `checks/` for examples.
- **Turn checks on or off** with `checks: {semgrep: {enabled: false}}` in any layer, or with
  `--skip` or `--enable`.
- **Change the verdict rules** with `policy:` (`blocker` and `decide` matchers on severity, tag,
  check or rule).
- **Re-grade a rule** with `classify: [{check, rules, paths, severity, tags}]`. This is how
  guarddog's intent rules get the `malware` tag, and `paths` keeps the noisy ones from blocking
  on hits in tests, docs and vendored code. The first matching entry wins and later layers come
  first, so a later layer can downgrade one.
- **Accept a finding** with `suppress: [{check, rule, path, reason}]`. The reason is required.
  A suppressed finding leaves the verdict but stays in the report.

Bad config stops the run before anything is scanned, and the error names the file and key.
