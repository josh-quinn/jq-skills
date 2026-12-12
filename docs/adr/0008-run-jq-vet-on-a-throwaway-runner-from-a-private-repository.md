# 0008. Run jq-vet on a throwaway GitHub runner from a private repository

- **Status**: Accepted
- **Date**: 2026-12-10

## Context

`jq-vet` clones the target and runs scanners on the machine it runs on. The sandbox stage
also installs and runs the target's code in Docker on that machine. The owner wants to vet a
tool without any of this touching a laptop. A GitHub-hosted runner is a fresh virtual machine
that is deleted after one job. A workflow that takes a URL from whoever starts it, clones
untrusted code and holds a token carries its own risks. Those risks are a write token, input
injected into a shell script, a moved action tag or tampered scanner download, and a report
published where anyone can read it.

## Decision

We will ship a `workflow_dispatch` workflow template, `jq-vet/ci/vet.yml`. The owner runs it
from a private repository that `jq-vet/ci/setup-vet-repo.sh` creates.

- **Private repository only.** Run logs, job summaries and artifacts of a public repository are
  public. The report names what the owner is evaluating. The setup script creates the repository
  with `--private` and refuses an existing repository that is not private. It also sets the
  repository's default workflow token to read-only.
- **Started by a person.** The only trigger is `workflow_dispatch`. Nobody outside the
  repository can start a run.
- **Least privilege.** The top level has `permissions: {}` and the job has `contents: read`.
  The token goes into the environment of one step, the one that runs `vet.py run`. A variable
  that a check lists under `env` reaches only the checks that list it, so of the scanners only
  Scorecard sees the token. The checkout sets `persist-credentials: false`.
- **No input in scripts.** No `${{ }}` expression appears inside a `run:` script. Inputs pass
  through `env:` and are quoted. The first step checks the target against
  `^https://(github\.com|gitlab\.com|codeberg\.org)/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(\.git)?/?$`
  with bash `[[ =~ ]]`, which matches the whole value, newlines included. Anything else fails
  before a clone.
- **Pinned code.** Every action is pinned to a full commit SHA with its version in a comment.
  jq-skills is checked out at one SHA, held in the workflow-level `env` key `JQ_SKILLS_SHA`. The
  setup script fills it in from the local checkout's HEAD. A repository variable could hold it
  instead, but then the pin would live outside the file that is reviewed and linted. Scorecard,
  osv-scanner and trivy are release downloads with their versions and SHA-256 sums in `env`,
  and the download step checks each sum with `sha256sum -c` before it uses the file. uv comes
  from `astral-sh/setup-uv` with a pinned version and `require-checksums`. The Python scanners
  run through `uvx` at the versions in their check files. Nothing is piped into a shell.
- **Agentless sandbox, with consent from the dispatcher.** Profile `ci` runs every stage that
  needs no agent: reputation and static. With the `sandbox` input on, the workflow adds the
  sandbox stage (first through a `ci/sandbox.yaml` config layer, later with `vet.py run --stage sandbox`, which
  also lets it combine with other optional stages). `vet.py sandbox` then runs the pending
  sandbox check with `sandbox.py` and finishes the run. In CI, the person who starts the run
  with `sandbox: true` gives the go-ahead. On a laptop the sandbox is still an agent check, and
  the agent asks the user before every run.
- **Report out, source not.** The artifact holds `report.md`, `results.json` and `raw/`,
  kept for 14 days. The cloned source and the sandbox work folder stay on the runner.
  `report.md` is the job summary. `--fail-on` (exit 3) fails the job when the verdict is at
  least the `fail_on` input. It runs last, after the upload, so a failing verdict still leaves
  the report.
- **The rules are tested.** `jq-vet/tests/test_ci_workflow.py` parses the template and fails
  when a rule above is broken. It runs the target check's own script against good and bad URLs.

## Consequences

- Untrusted code and scanner downloads run only on a VM that GitHub deletes after the job.
  Neither laptop is involved.
- GitHub sees each target URL and the report. The runner's network is open, and the sandbox
  limits only the target's own traffic inside Docker.
- Scorecard runs with the job's read-only installation token. That token works for public
  targets. A private target would need a token with access to it, and the template does not
  provide one.
- The workflow can run only commits of jq-skills that are pushed. After changing jq-skills, the
  owner runs the setup script again to move the pin. The scanner pins move only by hand, and the
  lint checks their shape, not their freshness.
- The setup script pushes with git, over SSH when the jq-skills checkout uses SSH. Over https,
  pushing a workflow file needs the `workflow` scope on the owner's `gh` token.

## Alternatives considered

- **A public repository**: Actions minutes are free there, but every log and report would be
  public.
- **`pull_request` or `push` triggers**: they would let a commit start a run with code nobody
  chose to vet.
- **Installing scanners with `curl | sh` or unpinned setup actions**: a moved tag or a changed
  script would run with the job's token.
- **Running the agent in CI for the privacy audit**: that needs a model API key on the runner and
  sends the target's source to the model provider. `ci` leaves the agent stages to a local
  `full` run.
