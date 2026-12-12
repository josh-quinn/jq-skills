# 0016. Isolate CI secrets and generalize DAST setup

- **Status**: Accepted
- **Date**: 2026-12-12

## Context

`jq-vet` originally ran every CI step inside one `vet` job ([ADR 0008](0008-run-jq-vet-on-a-throwaway-runner-from-a-private-repository.md), [ADR 0015](0015-run-the-ai-checks-in-ci-with-a-headless-claude-code-under-permission-rules.md)). That kept credentials scoped to individual steps, yet still left `GITHUB_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN`, and the generated report on the same virtual machine where `sandbox` and `dast` start untrusted target containers.

At the same time, real-world repositories exposed four limits in the sandbox and DAST setup:
1. `jq-privacy-sandbox` detected only `package.json`, `pyproject.toml`, and `setup.py`, marking Go repositories (`go.mod`) as `NA` in `jq-vet`.
2. Multi-service compose targets (such as platforms bundling a database, migrations, and Docker orchestration) failed before DAST could start because `compose_sanitize.py` aborted on unset `${VAR:?...}` placeholders, skipped services under `profiles:`, picked database ports like `3306` before HTTP ports, dropped project-scoped named volumes in the override, and refused `/var/run/docker.sock` bind mounts.
3. Authenticated endpoints behind a login flow could not be scanned by nuclei or ZAP.

## Decision

We will separate CI execution across secret-isolated jobs and generalize Go, compose, and authenticated DAST setup without weakening local or CI safety boundaries.

- **Five secret-isolated CI jobs.** `ci/vet.yml` splits into `static`, `dynamic`, `ai-privacy`, `ai-pentest`, and `report`.
  - `static` runs reputation and static checks with `github.token` scoped to the `vet.py run` step alone and uploads `report.md`, `results.json`, and `raw/` (never `source/`).
  - `dynamic` runs `sandbox` and `dast` with zero secrets (`github.token`, `GITHUB_TOKEN`, and `secrets.*` are absent from the job) after cloning the exact commit via `vet.py hydrate`.
  - `ai-privacy` and `ai-pentest` run headless Claude Code in separate VMs (`ai-privacy` runs in parallel with `dynamic` and executes no target code; `ai-pentest` starts after `dynamic`), each holding only `CLAUDE_CODE_OAUTH_TOKEN` on its `run-agent.sh` step.
  - `report` runs on a fresh VM with zero secrets and zero target code, stages and merges stage artifacts under `raw/`, recomputes the verdict with `vet.py finish`, writes the job summary, uploads `jq-vet-report` for 14 days, and enforces `--fail-on`.
- **Safe re-hydration across VMs.** `vet.py hydrate <out>` reads `target` and `sha` from `results.json` and clones that exact commit with git hooks, `fsmonitor`, LFS smudge, and submodules disabled, verifying `HEAD == sha`. Target source trees never move through CI artifacts.
- **Go support in the sandbox.** `jq-privacy-sandbox/assets/Dockerfile` installs pinned `golang:1.24-bookworm` by digest, `sandbox.py` adds `proxy.golang.org` and `sum.golang.org` to `REGISTRIES` and `go build ./...` for root `go.mod`, and `jq-vet/vet.yaml` includes `go.mod` in `sandbox_installable`.
- **Generic compose resolution and host-mount handling.** `compose_sanitize.py` adds `--profile` (auto-enabling discovered profiles when unprofiled resolution omits profiled services or finds no non-DB HTTP port), `--env KEY=VAL`, auto-synthesis of unset `${VAR:?...}` variables (safe directories under `box/target-data` or fake secret placeholders), preservation of target-defined project-scoped named volumes and `tmpfs` mounts in the override, non-DB port preference plus `--service` selection, `--strip-host-mounts` (default `true` in CI, `false` locally) to drop outside-clone bind mounts while keeping Pass 2 `check()` strict, and opt-in `--dind` to replace `docker.sock` binds with a pinned `docker:28-dind` sidecar connected only to the internal `jail` network.
- **Post-start HTTP login scripting.** `vet.py dast --auth-script <file>` (and CI input `dast_auth`) runs a bounded login script inside the scanner container once the target answers, converts printed `Name: Value` headers into JSON `-H` arguments for nuclei (invoked via `subprocess.run` without shell word-splitting) and a ZAP `-configfile` starting at `replacer.full_list(1)` so `X-Sandbox-Marker` at index `0` stays intact, logs only header names to `scanner.log`, and flags missing or failing auth as a coverage gap.

## Consequences

- Untrusted containers in `dynamic` never share a VM, filesystem, or environment with `CLAUDE_CODE_OAUTH_TOKEN`, `GITHUB_TOKEN`, or the final `report` VM.
- Multi-service Go and compose web applications with upfront environment variables, compose profiles, named volumes, or `/var/run/docker.sock` mounts can boot and be scanned inside the jail, and any stripped mounts or failed login scripts stay visible as coverage gaps.
- Using `--dind` runs a privileged `docker:28-dind` container on the `jail` network inside the `dynamic` runner; it stays off by default (`dast_dind: false`) and isolated from host secrets.
- Every job in `ci/vet.yml` checks out `jq-skills` at the single pinned `JQ_SKILLS_SHA` with `persist-credentials: false`, and `test_ci_workflow.py` fails if secrets or source trees cross job boundaries.

## Alternatives considered

- **Pass `/var/run/docker.sock` from the runner into target compose stacks**: refused because host Docker access grants root on the VM, exposing `CLAUDE_CODE_OAUTH_TOKEN`, forging `report.md`, and bypassing the jail network.
- **Upload the cloned target repository as a workflow artifact between jobs**: rejected to keep artifact storage free of third-party source code and force exact commit verification via `vet.py hydrate`.
- **Pass auth headers through shell variables into nuclei**: rejected because cookies and bearer tokens contain `;`, spaces, and `$` that break shell quoting and risk leaking credentials into debug logs.
