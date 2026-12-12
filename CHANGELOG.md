# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/). Versions follow [SemVer](https://semver.org/).

## [Unreleased]

### Added

- `jq-vet` CI: the workflow takes `ai_privacy` and `ai_pentest` and runs those agent checks with a
  headless Claude Code on the runner ([ADR 0015](docs/adr/0015-run-the-ai-checks-in-ci-with-a-headless-claude-code-under-permission-rules.md)).
  The credential is a `CLAUDE_CODE_OAUTH_TOKEN` repository secret (made with `claude setup-token`),
  referenced by those two steps only. Claude Code is installed from a lockfile at one version;
  `ci/run-agent.sh` runs the agent under `dontAsk` permission rules that name what it may read, write
  and run, with two helper scripts (`ci/privacy.sh`, `ci/pentest-round.sh`) that never hold the token.
  New: `vet.py prompt <run> <check> --ci` prints a pending check's prompt with the unattended-run
  rules in front. Proved against the real CLI on a planted leaky package (three blockers found, no
  denied calls) and on the XSS fixture (one verified finding, graded from the jail's own response);
  not yet run on a GitHub runner. The job timeout is 150 minutes when `dast` or `ai_pentest` is on
  (a DAST scan alone has a 65 minute budget), otherwise 60.
- `jq-vet` CI: the workflow takes `dast` (with `dast_active`, `dast_start`, `dast_port`) and runs
  `vet.py dast` on the runner's Docker, the same unattended way it already runs `vet.py sandbox`.
  No API key or agent is needed (nuclei and ZAP are scanners).
  The new `vet.py run --stage STAGES` adds stages to a profile, so the workflow turns the sandbox
  and DAST stages on one by one and they combine in a single run (a config layer cannot do that:
  it replaces a profile's whole stage list, which is why the `ci/sandbox.yaml` layer is gone).
- `jq-vet` DAST: a `xss-reflected` fixture app (`jq-vet/tests/fixtures/dast/`) with a real
  server-side reflected XSS, proving ZAP's 40012 (reflected XSS) and 40026 (DOM XSS) rules
  and the active-scan policy work: run for real in the sandbox jail, both fired high with
  saved evidence. OWASP Juice Shop (`make dast-smoke`'s target) has no server-side reflected
  XSS to find, so its own benchmark still fails on the `xss` class; this fixture shows that
  gap is in Juice Shop, not in jq-vet.
- `jq-vet`: vet a third-party repository (path or git URL) before you try it. `vet.py` runs
  OpenSSF Scorecard, osv-scanner, guarddog, semgrep, trivy and zizmor (gitleaks is available
  but off). It picks checks from facts about the repo, records every check's result including
  those that could not run, and writes `report.md` and `results.json` with a verdict from a
  configurable policy. Checks are YAML files; config layers are described in
  [ADR 0004](docs/adr/0004-describe-vet-checks-as-yaml-data.md). Only malware blocks; critical
  CVEs need a decision ([ADR 0005](docs/adr/0005-block-jq-vet-only-on-signs-of-hostility.md)).
  guarddog also scans the target's own code, local repositories are cloned so only HEAD is
  vetted, and an advisory found by several scanners is reported once. Agent checks
  ([ADR 0006](docs/adr/0006-run-jq-vet-agent-checks-through-the-driving-agent.md)) let the
  coding agent run a skill and `vet.py finish` read its output; the first is Cloudflare's
  `security-audit`, off by default and only in the new `deep` profile. The `full` profile
  adds a `privacy-audit` check (jq-privacy-audit, with JSON output checked against a shipped
  schema), and `deep` adds a `sandbox` check (jq-privacy-sandbox in Docker, asked for every
  time) ([ADR 0007](docs/adr/0007-run-the-privacy-audit-and-sandbox-as-jq-vet-agent-checks.md)).
- `jq-privacy-sandbox` writes `sandbox-summary.json` beside `sandbox-report.md`.
- `jq-privacy-sandbox` web mode: `prepare --web --start "<server command>" --port <n>` keeps the
  target up while a scanner container on the same jail network probes it, so the proxy and the
  canaries watch a server target while it serves requests. Nothing is published to the host, the
  scanner sends a marker canary on every request, and `run` waits for the target to answer
  (bounded), then always tears down. A target that never answers is an error, not a pass.
- `jq-privacy-sandbox` runs a container image as the target with `--target-image <image>` (its own
  entrypoint, nothing mounted or installed), and `--scanner-mount HOST:CONTAINER[:ro]` gives the
  scanner extra read-only volumes. The scanner runs `scan.sh` through `sh`, and the target probe
  falls back to `wget` when the scanner image has no `curl`.
- `jq-vet`: a web-mode marker that reaches another host is a high finding that needs a
  decision, never malware (the scanner sent it: it shows the target passed the request on).
- `jq-vet` on GitHub: `ci/vet.yml` is a hardened `workflow_dispatch` workflow that vets a repository
  URL on a throwaway runner and returns the report as an artifact. `ci/setup-vet-repo.sh` pushes it
  to a private repository, and a test checks the template's hardening rules
  ([ADR 0008](docs/adr/0008-run-jq-vet-on-a-throwaway-runner-from-a-private-repository.md)). The new
  `ci` profile runs every stage that needs no agent. `--fail-on` exits 3 on a verdict that bad or
  worse. `vet.py sandbox` runs a pending sandbox check without an agent. A variable a check lists
  under `env` now reaches only that check.
- `jq-vet` DAST, unit 1: new facts `is_web_app`, `has_compose`, `has_dockerfile` and `has_openapi`
  (file-name globs, the step 6 design's list), a `dast` stage in the `deep` profile, and the
  consent-gated `dast` agent check (`when: is_web_app`, needs `docker`). `parse: dast` reads
  `dast-summary.json` against `schemas/dast-summary.schema.json` and grades its findings with the
  policy: a vulnerability is a decision, never a block, and a coverage gap is `CANT_TELL`. Nothing
  of the target runs yet; the scan command and its jail come in the next units. An agent check no
  longer has to name a `skill`: the prompt alone can drive it.
- `jq-vet` DAST, unit 3: `vet.py dast <out dir> [--start CMD] [--port N] [--active] [--url URL]
  [--target-image IMAGE]` runs a pending `dast` check without an agent. It starts the run's
  clone (or the release's Linux binary, or an image) in the sandbox jail, runs nuclei with safe
  tags (`tech`, `detect`, `exposure`, `misconfig`; never `fuzz`, `dos`, `intrusive`,
  `brute-force` or `oast`; `--active` adds vulnerability templates), parses its JSONL into
  `dast-summary.json` and writes `dast-report.md`
  ([ADR 0010](docs/adr/0010-run-dast-in-the-sandbox-jail.md)). Templates are pinned by version
  and sha256 and seeded on the host, so the jail needs no route out. A target that never
  answered is an `ERROR`; a timeout is a coverage gap.
- `jq-privacy-sandbox`: `--mem-limit` sets the target container's memory limit (default `2g`).
- `jq-vet` DAST, unit 4: the ZAP baseline runs next to nuclei in the same scanner container
  (the ZAP image, pinned by digest; nuclei's binary is copied out of its own pinned image on
  the host), and its JSON report is parsed into `dast-summary.json` by its own reader (`tool:
  zap-baseline`, the alert reference as the id, High/Medium/Low/Informational mapped to
  high/medium/low/info). ZAP runs offline (its add-on updates are off: the jail has no route
  out) with a bounded JVM heap, spider and passive scan only. Each scanner's exit is recorded
  separately: one failing or timing out is a coverage gap that keeps the other's findings,
  and only when neither ran is the check an `ERROR`. ZAP's Private IP Disclosure is graded
  info by a `classify` entry: on the jail's private network it reports the harness, not the
  app.
- `jq-privacy-sandbox`: each canary sighting in `sandbox-summary.json` says whether the proxy
  blocked the request that carried it (`blocked`).
- `jq-vet` DAST, unit 5: both scanners send the marker on every request, and the DAST
  summary grades what the sandbox proxy saw. ZAP carries it through its replacer add-on,
  configured on ZAP's command line (`replacer.full_list(0)`, a request header), since the
  jail has no add-on marketplace; nuclei already sends the same header with `-H`.
  `dast-summary.json` now carries `canaries` (canary, host, kind `marker`/`credential`/`file`,
  `expected`, `blocked`), taken from `sandbox-summary.json` without reclassifying it: the
  sandbox already decides what is expected (its own service, or the marker back at the
  target). A marker that reaches another host is a high finding that needs a decision and is
  never tagged malware; a planted credential or file sent anywhere else is critical, tagged
  malware, and blocks. The DAST report lists one line per canary, not per request that
  carried it. Two fixture apps for the smokes (a header forwarder, a token sender) are in
  `jq-vet/tests/fixtures/dast/`.
- `jq-privacy-sandbox`: the target probe prints its HTTP status whichever of curl or wget it
  used (a silent probe read as no answer, so a target that answered was reported as never
  having answered), and `sandbox.py run` exits with the run's code (125: the target never
  answered, 124: stopped at the time budget) so a caller can tell the two apart.
- `jq-privacy-sandbox`: `prepare --web --scan-timeout N` bounds the scanner's own run
  (default: `2*timeout+180`, unchanged); a DAST scan sets it from its wall clock.
- `jq-vet` DAST, unit 6: `--active` runs ZAP's full scan (spider, active scan, passive scan)
  instead of the baseline, under `policies/zap-active-policy.conf`: the active rules that run
  commands or code, crash the target, flood it or mutate parameters are off by id, and a test
  pins the ids. The whole scan runs inside one 60-minute wall clock; ZAP's active scan is
  capped at the time left, and a deadline or cap hit is a coverage gap, never a pass. ZAP's
  `-J` report has no request or response, so a hook writes the plus report and each high
  alert's request and response is kept, one file per alert, under `raw/zap-evidence/`, named
  by `dast-report.md`. The scanner stage is now named in the summary (`zap-baseline`,
  `zap-active`).
- `jq-vet` DAST, unit 7: a target with a Dockerfile and no release binary or `--start` is
  started from its Dockerfile. `sandbox.py prepare --dockerfile <dir>` builds it in a
  container of the jail with `--network none` (the only network mode the default BuildKit
  driver jails: a RUN step otherwise gets the docker daemon's own network, not the sandbox's),
  a memory cap (`--build-mem`), the timeout, proxy build args, no `--secret`, no `--ssh`, an
  empty docker config, and the copy of the target as the only context. The target runs the
  built image, `start.mode` is `dockerfile`, the web port defaults to the Dockerfile's
  `EXPOSE`, and a build that fails is exit 126, an `ERROR` in DAST, never a pass. The built
  image is scanned with the host's trivy (`trivy image`, SARIF in `raw/trivy-image.sarif`);
  its findings are `trivy-image` findings in `dast-summary.json`, and a missing trivy is a
  coverage gap. `sandbox.py clean` removes the built image. Fixtures:
  `jq-vet/tests/fixtures/dockerfile-curl` (a RUN that must fail) and `dockerfile-app`
  (installs at start, through the proxy)
  ([ADR 0011](docs/adr/0011-build-a-dockerfile-target-under-the-sandboxs-limits.md)).
- `jq-vet` DAST, unit 10 ([ADR 0014](docs/adr/0014-run-the-ai-pentester-through-the-driving-agent-not-strix.md)):
  the `ai-pentest` agent check, opt-in (`--enable ai-pentest` in `deep`), runs an AI pentest
  through the driving coding agent instead of Strix (no API key needed, and a routed
  subscription login is against Anthropic's terms). The agent writes a probe script and runs
  `vet.py pentest {out} --script <file> ...` one round at a time: it starts the target fresh
  in the sandbox jail, runs the script in the scanner container, and saves anything it wrote
  under `$EVID` to `raw/pentest/round-N/evidence/` (rounds capped by `PENTEST_MAX_ROUNDS`,
  script size capped). The agent writes `ai-pentest.json` (schema:
  `schemas/ai-pentest.schema.json`); `parse_ai_pentest` only counts a finding as verified
  with a real evidence file and a replay command, caps a verified severity at high, and
  grades any canary a probe set off the same way `dast` does. Verified against a real Juice
  Shop container: a UNION SQL injection in `/rest/products/search` was confirmed with saved
  evidence and graded high/verified.
- `jq-vet` DAST, unit 9: three static additions. `devcontainer` (when the repo has a
  `devcontainer.json` or `.vscode/tasks.json`) reads them as JSON with comments and reports an
  `initializeCommand` (runs on the host), a `folderOpen` task, a privileged container, the docker
  socket and host bind mounts, with severities set in `vet.yaml`'s `classify`. `sbom` writes a
  CycloneDX bill of materials with trivy (`raw/sbom.cdx.json`); it makes no finding, and a file
  that is not CycloneDX is an error. `semgrep-llm` is a small taint ruleset
  (`jq-vet/rules/semgrep-llm.yaml`) for a model's reply reaching eval, exec or a shell in Python and
  JavaScript, graded medium (it is a vulnerability, not hostility).
- `jq-vet` DAST, unit 7 reworked ([ADR 0013](docs/adr/0013-build-a-dockerfile-target-on-the-jail-through-a-relaying-proxy.md),
  supersedes 0011): the Dockerfile build runs on the legacy builder (`DOCKER_BUILDKIT=0`) on
  the jail network instead of `--network none`, through its own `buildproxy` that relays an
  allowed host's TLS untouched (`SANDBOX_TLS_RELAY=1`) and blocks the rest, so `RUN npm
  install` builds and a RUN step reaching an unlisted host fails with the block in
  `logs/build-flows.jsonl`. BuildKit-only syntax is a reported gap. Fixtures:
  `dockerfile-install`, `dockerfile-proxied`, `dockerfile-curl`.
- `jq-vet` DAST, unit 8: a target whose repo ships a compose file is started from it
  (`start.mode` is `compose`; the stack is preferred over a Dockerfile). `sandbox.py prepare
  --compose <file> --web` never trusts the file: it is interpolated with a scrubbed
  environment and a temporary HOME, resolved with `docker compose config
  --no-env-resolution`, and checked. Mounts outside the compose file's folder, external
  networks and volumes, volume drivers, secrets/env/label files outside it, build-only
  services and services named like the sandbox's are refused, naming the service and the
  field. A generated override then puts every service on the jail network with the sandbox's
  limits, no host ports, no host mounts outside the folder, no extra capabilities, the
  sandbox's canaries and proxy and `dns` pinned to `127.0.0.1`, and the merged config is
  checked again before the stack starts. The stack is its own project (`jqvet-<n>`, never
  the user's), its named volumes are project-scoped, and `run` starts it after the sandbox's
  services, waits for it to answer, scans, and always tears it down with `down -v`
  ([ADR 0012](docs/adr/0012-start-a-compose-target-only-through-a-sanitized-override.md)).

### Fixed

- `jq-vet` agent prompts: `{out}` is a run's `raw/` folder, but `vet.py dast`, `pentest`, `sandbox`
  and `finish` take the run folder above it, and the dast and ai-pentest prompts passed them
  `{out}`. A prompt now uses the new `{run}` placeholder for those commands, and a test renders every
  prompt against a real run.
- `jq-privacy-sandbox` saves each container's output to `logs/<service>.log` before teardown and
  shows it in the report, so a sandbox that fails to start says why.
- `jq-privacy-sandbox` no longer reports "Nothing unexpected was seen" when the install never
  ran: the headline says the sandbox did not start, with the last line a container logged.
- `vet.py sandbox` exits 4 when the sandbox it was asked to run ends `ERROR`, after writing the
  results, so a CI job that asked for the sandbox fails instead of passing without it.
- `jq-privacy-sandbox` starts on Linux hosts whose user is not uid 1000, such as a GitHub runner.
  The proxy ran as the mitmproxy image's uid 1000 and could not write its CA or flow log into
  folders the host user owns, so it exited 1. It now runs as the user who prepared the sandbox.

## [0.3.0] - 2026-11-22

The project earned the OpenSSF Best Practices passing badge.

### Added

- `jq-repo-setup` asks who owns the code and which licence (never a default; "none yet" is
  allowed and becomes a follow-up), and reports a missing sibling skill as a follow-up with where
  to get it.
- `jq-repo-setup/references/tooling.md` lists what each tool sends out (dependency names to
  OSV, TruffleHog's verification, published Scorecard results, public transparency logs, SaaS
  tools) and the offline or local options.
- `docs/README.md` covers installing, using and securely using the skills.
- The OpenSSF Best Practices passing badge in the README, recorded in `.github/repo-setup.yaml`.

### Changed

- `TOOLS_CONFIG` moves the config root (default `~/.config/jq-tools`); `JQ_TOOLS_CONFIG` is still
  honoured as the older name.
- SECURITY.md no longer says there are no releases; CONTRIBUTING.md states that new functionality
  gets tests.

### Fixed

- `jq-openssf-common/scripts/fill-form.js` ended with a bare string that CodeQL flagged as a useless
  expression; it is now an assignment with the same result.

## [0.2.0] - 2026-11-21

### Changed

- **Breaking:** every skill folder, and so every skill name, now carries the `jq-` prefix:
  `jq-privacy-audit`, `jq-privacy-sandbox`, `jq-privacy-common`, `jq-openssf-passing`,
  `jq-openssf-common` (alongside the existing `jq-repo-setup`). To upgrade from 0.1.0:
  - from a clone, re-run `make link` after removing the old links from `~/.claude/skills` and
    `~/.copilot/skills` (`make link` never overwrites a link it didn't make);
  - for plugin or `npx skills` installs, reinstall to pick up the new names;
  - if your `~/.config/jq-tools/git-init-prompt/config.yaml` lists `openssf-passing`, change it to
    `jq-openssf-passing`.
  Config directories (`~/.config/jq-tools/privacy-audit/` and so on) and the marketplace plugin
  names are unchanged.

## [0.1.0] - 2026-11-21

First release. The repository is public under the MIT licence.

### Added

- `privacy-audit`, `privacy-sandbox` and `privacy-common`: check a skill, plugin, MCP server,
  package, app or extension before trusting it with your data, by reading the code and, with your
  go-ahead, watching it in a Docker sandbox.
- `jq-repo-setup`: set up or harden a repository with engineering, security and supply-chain
  practices; includes the optional git-init prompt (`make install-shell`).
- `openssf-passing` and `openssf-common`: take a project to the OpenSSF Best Practices passing
  badge, honestly. `badge.py` gained `answers` (skeleton) and a `project_status` report.
- A Claude Code marketplace with three plugins (`privacy-audit`, `jq-repo-setup`,
  `openssf-badges`), also installable with `npx skills add`.
- MIT licence, code of conduct, security policy, decision records, CI (tests, ruff, gitleaks,
  actionlint, zizmor, CodeQL, Scorecard, dependency review).

### Fixed

- The MCP driver in the sandbox waited out its timeout when a server wrote more than one line at
  once.
- The git-init prompt printed `_gip_target: command not found` in shells that keep `git` but not
  its helper functions.

[Unreleased]: https://github.com/josh-quinn/jq-skills/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/josh-quinn/jq-skills/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/josh-quinn/jq-skills/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/josh-quinn/jq-skills/releases/tag/v0.1.0
