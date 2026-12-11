# 0010. Run DAST in the sandbox jail and treat its findings as decisions

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

jq-vet vets a third-party repository before the owner runs it on a work laptop: is the author
or supply chain hostile, and where does my data go. Static checks and a sandbox run answer
much of it, but a web app can only be judged while it serves requests: DAST sends real
requests and reads the answers. That needs the target running, which is exactly what the
sandbox already provides (Docker, a jail network with no route out, a logging proxy, planted
canaries). [ADR 0005](0005-block-jq-vet-only-on-signs-of-hostility.md) says only hostility
blocks and a vulnerability needs a decision. The `dast` stage and check came in unit 1, the
jail's web mode (a long-lived target behind a scanner container, a marker canary) in unit 2,
unit 3 makes the scan actually run, and unit 6 adds ZAP's active scan behind `--active`.

## Decision

DAST runs the target only inside the sandbox jail, and its findings are graded like any other
check's.

- **The jail, never a live site.** The target comes from the run's clone (installed and
  started with `--start`), from the release's Linux binary, or from a container image
  (`--target-image`, for a target that ships as one). The scanner is its own container on the
  jail network; nothing is published to the host. The proxy and the canaries watch the target
  the whole time.
- **Consent is the person running the command.** `vet.py dast` is to DAST what `vet.py
  sandbox` is to the sandbox: whoever runs it has agreed to run the target's code in Docker
  ([ADR 0008](0008-run-jq-vet-on-a-throwaway-runner-from-a-private-repository.md)). An agent
  still asks the user before every run.
- **Safe templates by default.** nuclei runs with the `tech`, `detect`, `exposure` and
  `misconfig` tags. `fuzz`, `dos`, `intrusive`, `brute-force` and `oast` never run. `--active`
  adds `vuln`, `xss`, `sqli`, `ssti`, `redirect` and `lfi`, and still excludes those intrusive
  tags. The tag lists are named data in `scripts/vet.py`, not a shell string.
- **The active scan is opt-in and policy-bound.** Without `--active` ZAP runs the baseline
  (spider and passive scan, never an attack). `--active` runs the full scan (spider, active
  scan, passive scan). The active rules that run commands or code, crash the target, flood it
  or mutate parameters are turned off by id in `policies/zap-active-policy.conf`, read by
  zap-full-scan `-c`; a test pins the ids so a future edit cannot silently drop one. The SQL
  injection rules stay on: they send select-shaped payloads only. Widening the policy is a
  data change, reviewed like the tag lists.
- **One wall clock.** The whole scan (nuclei, then ZAP) has a 60-minute budget enforced in the
  scan script: each scanner gets the time left, and ZAP's active scan is capped at it
  (`scanner.maxScanDurationInMins`) so it stops itself and still writes its reports. A scan
  stopped at the deadline, or an active scan stopped at the cap, is a coverage gap that keeps
  what was written, never a pass.
- **Request/response evidence stays in raw/.** ZAP's `-J` report has no request or response in
  it. With `--active`, a ZAP hook writes the plus report and jq-vet keeps the request and
  response of each high alert as one file per alert under `raw/zap-evidence/`; the summary and
  the report name the file, never its content.
- **Pinned templates, no updates in the jail.** The scanner image is pinned by digest. The
  templates are pinned by version and sha256, seeded once on the host into
  `<data_dir>/vet/nuclei-templates/`, mounted read-only, and never updated by the scan: the
  jail needs no route out. This is the only network access, and it happens on the host.
- **The summary is normalized.** nuclei's JSONL is parsed into `dast-summary.json` (schema in
  `schemas/dast-summary.schema.json`), one finding per template, matcher and URL, with the
  tool as its tag. The SARIF export is kept in `raw/` for other tools, but it drops the
  matched URL, the matcher and the severity, so the JSONL is what gets parsed.
- **Errors and gaps are not passes.** A target that never answered is an `ERROR`. A scan
  stopped at the time budget, a scanner that exited non-zero, or output that cannot be read
  is a coverage gap (the findings that were written are still read). `vet.py dast` exits 4
  when the check ends `ERROR`, as `sandbox` does.
- **A decision, not a block.** A DAST finding is a vulnerability in someone else's app:
  `high` needs a decision under the default policy, and nothing in DAST blocks except what
  the sandbox already blocks (a planted canary sent out, a connection around the proxy). The
  marker is the scanner's own tripwire, so a marker that reaches another host is high with no
  `malware` tag.

## Consequences

- Only the code paths the requests reach are tested; a template that never matched proves
  nothing about the route it tried.
- The target runs under the sandbox's limits. A full safe-tag scan is a load test: Juice
  Shop's node process runs out of heap at the 2 GB default, so the DAST command raises the
  target's memory limit (4 GB, still a bound).
- The first DAST run downloads about 10 MB of templates on the host; later runs use the cache.
  Moving the templates pin is a manual edit of two constants.
- The scanner's image and the tag lists decide what DAST can see. Widening them is a data
  change, reviewed like any other.
- A container image target runs the image's own entrypoint. Overriding it would need its full
  command line, so `--start` is refused with `--target-image`.

## Alternatives considered

- **Scan a URL the target's README gives**: tests the author's live site, not the copy the
  user would run, and sends requests to someone else's server. Refused.
- **Run the target on the host and scan it**: no proxy, no canaries, no containment.
- **ZAP baseline only**: a later unit adds it. nuclei's template library covers header,
  exposure and technology checks with far less setup, and both write the same normalized
  summary.
- **Let nuclei update its own templates inside the jail**: needs a route out for the scanner
  and trusts whatever the update serves. Refused.
- **Treat a DAST finding as a blocker**: a scanner hit is a vulnerability, not evidence that
  the author is hostile ([ADR 0005](0005-block-jq-vet-only-on-signs-of-hostility.md)).
