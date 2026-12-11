# 0005. Block jq-vet runs only on signs of hostility

- **Status**: Accepted
- **Date**: 2026-12-10

## Context

The owner runs `jq-vet` to answer one question before trying a tool on a work laptop: is the
author or the supply chain hostile? The first default policy in `vet.yaml` blocked on the
`malware` tag and on any critical finding. In real runs, a critical CVE in a test-only
dependency made a harmless web app `DO_NOT_USE`. A known vulnerability is a bug that the user
can weigh, for example by where the dependency is used and whether a fix exists. Malware is
intent. Treating both the same hid the signal that matters.

## Decision

We will make the built-in policy block only on findings tagged `malware`, and send findings of
high severity or worse (critical CVEs included) to `NEEDS_DECISION`.

The `malware` tag marks evidence of intent, not capability. It comes from OSV
malicious-package advisories (`MAL-` ids) and from scanner rules that `vet.yaml` lists as
intent signals under `classify:`. guarddog's rules are the first such list, in three tiers:

- **malware** (high, blocks): rules whose patterns are specific to attacks, such as system
  info sent out, messenger webhooks, DNS exfiltration, reverse shells, code downloaded and
  loaded at run time, eval of self-decoding payloads, install-time code, keyloggers and worms.
- **noisy** (high; malware only in shipped code): rules named for intent whose patterns are
  plain substrings. Real runs on three legitimate repositories hit them almost only in tests,
  docs and vendored bundles: documentation IP addresses in Go tests, `.bashrc` in a test
  string, `Exec(` and `Eval(` in tests, and a minified bundle under `node_modules`. So a hit
  in the target's own code blocks, and a hit in a test, docs or vendored path needs a
  decision. Two cases always need a decision: download-exec, whose case-insensitive
  PowerShell pattern matches any `downloadFile(` call in real source, and hits in
  dependencies, whose location is the manifest line, not the file.
- **capability** (medium, the default): rules that only show what code can do, such as
  reading env vars, opening sockets or spawning processes.

`classify` entries match on check, rule and path, and the first match wins, so the tiers are
ordered entries in `vet.yaml`. A later config layer comes first and can re-grade any rule.
Malware placed under a test, docs or vendored path gets a decision instead of a block; it is
still reported.

## Consequences

- A critical CVE now gives `NEEDS_DECISION`, so the report must show the location and the
  user must read it. The SKILL tells the agent to explain each finding's location.
- How good the verdict is depends on which rules count as intent. That list is data in
  `vet.yaml`, so a user can widen or narrow it in a config layer.
- A user who wants the old behaviour adds `- severity: critical` under `policy.blocker` in
  their own config.

## Alternatives considered

- **Keep critical as a blocker**: it answers "is this code buggy", which is not the owner's
  question, and it blocked tools for test-only dependencies.
- **Block on high-confidence vulnerability scores (EPSS, KEV)**: useful for a later decide
  rule, but known exploitation of a bug is still not hostility by the author.
