# 0004. Describe jq-vet checks, facts and policy as layered YAML data

- **Status**: Accepted
- **Date**: 2026-12-10

## Context

`jq-vet` runs security scanners against a third-party repository before the owner tries it. The
set of scanners will grow: agent review, sandbox runs and web-app scans come later, and a GitHub
workflow will call the same runner. The owner wants three things. Adding a check should mean
adding one file. Turning a check on or off should work per profile, per config file and per
run. The runner should never special-case a repository. Which checks apply must follow from
what the repository contains.

## Decision

We will describe each check as one YAML file (`jq-vet/checks/<id>.yaml`) with a fixed set of
fields: stage, kind, `when` facts, required binaries and environment variables, an argv template,
an output file, a parser and a timeout. Facts (name to file globs), profiles (name to stages) and
the verdict policy (blocker and decide matchers) live in `jq-vet/vet.yaml`.

Config has one layering mechanism. The layers are the built-in `vet.yaml`, then
`$TOOLS_CONFIG/vet/config.yaml`, then each `--config FILE` in order, then the command-line
flags. Dicts deep-merge. `checks:` maps an id to a partial override or a new inline check. The
`suppress` and `check_dirs` lists add up across layers. Every other list is replaced.

`vet.py` parses all of this into typed dataclasses and enums when it loads. It rejects unknown
keys, unknown facts, kinds, stages, parsers and placeholders, and suppressions without a reason,
with a message that names the file and key. Commands are argv lists, never shell strings. A
check's status comes from its output file (SARIF where the tool supports it), not its exit code.

## Consequences

- A new scanner that writes SARIF needs only a YAML file. A tool without SARIF needs a parser
  in `vet.py`. There are two parsers so far: `sarif` and `scorecard`.
- `kind` reserves `agent` and `sandbox`. The runner skips them as coverage gaps until a later
  step implements them, so a config that names them already validates.
- The check-file schema is a contract with users' own check folders. Renaming a field later is a
  breaking change.
- Tests can drive the runner with inline checks and stub tools, without network or real
  scanners.

## Alternatives considered

- **Checks as Python functions**: more flexible, but adding or changing a check would mean
  editing code, and users could not add their own without a plugin system.
- **One big config file listing every check**: harder to add or share a single check, and a
  user override would have to copy the whole list.
- **A shell string per check**: shorter to write, but it brings quoting bugs and injection
  through target paths or repo names.
