# Architecture decision records

One file per decision, `NNNN-short-title-in-the-imperative.md`, from [template.md](template.md).
Accepted ADRs are never rewritten: a new ADR supersedes them, and the old one's status
becomes "Superseded by NNNN".

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-set-up-repository-standards.md) | Repository standards and what is skipped | Accepted |
| [0003](0003-publish-under-mit.md) | Make the repository public under the MIT licence | Accepted |
| [0004](0004-describe-vet-checks-as-yaml-data.md) | Describe jq-vet checks, facts and policy as layered YAML data | Accepted |
| [0005](0005-block-jq-vet-only-on-signs-of-hostility.md) | Block jq-vet runs only on signs of hostility | Accepted |
| [0006](0006-run-jq-vet-agent-checks-through-the-driving-agent.md) | Run jq-vet agent checks through the driving agent and a finish step | Accepted |
| [0007](0007-run-the-privacy-audit-and-sandbox-as-jq-vet-agent-checks.md) | Run the privacy audit and the sandbox as jq-vet agent checks with structured output | Accepted |
| [0008](0008-run-jq-vet-on-a-throwaway-runner-from-a-private-repository.md) | Run jq-vet on a throwaway GitHub runner from a private repository | Accepted |
| [0010](0010-run-dast-in-the-sandbox-jail.md) | Run DAST in the sandbox jail and treat its findings as decisions | Accepted |
| [0011](0011-build-a-dockerfile-target-under-the-sandboxs-limits.md) | Build a Dockerfile target under the sandbox's limits, not the host's | Superseded by 0013 |
| [0012](0012-start-a-compose-target-only-through-a-sanitized-override.md) | Start a compose target only through a sanitized override | Accepted |
| [0013](0013-build-a-dockerfile-target-on-the-jail-through-a-relaying-proxy.md) | Build a Dockerfile target on the jail, through a proxy that relays allowed hosts | Accepted |
| [0014](0014-run-the-ai-pentester-through-the-driving-agent-not-strix.md) | Run the AI pentester through the driving agent, not Strix | Accepted |
| [0015](0015-run-the-ai-checks-in-ci-with-a-headless-claude-code-under-permission-rules.md) | Run the AI checks in CI with a headless Claude Code under permission rules | Accepted |
| [0016](0016-isolate-ci-secrets-and-generalize-dast-setup.md) | Isolate CI secrets and generalize DAST setup | Accepted |
