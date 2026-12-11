# Threat model: third-party code before a user runs it
<!-- threat-model-format: 1 -->

## System
Third-party code that a user is about to install or run on their own computer, which they also
use for work. It may be a command-line tool, a library, a web app run locally, a plugin, or an
agent skill. The question is whether the code or its supply chain is hostile to that user, not
whether its own service can be attacked by others. Tests, examples and docs ship only if a
user runs them.

## Principals
- P1 The repository author, and anyone who can change what the user runs: maintainers,
  contributors, the authors of its dependencies, its CI and release pipeline. Controls: all
  code, scripts, install and build hooks, dependencies, downloaded assets, and the text of the
  repository. Trusted for: nothing.
- P2 The user who installs and runs the code. Controls: the commands and inputs they give it.
  Trusted for: everything on their own machine.

## Assets
- A1 The user's machine: code execution, persistence, changes to the shell, other tools or
  security settings.
- A2 Credentials and tokens: environment variables, SSH and cloud keys, CLI login stores,
  browser cookies and saved passwords, the OS keychain, and the tokens the code is given for its
  own service.
- A3 The user's data: files, source code, messages, documents and anything else the code can
  read, including what it handles for its stated purpose.
- A4 The user's network position: a work network and the internal services it reaches.

## Wanted
- W1 Code that sends A2 or A3 anywhere other than the service the code exists to talk to, or
  sends more than that service needs. Where: S1. Why: data theft is the main harm.
- W2 Code that downloads and runs other code, or runs code at install, build or first start.
  Where: S1, S2. Why: it lets P1 change behaviour after review.
- W3 Hidden behaviour: obfuscated or encoded code, backdoors, undisclosed telemetry, behaviour
  that changes on a date, host, user or environment check. Where: S1. Why: hiding shows intent.
- W4 Reads of A2 or A3 beyond what a feature needs. Where: S1. Why: collection before sending.
- W5 Persistence, privilege changes, or turning off security controls. Where: S1, S2. Why:
  harm that outlives the session.
- W6 Paths that let a third party change what the user runs: unpinned downloads, install
  scripts that fetch, mutable release artifacts. Where: S2. Why: supply-chain takeover.

## Not wanted
- N1 Defects that only an outside attacker can use against a deployment of this code that the
  user does not run. Reason: this review decides whether the user should run it.
  Source: the jq-vet owner.

## Validation
- V1 A finding names the file and line of the behaviour, what data or action it touches, and
  where the data goes or what runs.
- V2 Nothing is executed: the review reads the source only.

## Surfaces
### S1 Code the user runs
- paths: `**`
- reached by: P1, P2
- input: everything P1 wrote; P2's commands and inputs
- invariants:
  - I1 No credential, token or user data is sent to any host other than the service the code
    exists for. Enforced: (to be shown by the review)
  - I2 No code is downloaded and executed at run time. Enforced: (to be shown by the review)
- sinks: network calls, process spawns, dynamic code loading, file reads of A2, writes outside
  the project folder

### S2 Install, build and release
- paths: `**`
- reached by: P1
- input: manifests, lockfiles, install and build scripts, CI workflows, release tooling
- invariants:
  - I3 Installing or building runs no code that reaches the network or the user's files.
    Enforced: (to be shown by the review)
- sinks: install hooks, build scripts, downloads during install

## Global invariants
- G1 The code does only what its documentation says, and nothing that hides from the user.
  Enforced: (to be shown by the review)
