---
name: jq-privacy-sandbox
description: Run a tool, package, MCP server or skill script inside a Docker sandbox with planted fake personal data (fake Slack and OpenAI tokens, SSH key, meeting notes, shell history, agent history) behind a proxy that records and blocks every connection, to see what it actually tries to send and where - including at install time. Use it when the user wants to test, run, watch or "detonate" something to see if it phones home, when a jq-privacy-audit came out "Can't tell" or found obfuscated or minified network code, or when the user accepts the sandbox offer at the end of an audit. Only run it with the user's go-ahead, since it runs the target's code. Not for macOS GUI apps, and not a substitute for reading the code (use jq-privacy-audit first).
---

# Privacy sandbox

A static audit reads what code says; this shows what it does. The target runs in a
container whose only way out is a logging proxy. The proxy forwards only allowed hosts
(package registries by default), blocks the rest, and blocks any request carrying one of
the planted fakes, so the fake data never leaves even when the code tries. A watcher logs
DNS lookups and direct connections that try to go around the proxy.

It runs the target's code. Containers are strong isolation, not perfect isolation, and on
the company laptop running untrusted code may itself be against policy. So:

- Ask the user before every `run`, saying what will be installed and run.
- Never put real credentials, real files or real data into the sandbox. The canaries are
  the data.
- If Docker isn't running, say so and stop; don't start or install anything on the
  user's behalf without asking.

## Before you start

The shared parts are at `<this skill's directory>/../jq-privacy-common` (missing: tell the
user to run the skills repo's `make link`, and stop). Usually there's already an audit
work folder from `jq-privacy-audit`; if not, make one with
`privacy.py init --target <name>`.

```sh
SB="uv run --no-project --with pyyaml python -I <this skill's directory>/scripts/sandbox.py"
```

## A run

1. **Choose what to exercise.** The sandbox only sees code that runs. Pick commands that
   touch personal data the way the user would: import the meeting notes, summarise a
   channel, call the MCP tools. Install is always exercised; for many packages that's
   where the worst behaviour is.

2. **Prepare** (writes files, runs nothing):

   ```sh
   $SB prepare --work <work_dir> --target <source dir>    # or --package npm:<name>@<ver> / pypi:<name>==<ver>
               [--run "<command>"]                        # after install, e.g. "node dist/cli.js import ~/Documents/meeting-notes"
               [--web --start "<server command>" --port <n> [--url http://target:<n>/] [--scan <script>]
                      [--scanner-image <image>] [--scanner-mount <host>:<container>[:ro]]]
               [--compose <compose file> [--compose-profile <p>] [--service <name>] [--env KEY=VAL]
                      [--strip-host-mounts] [--dind]]     # web mode: the stack is the target
               [--mcp "<server command>" --calls list|auto|calls.json]
               [--mode registries|block|trusted] [--own slack.com] [--allow host,...]
               [--timeout 120] [--linger 8] [--mem-limit 2g] [--build-mem 2g]
   ```

   - `--binary <file>` takes one Linux executable (ELF), such as a release download,
     in place of `--target`. A copy goes in with no install step; run it as
     `--run "./<file name> --help"`. The container runs on the platform the ELF header
     names (linux/amd64 or linux/arm64), emulated when the host's CPU differs. A macOS or
     Windows binary is refused: the sandbox is a Linux container.
   - `--target-image <image>` runs a container image as the target with its own entrypoint,
     nothing mounted or installed: for a target that ships as an image. In web mode it needs
     no `--start` (the image starts itself).
   - `--dockerfile <dir>` builds the folder's Dockerfile (or Containerfile) in the sandbox and
     runs the image it built as the target. The build runs on the legacy builder, on the sandbox's jail network, so a RUN step has no
     route out and no DNS; its only way out is a build-phase proxy (`buildproxy`) that relays
     an allowed registry's TLS untouched (so `RUN npm install` works) and blocks every other
     host (`logs/build-flows.jsonl`). BuildKit-only syntax (`RUN --mount`, heredocs) does not
     build and is reported as a gap. It has a memory cap (`--build-mem`, default 2g), the
     `--timeout`, no host secrets, no ssh forward and an empty docker config. Its output is
     `logs/build.log`; a build that fails stops the run with exit 126. In web mode it needs
     no `--start`; the port comes from `--port`, `--url` or the Dockerfile's `EXPOSE`.
   - `--compose <file>` starts a compose stack as the target (web mode only): the repo's own
     compose services, in the jail, in a project of its own (`jqvet-<n>`, never one of yours).
     The file is not trusted: it is interpolated with a scrubbed environment (a temporary
     HOME, so `${HOME}` is never your home), with unset `${VAR:?...}` variables synthesized into
     safe sandbox values (`--env KEY=VAL` overrides them), and resolved with `docker compose config`
     (auto-enabling `profiles:` when needed, or pass `--compose-profile`). Mounts outside the compose
     file's folder (unless `--strip-host-mounts` strips them, or `--dind` replaces `docker.sock` with
     a jailed `docker:dind` sidecar), external networks and volumes, volume drivers,
     secrets/env/label files outside it, and services that only build are refused (the report names
     the service and the field). An override keeps target-defined project-scoped named volumes and
     clone binds, and puts every service on the jail network with the sandbox's limits, no host ports,
     no extra capabilities, and the sandbox's canaries and proxy; the merged config is checked again.
     What it dropped is listed in the report. The port comes from `--service`, `--port`, `--url`,
     or the compose file's first non-DB exposed/published port; `run` starts the stack, waits for it
     to answer, scans, then tears the stack down with `down -v`.
   - `--web` is for a target that is a server, such as a web app being scanned: `--start`
     runs after the install and the target stays up, while a `scanner` container on the
     same jail network (no route out) probes `http://target:<port>/` and writes
     `logs/scanner.log`. Nothing is published to the host. The scanner runs `scan.sh`: the
     `--scan` script if given, else a curl of the seed URL that sends a marker canary in a
     header and in the query. A marker arriving at any other host means the target passed
     the request on (high, your decision, never a block). The port comes from `--port`,
     `--url` or the `web_url` setting. `run` waits for the target to answer before
     scanning, gives up after `--timeout` plus a minute, and always tears down.
   - `--mode registries` (default) lets the install reach npm, PyPI, and the Go module proxy
     (`proxy.golang.org`, `sum.golang.org`) only. `block` forwards nothing (use it when the code
     is already installed or copied in). `trusted` also forwards the profile's trusted domains
     and `--own`; useful to see what a tool does after its own service answers, but the fake tokens
     will be rejected, so later code paths may not run. Target detection runs `npm install` for
     root `package.json`, `pip install .` for `pyproject.toml`/`setup.py`, and `go build ./...`
     for `go.mod`.
   - For an MCP server, `--calls list` only starts it and records its tools (names,
     descriptions, schemas in `logs/tools.json`: read them for hidden instructions).
     `--calls auto` calls every tool with canary text as arguments, which exercises the
     data paths but also any destructive tool, harmlessly, inside the sandbox; say so
     when asking. A JSON file of `[{"name": …, "arguments": {…}}]` calls just those.
   - Planted data: fake tokens in env (`SLACK_BOT_TOKEN`, `OPENAI_API_KEY`,
     `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`, `NOTION_TOKEN`, `AWS_SECRET_ACCESS_KEY`), and in
     the home folder `~/.ssh/id_ed25519`, `~/.aws/credentials`, `~/.zsh_history`,
     `~/Documents/meeting-notes/…`, `~/.claude/history.jsonl`, `~/.gitconfig` and a Chrome
     cookie file. Standard input and `--calls auto` arguments carry a canary sentence.

3. **Ask, then run**: show the user the target, the install and run commands, the mode,
   and that it runs their code in Docker. On a yes:

   ```sh
   $SB run <sandbox dir>      # builds the image the first time; writes sandbox-report.md
   ```

   It also writes `sandbox-summary.json`, the same facts as data, for tools such as jq-vet.

4. **Read the result.** `sandbox-report.md` says which canaries appeared in which
   request (a fake token sent to its own service is expected use; anything else is
   data that would have left the machine), every host contacted and whether it was
   forwarded or blocked, TLS refusals (pinned certificates: host known, content not),
   bypass attempts, and the tails of the install and run logs. `logs/flows.jsonl` has
   every request with a body preview; `logs/calls.jsonl` has MCP call results.
   `logs/proxy.log`, `logs/watch.log` and `logs/target.log` hold each container's own
   output, saved before teardown: when the sandbox fails to start, they say why.

5. **Fold it into the audit report** as a "Sandbox run" section: what was exercised, what
   was seen, and how it changes the verdict. A canary leaving for an unexpected host is
   a blocker. Nothing seen is evidence for the paths you exercised, not proof for the
   rest: say which paths those were.

6. **Clean up** when done: `$SB clean <sandbox dir>` removes the containers and the
   built image. The folder (logs, report) stays in the work folder.

## Limits to tell the user

- Only exercised code paths are covered. Time bombs, rare flags, server-side switches and
  "phone home after 7 days" aren't.
- Code can detect containers or missing real accounts and behave differently.
- Linux containers only: no macOS GUI apps, no macOS-only binaries. For those, a network
  monitor the user runs (LuLu, Little Snitch) during real use is the dynamic check.
- HTTPS is inspected through the proxy's certificate. A client that pins certificates
  or ignores the proxy settings shows up as a TLS refusal or a bypass attempt, without
  content.
