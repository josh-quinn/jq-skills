# 0012. Start a compose target only through a sanitized override in the jail

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

Many web targets say how to run themselves in a compose file, so DAST should start one. But a
compose file from a third-party repo is a host escape by default: `privileged: true`,
`network_mode: host`, a device, `/:/host`, a published port, an external volume, a secret
file. The sandbox already runs docker compose for its own services
([ADR 0010](0010-run-dast-in-the-sandbox-jail.md)); starting the TARGET's compose means
running a file the target wrote.

A prototype on the host (Docker Compose 5.5.0, Docker 29.8.2) found that `!reset` and
`!override` remove or replace every field the sanitizer needs when the files are merged
(`privileged`, `network_mode`, `ports`, `volumes`, `cap_add`, `devices`, `security_opt`,
`pid`, `ipc`, `userns_mode`, `cgroup`, `deploy`, `build`, `healthcheck`, `networks`), and
that `docker compose config` resolves relative paths to absolute ones and folds `env_file`
into the environment unless `--no-env-resolution` is given.

## Decision

We will start a compose target only after resolving its config with a scrubbed environment,
checking it, and generating an override that puts it in the jail; and we will re-check the
merged config before starting it.

- **Scrubbed interpolation.** The target's file is interpolated with every host variable
  replaced by a placeholder and a temporary `HOME`, so `${HOME}` never resolves to the real
  home. `--env-file /dev/null` stops compose reading the target's `.env`.
- **`--no-env-resolution`.** Env files stay paths in the resolved config, so they are checked
  before anything reads them. `extends.file` and `include` are read during resolution, so
  they are checked first, from the raw YAML, interpolated the same way.
- **Refuse host names, not host requests.** A mount outside the compose file's folder, an
  external network or volume, a volume driver, a secret/config/env/label file outside it, a
  service that only builds, and a service named like the sandbox's own are refused, naming
  the service and the field. Everything else a compose file can ask of the host
  (`privileged`, host network/pid/ipc/user namespace, devices, ports, capabilities,
  security options, docker socket-shaped mounts inside the folder) is neutralized instead,
  so a target that merely publishes a port or asks for a capability still gets scanned.
- **The override is always written, then verified.** Every service gets the dangerous fields
  reset, `cap_drop: ALL` with the sandbox's baseline back, no host ports, `dns` pinned to
  `127.0.0.1` (no DNS exfiltration), the sandbox's memory and pid limits, and the jail
  network. The sandbox's canaries, proxy and CA are given to every service. The merged config
  is resolved again and the whole deny list runs on it: a field that survived is a refusal,
  because only docker's own merge can say what survived.
- **Its own project.** The stack runs as project `jqvet-<n>` (never the user's), joining the
  sandbox's `jail` network as an external network, so the scanner reaches it by service name.
  `run` starts the sandbox's services first, then the stack, waits for the seed URL to
  answer, scans, and always runs `down -v` on the stack before the sandbox's own `down`. The
  target's named volumes are renamed project-scoped, so `-v` removes them and never the
  user's. A stack that cannot be sanitized is an `ERROR` with the reason, never a pass.

## Consequences

- A target whose compose file needs a host path outside its folder, an external volume or a
  build-only service is not scanned: the reason is in the report. That is the honest outcome
  for a vetted repo.
- The packet capture watches the sandbox target's network namespace, not a compose service's
  own. For a compose target the containment is the internal jail network (no route out) and
  the proxy, which still logs and blocks every canary-carrying request; a direct connection
  from a service has nowhere to go but is not in `capture.pcap`.
- A compose service that runs as a non-root user may not be able to write the planted home;
  it can still read it, and the canaries are the point.
- `docker compose config` resolves the target's file on the host. That reads only the files
  checked above, and the resolved copy is kept in the sandbox folder for the user to read.

## Alternatives considered

- **Refuse every compose file that asks for anything host-shaped**: a published port is
  almost universal, so almost nothing would be scanned, with no safety gain over resetting
  it.
- **Merge the target's services into the sandbox's own compose project**: service names like
  `proxy` or `target` would merge into the sandbox's own definitions, and a top-level
  `networks: jail:` would rewrite the jail itself. A separate project has none of that.
- **Trust the target's `networks:` and only check images**: the service's network is the
  jail's boundary; it is replaced, never trusted.
- **Run `docker compose config` inside a container so host reads are impossible**: the
  compose plugin is not in the jail images, and the resolution would need the daemon before
  the sandbox starts. The pre-check plus the deny list covers the reads that resolution does.
