# 0011. Build a Dockerfile target under the sandbox's limits, not the host's

- **Status**: Superseded by [0013](0013-build-a-dockerfile-target-on-the-jail-through-a-relaying-proxy.md)
- **Date**: 2026-12-11

## Context

DAST needs a running target, and some targets only run as a container: their Dockerfile is
how the author says to start them. Building it executes the author's RUN steps, so the
build is code execution and needs the jail. But `docker build` is not jailed by default:
the build is performed by the docker daemon, and a RUN step runs on the daemon's network,
not on the network of whatever container asked for the build. A prototype on the host
(Docker 29.8.2, buildx 0.37.2) found:

- A build launched from a container on the sandbox's `internal` jail network still reached
  `example.com` directly from a RUN step.
- The default driver refuses `RUN --network=host` (`network.host is not allowed`) and
  `RUN --security=insecure`, accepts `--device` but adds nothing (a device the builder does
  not have is silently ignored), and resolves `--mount=type=bind,source=` against the host
  filesystem (so a source outside the context fails, and `--secret`/`--ssh` are honored only
  when the build passes them).
- `--network` accepts only `default`, `none` or `host` on the default driver; a custom
  network needs a dedicated builder, and a builder inside the jail cannot pull its base
  image (its registry client does not go through the jail's proxy).

## Decision

We will build a Dockerfile target with `docker build --network none`, from a container of
the jail, under the sandbox's limits.

- The build runs in a `build` compose service on the jail network, with the docker socket,
  the read-only copy of the target at `/target`, a writable `./build` for an empty
  `DOCKER_CONFIG`, and its own `build.sh`. It is a separate compose phase: the target starts
  only after the build exits 0 (exit 126 otherwise).
- `--network none` is the build's network: a RUN step has no route out at all. The proxy
  build args are passed for the daemon-side base-image pull and for a Dockerfile that goes
  through the proxy by name, but the jail's proxy is not reachable from the build, so an
  install inside a RUN step cannot use it.
- The build gets a memory cap (`--build-mem`, default 2g, passed as `--resource memory=` and
  as the container's `mem_limit`), the sandbox's `--timeout`, `--no-cache` (no layer from
  another target's build can be reused), no `--secret`, no `--ssh`, no extra build context,
  and an empty `DOCKER_CONFIG` (no registry login).
- The image the build produces is tagged per sandbox folder, runs as the target, and is
  removed by `sandbox.py clean`. The host's trivy scans it (`trivy image`, SARIF), and its
  findings join the DAST summary as `trivy-image` findings; a missing trivy is a coverage
  gap, never a pass.

## Consequences

- A Dockerfile whose RUN steps need the network does not build, and DAST reports it as an
  `ERROR` with the build log, not a pass. The install-through-the-proxy path is still
  exercised by the target itself (its CMD can install at start, in the jail, where the
  proxy is the only exit), which is what the `dockerfile-app` fixture does.
- The base-image pull happens in the daemon, outside the jail: a Dockerfile can name any
  registry in FROM, and that fetch is not seen by the proxy. It carries no target data.
- A Dockerfile whose RUN steps are pure (COPY, build toolchains already in the base image)
  builds and runs normally.
- The image is on the host daemon between the build and the clean; `clean` removes it, and
  jq-vet always calls it in a `finally`.

## Alternatives considered

- **`--network default` with proxy build args**: RUN steps reach the internet directly, so
  the jail is gone. Refused.
- **A buildx builder inside the jail** (`--driver docker-container --driver-opt
  network=<jail>`): RUN steps would be on the jail, but the base-image pull fails there
  (the registry client resolves the registry and token hosts itself, which the jail's DNS
  cannot answer, and the proxy's CA is not in the builder). Prototyped and refused.
- **docker-in-docker inside the jail**: the nested daemon needs `privileged`, which hands
  the build containers the host's devices; worse than the build itself. Refused.
- **A deny-list over the Dockerfile**: the prototype shows the dangerous requests are not
  all refusable by the driver (a device may be accepted, a bind source is host-resolved),
  and a deny-list is text matching against a moving language. Refused in favour of the
  network mode plus no entitlements.
