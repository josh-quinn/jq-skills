# 0013. Build a Dockerfile target on the jail, through a proxy that relays allowed hosts

- **Status**: Accepted
- **Date**: 2026-12-11
- **Supersedes**: [0011](0011-build-a-dockerfile-target-under-the-sandboxs-limits.md)

## Context

ADR 0011 built a Dockerfile target with `docker build --network none`, so a RUN step had no
route out at all. That kept the jail whole but meant a Dockerfile that installs during its
build (`RUN npm install`, `RUN pip install`) could never build, and DAST reported it as an
error. The unit's acceptance line asks for the opposite: a RUN step that goes around the
proxy to an unlisted host fails, and `RUN npm install` succeeds through the proxy.

ADR 0011 weighed only the default BuildKit driver's modes (default, none, host) and a buildx
builder inside the jail. It did not weigh the **legacy builder**
(`DOCKER_BUILDKIT=0 docker build --network <name>`), which is the one builder that puts a RUN
step on a named network. Prototyped on 2026-12-11 on Docker 29.8.2 (`.audit/buildkit-proto.md`,
addendum): base images are still pulled by the daemon; on the jail network a RUN step has no
route and no DNS, so only the proxy variables lead anywhere. The one new problem is TLS: the
sandbox's proxy decrypts HTTPS, and a RUN step has no copy of its CA (the legacy builder has
no secret mounts), so `npm install` fails with `UNABLE_TO_VERIFY_LEAF_SIGNATURE`.

## Decision

We will build a Dockerfile target with the legacy builder on the sandbox's jail network, and
give the build its own proxy.

- `build.sh` runs `DOCKER_BUILDKIT=0 docker build --network <project>_jail --memory <mem>`,
  with the proxy build args pointing at `buildproxy`, `--no-cache`, an empty `DOCKER_CONFIG`,
  no `--secret`, no `--ssh`, no extra context. Never `--network default`, never `none` as a
  fallback.
- `buildproxy` is a second mitmproxy on the jail (alias `buildproxy`) and `out`, started only
  for a Dockerfile target. With `SANDBOX_TLS_RELAY=1` its addon relays the TLS of a host the
  allow list names untouched (a `next_layer` hook), and intercepts every other host, so the
  request hook blocks it with a 403 or the client refuses the certificate. Each decision is
  logged to `logs/build-flows.jsonl` (`tunnel`, `request` with `action: block`, `tls-refused`).
  The target's own proxy keeps intercepting everything.
- A RUN step that ignores the proxy variables finds no route and no DNS.
- The legacy builder cannot run BuildKit-only syntax (`RUN --mount`, heredocs). Such a build
  fails with exit 126, an `ERROR` in DAST with the build log, and `build.log` says it is a
  coverage gap, not a pass.

## Consequences

- A Dockerfile whose RUN steps install from an allowed registry now builds. Its requests to
  that registry are tunnelled, so the build proxy sees the host but not the body. A build has
  no canaries, no secrets and only a read-only copy of the target, so there is nothing of the
  user's to exfiltrate; the host is still checked against the allow list.
- A Dockerfile that reaches an unlisted host fails, with the block in `build-flows.jsonl`.
- The legacy builder is deprecated ("will be removed in a future release"). When it goes, the
  fallback is the buildx `docker-container` builder on the jail with proxy variables in its
  driver options and the CA in its buildkitd config, which ADR 0011 refused without the proxy
  variables; revisit then.
- `--ignore-hosts` is not usable for the relay: it hides the tunnel from every addon hook, so
  nothing could be enforced or logged.
- The base-image pull still happens in the daemon, outside the jail, and is not seen by the proxy.

## Alternatives considered

- **Keep `--network none` and change the acceptance line**: refused; the owner requires the
  acceptance to pass as written.
- **Intercept TLS in the build and trust the proxy's CA**: needs a CA file inside the RUN
  step, which the legacy builder cannot mount, and a Dockerfile cannot be edited.
- **`--ignore-hosts '.*'`**: no enforcement or log of the tunnel. Refused.
- **A buildx builder inside the jail**: see ADR 0011; revisit when the legacy builder goes.
