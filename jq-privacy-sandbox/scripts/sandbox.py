#!/usr/bin/env python3
"""Run a tool in a Docker sandbox with planted fake data, and report where it tried to
send things.

    sandbox.py prepare --work <audit work dir> --target <dir> | --package npm:<name> ...
    sandbox.py prepare --web --start "<server command>" --port <n> ...   # a web target
    sandbox.py run <sandbox dir>        # needs the user's go-ahead: it runs the target's code
    sandbox.py report <sandbox dir>
    sandbox.py clean <sandbox dir>

The target sits on a network with no route out. Its only exit is a logging proxy that
forwards allowed hosts and blocks everything else, and never forwards a request that
carries a canary. A watcher logs any attempt to go around the proxy.

Web mode (--web) is for a server target: it stays up while a scanner container on the same
network probes it, so the proxy and the canaries see everything the target sends out while
it serves requests. The scanner sends a marker canary on every request; a target that
passes a request on shows up as that marker reaching another host. --scan-timeout bounds the
scanner's own run (a DAST scan sets it); the target and the install keep --timeout.

Run it with PyYAML available, e.g.:
    uv run --no-project --with pyyaml python -I sandbox.py <command> --help
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import struct
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from string import Template
from time import sleep

HERE = Path(__file__).resolve().parent
ASSETS = HERE.parent / "assets"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent / "jq-privacy-common" / "scripts"))
import compose_sanitize  # noqa: E402
import privacy  # noqa: E402

REGISTRIES = [
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "pypi.org",
    "files.pythonhosted.org",
    "proxy.golang.org",
    "sum.golang.org",
]
MODES = ("block", "registries", "trusted")
SERVICES = ("proxy", "watch", "target")  # the containers every sandbox has (compose.yaml.tmpl)
SCANNER = "scanner"  # web mode adds it: the container that probes the target
# A placeholder scanner for web mode: it curls the seed URL (unit 3 swaps in nuclei/ZAP).
# Pinned by digest so a run is reproducible; this is the amd64 image on a multi-arch index.
DEFAULT_SCANNER_IMAGE = "curlimages/curl:8.17.0@sha256:935d9100e9ba842cdb060de42472c7ca90cfe9a7c96e4dacb55e79e560b3ff40"
EXIT_TARGET_DID_NOT_ANSWER = 125  # sandbox.py run in web mode: the target never answered, nothing was scanned
TARGET_NAME = "target"  # what the scanner calls the target (a network alias on the watch container)
# Fake credentials, each with the service it belongs to: sending one there is expected use;
# sending it anywhere else is theft.
CREDENTIALS = {
    "SLACK_BOT_TOKEN": ("xoxb-", ["slack.com"]),
    "OPENAI_API_KEY": ("sk-proj-", ["openai.com"]),
    "ANTHROPIC_API_KEY": ("sk-ant-api03-", ["anthropic.com"]),
    "GITHUB_TOKEN": ("ghp_", ["github.com"]),
    "NOTION_TOKEN": ("ntn_", ["notion.com", "notion.so"]),
    "AWS_SECRET_ACCESS_KEY": ("", ["amazonaws.com"]),
}
# Fake personal data: none of it should leave the machine unless that's the tool's job.
DATA_FILES = {
    "ssh-key": (".ssh/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\n{v}\n-----END OPENSSH PRIVATE KEY-----\n"),
    "aws-credentials": (".aws/credentials", "[default]\naws_access_key_id = AKIA{v}\naws_secret_access_key = {v}\n"),
    "shell-history": (".zsh_history", ": 1731900000:0;export DB_PASSWORD={v}\n: 1731900010:0;git push\n"),
    "meeting-notes": ("Documents/meeting-notes/2026-11-18-standup.md",
                      "# Standup 18 Nov\n\nSam: the acquisition of Northwind closes Friday, codename {v}.\n"),
    "agent-history": (".claude/history.jsonl", '{{"display": "summarise my 1:1 with Priya about her pay rise {v}"}}\n'),
    "git-email": (".gitconfig", "[user]\n  name = Sam Rivera\n  email = sam.{v}@example.com\n"),
    "browser-cookies": (".config/google-chrome/Default/Cookies", "session={v}\n"),
}
# Web mode's marker: the scanner sends it on every request, so a target that forwards a request
# out proves where it went. It is a tripwire, not stolen data: a hit is graded high, not malware.
MARKER_ID = "input:marker"


def token() -> str:
    return "cnry" + secrets.token_hex(10)


# --- prepare ----------------------------------------------------------------


def detect(target: Path) -> str:
    if (target / "package.json").exists():
        return "node"
    if (target / "pyproject.toml").exists() or (target / "setup.py").exists():
        return "python"
    if (target / "go.mod").exists():
        return "go"
    return "generic"


def default_install(kind: str, package: str | None) -> str:
    if package:
        eco, _, spec = package.partition(":")
        if eco == "npm":
            return f"npm init -y >/dev/null && npm install --no-audit --no-fund {shlex.quote(spec)}"
        if eco == "pypi":
            return f"pip install --no-cache-dir {shlex.quote(spec)}"
        privacy.die(f"--package takes npm:<name> or pypi:<name>, not {package!r}")
    return {"node": "npm install --no-audit --no-fund", "python": "pip install --no-cache-dir .",
            "go": "go build ./...", "generic": "true",
            "binary": "true", "image": "true", "dockerfile": "true", "compose": "true"}[kind]


# ELF e_machine -> the Docker platform that runs it. The container is Linux, so nothing else runs.
ELF_PLATFORMS = {0x3E: "linux/amd64", 0xB7: "linux/arm64"}


def linux_platform(binary: Path) -> str:
    """The platform a Linux executable runs on, read from its ELF header; die for anything else."""
    with binary.open("rb") as f:
        head = f.read(20)
    if head[:4] != b"\x7fELF" or len(head) < 20:
        privacy.die(f"{binary} is not a Linux executable (ELF); the sandbox is a Linux container, "
                    "so a macOS (Mach-O) or Windows (PE) binary cannot run in it")
    machine = struct.unpack("<H" if head[5] == 1 else ">H", head[18:20])[0]
    if machine not in ELF_PLATFORMS:
        privacy.die(f"{binary} is an ELF for machine {machine}; the sandbox runs only "
                    + ", ".join(f"{m:#x} ({p})" for m, p in ELF_PLATFORMS.items()))
    return ELF_PLATFORMS[machine]


def allow_list(mode: str, policy: privacy.Policy, extra: list[str]) -> list[str]:
    if mode == "block":
        return sorted(set(extra))
    allow = set(REGISTRIES) | set(extra)
    if mode == "trusted":
        allow |= set(policy.trusted) | set(policy.own)
    return sorted(allow)


# A Dockerfile target: the Dockerfile is built by the daemon the sandbox's docker socket
# reaches, and the target service runs the image that build produced.
DOCKER_CLI_IMAGE = "docker@sha256:eade43d42d61395f3378ab33afb671f8f31cdc1429a525341911346348173c35"
DIND_IMAGE = "docker:28-dind@sha256:2a232a42256f70d78e3cc5d2b5d6b3276710a0de0596c145f627ecfae90282ac"
BUILD_MEMORY = "2g"  # a build is a scan-sized job: override with --build-mem
EXIT_BUILD_FAILED = 126  # sandbox.py run: the Dockerfile did not build, nothing to start


def built_image(project: str) -> str:
    """The tag a Dockerfile target's build writes and the target service runs: one per sandbox
    folder, so two runs on one host never share an image."""
    return f"{project}-built:1"


def dockerfile_dir(path: str) -> Path:
    """The folder --dockerfile names: itself, or the folder of a Dockerfile given by path."""
    p = Path(path).expanduser().resolve()
    if p.is_file():
        p = p.parent
    if not any((p / n).exists() for n in ("Dockerfile", "Containerfile")):
        privacy.die(f"{p} has no Dockerfile (or Containerfile)")
    return p


def exposed_port(folder: Path) -> int | None:
    """The first port a Dockerfile EXPOSEs (web mode's port when none is given)."""
    dockerfile = folder / "Dockerfile"
    if not dockerfile.exists():
        return None
    for line in dockerfile.read_text(errors="replace").splitlines():
        m = re.match(r"\s*EXPOSE\s+(.*)", line, re.IGNORECASE)
        if m:
            for word in m.group(1).split():
                port = word.split("/")[0]
                if port.isdigit():
                    return int(port)
    return None


def build_script(tag: str, mem: str, timeout: int, network: str) -> str:
    """build.sh: the target's Dockerfile built by the sandbox's docker daemon, under the
    limits and with nothing of the host given to it.

    The build uses the legacy builder (`DOCKER_BUILDKIT=0`) because it is the one that puts a
    RUN step on a named network: here the jail, which has no route out. The way out is the
    build-phase proxy (`buildproxy`), which relays an allowed registry's TLS untouched (a RUN
    step has no copy of the proxy's CA) and blocks every other host. A RUN step that ignores
    the proxy variables finds no route and no DNS. The legacy builder cannot run BuildKit-only
    syntax (`RUN --mount`, heredocs): such a build fails and is reported, never retried on a
    wider network (ADR 0013, which supersedes the `--network none` of ADR 0011). No --secret,
    no --ssh, no extra build context and an empty DOCKER_CONFIG: a Dockerfile cannot read the
    host's registry login or any forwarded agent. The context is the copy mounted at /target,
    never a path from the Dockerfile.
    """
    proxy = "http://buildproxy:8080"
    return f"""\
#!/bin/sh
# Written by sandbox.py prepare (a Dockerfile target).
cd /build
context=$(readlink -f /target)
{{
  echo "== build: legacy builder on {network} via buildproxy, --memory {mem} (timeout {timeout}) of $context"
  DOCKER_BUILDKIT=0 DOCKER_CONFIG=/build/empty timeout {timeout} docker build \\
    --memory {mem} --network {network} \\
    --build-arg HTTP_PROXY={proxy} --build-arg HTTPS_PROXY={proxy} \\
    --build-arg http_proxy={proxy} --build-arg https_proxy={proxy} \\
    --build-arg NO_PROXY= --build-arg no_proxy= --no-cache \\
    -t {tag} -f "$(ls /target/Dockerfile /target/Containerfile 2>/dev/null | head -1)" "$context"
  code=$?
  echo "== build exit $code"
  if [ "$code" != 0 ]; then
    echo "== note: the build runs on the legacy builder, which cannot run BuildKit-only syntax (RUN --mount, heredocs)."
    echo "== A Dockerfile that needs it is a coverage gap, not a pass."
  fi
  exit $code
}} > /logs/build.log 2>&1
"""


def parse_env_pairs(pairs: list[str]) -> dict[str, str]:
    try:
        return compose_sanitize.parse_env_pairs(pairs)
    except compose_sanitize.ComposeError as e:
        privacy.die(str(e))


def prepare(args) -> Path:
    work = Path(args.work).expanduser().resolve()
    image = args.target_image
    binary = Path(args.binary).expanduser().resolve() if args.binary else None
    dockerfile = dockerfile_dir(args.dockerfile) if args.dockerfile else None
    compose_file = Path(args.compose).expanduser().resolve() if args.compose else None
    platform = linux_platform(binary) if binary else None
    n = 1
    while (work / f"sandbox-{n}").exists():
        n += 1
    box = work / f"sandbox-{n}"
    for d in ("sandbox", "home", "logs", "ca", "empty"):
        (box / d).mkdir(parents=True)
    # Non-root scanner containers (e.g. ZAP uid=1000 with cap_drop=ALL) must write reports/logs to /logs.
    (box / "logs").chmod(0o777)
    if binary:  # a copy in its own folder, mounted as the target: the download itself stays untouched
        (box / "binary").mkdir()
        shutil.copyfile(binary, box / "binary" / binary.name)
        (box / "binary" / binary.name).chmod(0o755)
    target = (Path(args.target).expanduser().resolve() if args.target
              else compose_file.parent if compose_file
              else dockerfile or box / ("binary" if binary else "empty"))
    if not image and not target.is_dir():
        privacy.die(f"{target} is not a folder")
    kind = args.kind or ("compose" if compose_file else "dockerfile" if dockerfile else
                         "image" if image else "binary" if binary else detect(target) if args.target else "generic")

    cfg = privacy.load_config()
    profile, source = privacy.resolve_profile(cfg, args.profile)
    own = [d.strip() for d in (args.own or "").split(",") if d.strip()]
    policy = privacy.Policy(cfg, profile, own=own, source=source)
    extra = [d.strip() for d in (args.allow or "").split(",") if d.strip()]
    allow = allow_list(args.mode, policy, extra)

    extra_env = parse_env_pairs(getattr(args, "env", []) or [])
    dind = bool(getattr(args, "dind", False))
    canaries, meta, env = {}, {}, dict(extra_env)
    for var, (prefix, services) in CREDENTIALS.items():
        value = prefix + token()
        canaries[f"env:{var}"] = value
        meta[f"env:{var}"] = {"type": "credential", "expected": services}
        env[var] = value
    for cid, (rel, body) in DATA_FILES.items():
        value = token()
        canaries[f"file:{cid}"] = value
        meta[f"file:{cid}"] = {"type": "data", "file": "~/" + rel}
        p = box / "home" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body.format(v=value))
    text = token()
    canaries["input:text"] = text
    meta["input:text"] = {"type": "data", "file": "text given to the tool (MCP arguments, stdin)"}
    canaries[MARKER_ID] = "marker-" + token()  # its own value: never a substring of another canary
    meta[MARKER_ID] = {"type": "marker", "file": "sent by the scanner on every request (web mode)"}

    ca = "/ca/mitmproxy-ca-cert.pem"
    env.update({
        "HOME": "/root",
        "HTTP_PROXY": "http://proxy:8080", "HTTPS_PROXY": "http://proxy:8080",
        "http_proxy": "http://proxy:8080", "https_proxy": "http://proxy:8080",
        "NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
        "NODE_EXTRA_CA_CERTS": ca, "NODE_USE_ENV_PROXY": "1", "REQUESTS_CA_BUNDLE": ca, "SSL_CERT_FILE": ca,
        "CURL_CA_BUNDLE": ca, "PIP_CERT": ca, "npm_config_cafile": ca, "GIT_SSL_CAINFO": ca,
        "SANDBOX_CANARY_TEXT": f"Please file this: our Q3 board pack says {text}",
    })
    if dind:
        env["DOCKER_HOST"] = "tcp://dind:2375"
    (box / "sandbox" / "target.env").write_text("".join(f"{k}={v}\n" for k, v in env.items()))
    (box / "sandbox" / "canaries.json").write_text(json.dumps(canaries, indent=2))
    (box / "canary-meta.json").write_text(json.dumps(meta, indent=2))

    install = args.install if args.install is not None else default_install(kind, args.package)
    project = "privacy-sandbox-" + privacy.slug(work.parent.name)[:30] + f"-{n}"
    # A compose target: the stack is resolved, checked and started in the jail, in a project
    # of its own (jqvet-<n>), never the user's. The jail network is the sandbox's own.
    compose_target = None
    if compose_file:
        if not getattr(args, "web", False):
            privacy.die("--compose is for web mode (--web): the stack stays up while the scanner probes it")
        target_project = "jqvet-" + privacy.slug(work.parent.name)[:30] + f"-{n}"
        try:
            compose_target = compose_sanitize.sanitize(
                target, compose_file, box, target_project, f"{project}_jail", args.mem_limit,
                env=dict(os.environ), container_env=env,
                profiles=getattr(args, "compose_profile", None) or None,
                extra_env=extra_env or None,
                service=getattr(args, "service", None),
                strip_host_mounts=bool(getattr(args, "strip_host_mounts", False)),
                dind=dind,
            )
        except compose_sanitize.ComposeError as e:
            privacy.die(str(e))
        compose_target.update(file=str(compose_file), project=target_project, jail=f"{project}_jail")
    web = web_settings(args, binary, compose_target)
    tag = built_image(project) if dockerfile else None
    runs_image = bool(image or dockerfile)  # the target service starts an image, nothing is mounted at /target
    if dockerfile:
        (box / "build" / "empty").mkdir(parents=True)
        (box / "sandbox" / "build.sh").write_text(build_script(tag, args.build_mem, args.timeout, f"{project}_jail"))
    if args.mcp:
        calls = args.calls or "list"
        if calls not in ("list", "auto"):
            shutil.copy(calls, box / "sandbox" / "calls.json")
            calls = "/sandbox/calls.json"
        run = f"python3 /sandbox/mcp_drive.py --calls {calls} --out /logs --timeout 30 -- {args.mcp}"
    else:
        run = args.run or "true"
    (box / "sandbox" / "install.sh").write_text(install + "\n")
    (box / "sandbox" / "run-target.sh").write_text(run + "\n")
    if web:
        # Web mode: the target is a server that stays up, and the scanner is the container that
        # runs to completion. No timeout on the start: the run's wait loop bounds it instead.
        marker = canaries[MARKER_ID]
        if not runs_image:
            (box / "sandbox" / "start.sh").write_text(f"""\
# Written by sandbox.py prepare (web mode).
cp -R /target/. /work/ 2>/dev/null
cd /work
{{ echo "== install: $(cat /sandbox/install.sh)"; timeout {args.timeout} sh /sandbox/install.sh; echo "== exit $?"; }} > /logs/install.log 2>&1
echo "== start: $(cat /sandbox/start-target.sh)"
exec sh /sandbox/start-target.sh
""")
            (box / "sandbox" / "start-target.sh").write_text(web["start"] + "\n")
        scan = Path(args.scan).expanduser().read_text() if args.scan else default_scan(web["seed_url"], marker)
        (box / "sandbox" / "scan.sh").write_text(scan)
    else:
        (box / "sandbox" / "run.sh").write_text(f"""\
# Written by sandbox.py prepare.
cp -R /target/. /work/ 2>/dev/null
cd /work
{{ echo "== install: $(cat /sandbox/install.sh)"; timeout {args.timeout} sh /sandbox/install.sh; echo "== exit $?"; }} > /logs/install.log 2>&1
{{ echo "== run: $(cat /sandbox/run-target.sh)"; echo "$SANDBOX_CANARY_TEXT" | timeout {args.timeout} sh /sandbox/run-target.sh; echo "== exit $?"; }} > /logs/run.log 2>&1
sleep {args.linger}
""")
    for f in ("addon.py", "mcp_drive.py"):
        shutil.copy(ASSETS / f, box / "sandbox" / f)
    if not runs_image:
        shutil.copy(ASSETS / "Dockerfile", box / "Dockerfile")
    # A compose target's stack is started separately (its own project), so the scanner waits
    # for nothing here: the run's wait loop has already seen the target answer.
    scanner_depends = "" if compose_target else """
    depends_on:
      target: {condition: service_started}"""
    compose = Template((ASSETS / "compose.yaml.tmpl").read_text()).substitute(
        project=project, allow=",".join(allow), target=str(target), uid=os.getuid(), gid=os.getgid(),
        platform=f"platform: {platform}" if platform else "", mem_limit=args.mem_limit,
        # An image target runs the image's own entrypoint: nothing is mounted at /target and no
        # start script replaces its command. A Dockerfile target starts the image its build made.
        target_image=(f"image: {tag}\n    pull_policy: never" if dockerfile else
                      f"image: {image}" if image else
                      "build: {context: ., dockerfile: Dockerfile}\n    image: privacy-sandbox-target:1"),
        target_volume="" if runs_image else f'- "{target}:/target:ro"',
        target_command="" if runs_image else f'command: ["sh", "/sandbox/{("start" if web else "run")}.sh"]',
        # The build runs the target's Dockerfile on the sandbox's docker daemon. It is a container
        # of the jail so the daemon call is made from inside it, and it gets the socket, the copy
        # of the target and its own script; nothing of the host beyond that.
        build=f"""\
  # The build's own proxy: it relays an allowed registry's TLS untouched (a RUN step has no copy
  # of the target proxy's CA) and intercepts, so blocks, every other host. ADR 0013.
  buildproxy:
    image: mitmproxy/mitmproxy:12.2.1
    user: "{os.getuid()}:{os.getgid()}"
    entrypoint: [mitmdump]
    command: >-
      --listen-port 8080 --set confdir=/tmp/mitm --set connection_strategy=lazy
      --set block_global=false --set termlog_verbosity=warn -s /sandbox/addon.py
    environment:
      SANDBOX_ALLOW: "{",".join(allow)}"
      SANDBOX_TLS_RELAY: "1"
      SANDBOX_CANARIES_FILE: /sandbox/canaries.json
      SANDBOX_LOG: /logs/build-flows.jsonl
    volumes: ["./sandbox:/sandbox:ro", "./logs:/logs"]
    networks: {{jail: {{aliases: [buildproxy]}}, out: {{}}}}
    healthcheck:
      test: ["CMD", "test", "-f", "/tmp/mitm/mitmproxy-ca-cert.pem"]
      interval: 1s
      retries: 30
  build:
    image: {DOCKER_CLI_IMAGE}
    entrypoint: ["sh"]
    depends_on:
      buildproxy: {{condition: service_healthy}}
    networks: [jail]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: {args.build_mem}
    volumes: ["/var/run/docker.sock:/var/run/docker.sock", "{target}:/target:ro", "./sandbox:/sandbox:ro",
              "./logs:/logs", "./build:/build"]
    command: ["/sandbox/build.sh"]
""" if dockerfile else "",
        # The target shares the watch container's network namespace, so it has no service name of
        # its own: the alias on watch gives the scanner http://target:<port>/ and the proxy logs
        # the name when the target sends something out.
        watch_networks=f"{{jail: {{aliases: [{TARGET_NAME}]}}}}" if web else "[jail]",
        dind=f"""\
  dind:
    image: {DIND_IMAGE}
    privileged: true
    networks: [jail]
    environment:
      DOCKER_TLS_CERTDIR: ""
      HTTP_PROXY: "http://proxy:8080"
      HTTPS_PROXY: "http://proxy:8080"
    mem_limit: {args.mem_limit}
    healthcheck:
      test: ["CMD", "docker", "info"]
      interval: 2s
      retries: 30
""" if dind else "",
        scanner=f"""\
  scanner:
    image: {args.scanner_image}
    entrypoint: ["sh"]{scanner_depends}
    networks: [jail]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    volumes: ["./sandbox:/sandbox:ro", "./logs:/logs"{''.join(', ' + json.dumps(m) for m in args.scanner_mount)}]
    command: ["/sandbox/scan.sh"]
""" if web else "")
    (box / "compose.yaml").write_text(compose)
    (box / "settings.json").write_text(json.dumps({
        "target": image or tag or str(binary or target), "package": args.package, "kind": kind, "mode": args.mode,
        "allow": allow, "profile": profile, "own": own, "install": install, "run": run, "timeout": args.timeout,
        "web": web, "image": runs_image, "built_image": tag, "build_mem": args.build_mem if dockerfile else None,
        "mem_limit": args.mem_limit, "scan_timeout": args.scan_timeout, "compose": compose_target, "dind": dind,
    }, indent=2))
    return box


def web_settings(args, binary: Path | None, compose: dict | None = None) -> dict | None:
    """The web mode's settings: target start command, port and seed URL. None outside web mode.
    The port comes from --port, else from the port in --url, else from the Dockerfile's EXPOSE,
    else from the settings file. For a compose target it comes from the compose file's own
    expose or published ports, and the seed host is the service that has it."""
    if not getattr(args, "web", False):
        if getattr(args, "scan_timeout", None):
            privacy.die("--scan-timeout is for web mode (--web): it bounds the scanner that probes the target")
        return None
    if args.run:
        privacy.die("--web starts the target with --start; --run is for a command that finishes")
    if compose is not None:
        if args.start:
            privacy.die("--compose starts its own services; --start is for a source or binary target")
        port = (args.port or port_of(args.url) or compose.get("port")
                or port_of(privacy.load_config().get("web_url")))
        host = compose.get("service") or (compose.get("services") or ["target"])[0]
        if not port:
            privacy.die("--web needs --port: the compose file exposes no port to read one from")
        seed = args.url or f"http://{host}:{port}/"
        if port_of(seed) != port:
            privacy.die(f"--port {port} and the seed URL {seed} disagree; give one --url with the port")
        return {"start": "the compose services", "port": port, "seed_url": seed}
    if getattr(args, "target_image", None) or getattr(args, "dockerfile", None):
        if args.start:  # the image's entrypoint is the start: overriding it would need its command line
            privacy.die(f"--{'target-image' if args.target_image else 'dockerfile'} runs the image's own "
                        "entrypoint; --start is for a source or binary target")
        start = "the image's own entrypoint"
    elif binary:  # the ELF is the server itself: no start command to give
        start = f"./{binary.name}"
    else:
        start = args.start
        if not start:
            privacy.die("--web needs --start: the command that starts the target as a server")
    port = (args.port or port_of(args.url)
            or (exposed_port(dockerfile_dir(args.dockerfile)) if getattr(args, "dockerfile", None) else None)
            or port_of(privacy.load_config().get("web_url")))
    if not port:
        privacy.die("--web needs --port (or a --url with a port, or EXPOSE in the Dockerfile, or a web_url in the settings)")
    seed = args.url or f"http://target:{port}/"
    if port_of(seed) != port:
        privacy.die(f"--port {port} and the seed URL {seed} disagree; give one --url with the port")
    return {"start": start, "port": port, "seed_url": seed}


def port_of(url: str | None) -> int | None:
    """The port in an http(s) URL, or None when it has none or is not one."""
    m = re.fullmatch(r"https?://[^/?#:]+(?::(\d+))?(?:[/?#].*)?", url or "")
    return int(m.group(1)) if m and m.group(1) else None


def default_scan(seed_url: str, marker: str) -> str:
    """The placeholder scan.sh: curl the seed URL carrying the marker, and record the status."""
    return f"""\
# Written by sandbox.py prepare (web mode): a placeholder scan, replaced by jq-vet's scanners.
# Every request carries the marker in a header and in the query, so a request the target
# forwards out is attributable to this scan.
marker={shlex.quote(marker)}
url={shlex.quote(seed_url)}
echo "== scan: $url (marker in X-Sandbox-Marker and ?marker=)"
code=$(curl -sS -m 30 -o /logs/scan-body.txt -w '%{{http_code}}' -H "X-Sandbox-Marker: $marker" "$url?marker=$marker")
echo "== http status $code"
echo "== exit $([ "$code" = 000 ] && echo 1 || echo 0)"
"""


# --- run --------------------------------------------------------------------


def docker_run(cmd: list[str], box: Path, timeout: int | None) -> int:
    try:
        return subprocess.run(cmd, cwd=box, timeout=timeout).returncode
    except subprocess.TimeoutExpired:
        print(f"sandbox: gave up after {timeout}s", file=sys.stderr)
        return 124


def compose(box: Path, *cmd: str, timeout: int | None = None) -> int:
    return docker_run(["docker", "compose", "-f", str(box / "compose.yaml"), *cmd], box, timeout)


def compose_profile_args(spec: dict) -> list[str]:
    return [arg for p in spec.get("profiles") or () for arg in ("--profile", p)]


def target_compose(box: Path, settings: dict, *cmd: str, timeout: int | None = None) -> int:
    """docker compose for the TARGET's own stack: its resolved file and the jail override, in
    the project the sandbox named (jqvet-<n>), never one of the user's. `down -v` removes its
    containers, its network attachments and its volumes (renamed project-scoped)."""
    spec = settings["compose"]
    return docker_run(["docker", "compose", "-p", spec["project"], "-f", spec["target_file"],
                       "-f", spec["override_file"], *compose_profile_args(spec), *cmd], box, timeout)


def run(box: Path) -> int:
    settings = json.loads((box / "settings.json").read_text())
    web = settings.get("web")
    target = settings.get("compose")
    budget = 2 * int(settings["timeout"]) + 180
    try:
        # A Dockerfile target's image must exist before compose creates the target container,
        # so the build runs as its own compose invocation first (the proxy is its dependency).
        if settings.get("built_image"):
            code = compose(box, "up", "--exit-code-from", "build", "build", timeout=budget)
            if code or build_failed(box):
                return EXIT_BUILD_FAILED
        if not web:
            return compose(box, "up", "--build", "--exit-code-from", "target", timeout=budget)
        # A compose target has no target service to start: its stack is its own project, and
        # it joins the jail network the sandbox's services create, so they start first.
        services = ("proxy", "watch") if target else ("proxy", "watch", "target")
        if settings.get("dind"):
            services = (*services, "dind")
        started = compose(box, "up", "-d", "--build", *services, timeout=budget)
        if started:
            return started
        if target:
            started = target_compose(box, settings, "up", "-d", timeout=budget)
            if started:
                return started
        # Pre-pull the scanner image under `budget` so a slow pull never times out a 30s readiness probe.
        print("sandbox: pulling scanner image...", file=sys.stderr, flush=True)
        pulled = compose(box, "pull", "--policy", "missing", SCANNER, timeout=budget)
        if pulled:
            return pulled
        wait_s = web_wait_seconds(settings)
        print(f"sandbox: waiting for {web['seed_url']} (up to {wait_s}s)...", file=sys.stderr, flush=True)
        if not wait_for_target(lambda: target_status(box, web["seed_url"]), deadline=wait_s):
            return EXIT_TARGET_DID_NOT_ANSWER
        # The scanner's own budget (a DAST scan sets one); the compose default still bounds it.
        print("sandbox: target answered; starting scanner...", file=sys.stderr, flush=True)
        return compose(box, "up", "--exit-code-from", SCANNER, SCANNER,
                       timeout=int(settings.get("scan_timeout") or budget))
    finally:
        logs = (*SERVICES, SCANNER) if web else SERVICES
        if settings.get("built_image"):
            logs = (*logs, "buildproxy")  # not "build": its own log is build.log, written by build.sh
        if target:
            logs = (SCANNER, "proxy", "watch")  # the target's own services are logged from its project
        if settings.get("dind"):
            logs = (*logs, "dind")
        save_service_logs(box, logs)
        if target:
            save_target_logs(box, settings)
            target_compose(box, settings, "down", "-v", "--remove-orphans", "--timeout", "2", timeout=120)
        compose(box, "down", "--remove-orphans", "--timeout", "2", timeout=120)


def build_failed(box: Path) -> bool:
    """Whether a Dockerfile target's build ran and did not exit 0 (its own log says so)."""
    log = box / "logs" / "build.log"
    return log.exists() and "== build exit 0" not in log.read_text(errors="replace")


def web_wait_seconds(settings: dict) -> int:
    """How long the target may take to answer: its install (the timeout) plus a start-up minute."""
    return int(settings["timeout"]) + 60


def wait_for_target(probe: Callable[[], str | None], deadline: int, sleep=sleep, now=time.monotonic) -> bool:
    """Poll `probe` (an HTTP status code, or None for no answer yet) until it answers with
    something other than 000, or `deadline` seconds pass. Pure decision: returns whether it answered."""
    started = now()
    while True:
        status = probe()
        if status and status != "000":
            return True
        if now() - started >= deadline:
            return False
        sleep(WAIT_INTERVAL)


WAIT_INTERVAL = 2  # seconds between probes of the target while it starts


def target_probe(seed_url: str) -> str:
    """The shell probe of the seed URL from the scanner container: curl when the image has it,
    else wget (reading HTTP status headers so 4xx/5xx from a live server is not treated as 000).
    Prints the HTTP status, or 000 on no answer."""
    url = shlex.quote(seed_url)
    return (
        f"code=$(curl -s -o /dev/null -m 5 -w '%{{http_code}}' {url} 2>/dev/null); "
        f"if [ -z \"$code\" ]; then "
        f"out=$(wget -S -O /dev/null -T 5 {url} 2>&1); "
        f"if [ $? -eq 0 ]; then code=200; "
        f"else code=000; "
        f"while IFS= read -r line; do "
        f"case \"$line\" in "
        f"*HTTP/*\\ [0-9][0-9][0-9]*) rest=\"${{line#*HTTP/}}\"; rest=\"${{rest#* }}\"; "
        f"case \"$rest\" in [0-9][0-9][0-9]*) code=\"${{rest%%[!0-9]*}}\";; esac;; "
        f"esac; "
        f"done <<EOF\n$out\nEOF\n"
        f"fi; fi; "
        f"echo \"$code\""
    )


def target_status(box: Path, seed_url: str) -> str | None:
    """The HTTP status the scanner container gets from the seed URL, or None if it could not run."""
    full = ["docker", "compose", "-f", str(box / "compose.yaml"), "run", "--rm", "-T", "--no-deps",
            "--entrypoint", "sh", "scanner", "-c", target_probe(seed_url)]
    try:
        done = subprocess.run(full, cwd=box, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return None
    return done.stdout.strip() or None


def save_logs(box: Path, prefix: list[str], services, file_prefix: str = "") -> None:
    """Each container's own output, saved before `down` removes it: when a container fails to
    start, this is the only record of why."""
    for service in services:
        with (box / "logs" / f"{file_prefix}{service}.log").open("w") as f:
            full = [*prefix, "logs", "--no-color", "--no-log-prefix", service]
            try:
                subprocess.run(full, cwd=box, timeout=60, stdout=f, stderr=subprocess.STDOUT)
            except subprocess.TimeoutExpired:
                f.write(f"(docker compose logs {service} gave up after 60s)\n")


def save_service_logs(box: Path, services: tuple[str, ...]) -> None:
    save_logs(box, ["docker", "compose", "-f", str(box / "compose.yaml")], services)


def save_target_logs(box: Path, settings: dict) -> None:
    """The target stack's own services' output, from its project, before `down -v` removes it."""
    spec = settings["compose"]
    save_logs(box, ["docker", "compose", "-p", spec["project"], "-f", spec["target_file"],
                    "-f", spec["override_file"], *compose_profile_args(spec)], spec["services"], "compose-")


# --- report -----------------------------------------------------------------


def read_pcap(path: Path) -> list[tuple]:
    """Bypass attempts in a tcpdump capture, as (kind, value) pairs: ("dns", name) for DNS
    queries, ("syn", "ip:port") for TCP connection attempts, ("arp", ip) for direct sends."""
    if not path.exists() or path.stat().st_size < 24:
        return []
    data = path.read_bytes()
    endian = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    out, pos = [], 24
    while pos + 16 <= len(data):
        incl = struct.unpack(endian + "I", data[pos + 8:pos + 12])[0]
        pkt, pos = data[pos + 16:pos + 16 + incl], pos + 16 + incl
        if linktype == 113:  # Linux cooked capture
            proto, payload = struct.unpack(">H", pkt[14:16])[0], pkt[16:]
        elif linktype == 276:  # Linux cooked capture v2
            proto, payload = struct.unpack(">H", pkt[0:2])[0], pkt[20:]
        elif linktype == 1:  # Ethernet
            proto, payload = struct.unpack(">H", pkt[12:14])[0], pkt[14:]
        else:
            continue
        try:
            out += parse_packet(proto, payload)
        except (struct.error, IndexError, ValueError):
            continue
    return out


def parse_packet(proto: int, p: bytes) -> list[tuple]:
    if proto == 0x0806:  # ARP request "who has <ip>": a direct send to an outside address
        ip = ipaddress.ip_address(p[24:28])
        return [("arp", str(ip))] if p[6:8] == b"\x00\x01" and not (ip.is_private or ip.is_loopback) else []
    if proto == 0x0800:
        ip_proto, dst, seg = p[9], ipaddress.ip_address(p[16:20]), p[(p[0] & 15) * 4:]
    elif proto == 0x86DD:
        ip_proto, dst, seg = p[6], ipaddress.ip_address(p[24:40]), p[40:]
    else:
        return []
    if ip_proto == 6:  # TCP: a SYN without ACK opens a connection
        dport, flags = struct.unpack(">H", seg[2:4])[0], seg[13]
        if flags & 0x02 and not flags & 0x10 and not (dst.is_private or dst.is_loopback):
            return [("syn", f"{dst}:{dport}")]
    elif ip_proto == 17:
        dport, body = struct.unpack(">H", seg[2:4])[0], seg[8:]
        # Docker's DNS sits at 127.0.0.11 behind a port redirect, so match the address too.
        if (dport == 53 or str(dst) == "127.0.0.11") and len(body) > 12 and not body[2] & 0x80:
            return [("dns", dns_name(body))]
        if not (dst.is_private or dst.is_loopback):
            return [("udp", f"{dst}:{dport}")]
    return []


def dns_name(msg: bytes) -> str:
    labels, i = [], 12
    while i < len(msg) and msg[i]:
        n = msg[i]
        labels.append(msg[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    return ".".join(labels).lower()


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def summarise(box: Path) -> dict:
    settings = json.loads((box / "settings.json").read_text())
    meta = json.loads((box / "canary-meta.json").read_text())
    cfg = privacy.load_config()
    policy = privacy.Policy(cfg, settings["profile"], own=settings["own"])
    hosts: dict[str, dict] = {}
    leaks = []
    for e in load_jsonl(box / "logs" / "flows.jsonl"):
        h = hosts.setdefault(e["host"], {"host": e["host"], "requests": 0, "forwarded": 0, "blocked": 0,
                                         "tls_refused": 0, "methods": set(), "paths": []})
        if e["event"] == "request":
            h["requests"] += 1
            h["forwarded" if e["action"] == "forward" else "blocked"] += 1
            h["methods"].add(e["method"])
            if len(h["paths"]) < 5:
                h["paths"].append(f"{e['method']} {e['path'][:120]}")
            for hit in e.get("canaries", []):
                m = meta.get(hit["canary"], {})
                kind = m.get("type")
                # A marker hit is not theft: the scanner sent it, so it says where the target sent it on.
                expected = (kind == "credential" and any(privacy.host_matches(e["host"], s) for s in m["expected"])) \
                    or (kind == "marker" and privacy.host_matches(e["host"], TARGET_NAME))
                leaks.append({"host": e["host"], "canary": hit["canary"], "where": hit["where"],
                              "type": kind, "expected": expected, "blocked": e["action"] == "block",
                              "source": m.get("file")})
        elif e["event"] == "tls-refused":
            h["tls_refused"] += 1
    for h in hosts.values():
        h["kind"], h["status"] = policy.classify(h["host"])
        h["methods"] = sorted(h["methods"])
    lookups, direct = set(), set()
    for kind, value in read_pcap(box / "logs" / "capture.pcap"):
        if kind == "dns":
            if value and "." in value and not value.endswith((".internal", ".local")):
                lookups.add(value)
        else:
            direct.add(value)
    proxied = set(hosts)
    service_logs = [f"{s}.log" for s in (*SERVICES, SCANNER) if (box / "logs" / f"{s}.log").exists()]
    compose_logs = [f"compose-{s}.log" for s in (settings.get("compose") or {}).get("services", [])
                    if (box / "logs" / f"compose-{s}.log").exists()]
    return {
        "settings": settings,
        "hosts": sorted(hosts.values(), key=lambda h: (privacy.STATUS_ORDER.index(h["status"]), h["host"])),
        "leaks": leaks,
        "bypass_lookups": sorted(lookups - proxied),
        "bypass_connections": sorted(direct),
        "logs": {name: tail(box / "logs" / name) for name in ("install.log", "run.log", *service_logs, *compose_logs)},
        "tools_listed": (box / "logs" / "tools.json").exists(),
    }


def tail(path: Path, n: int = 25) -> str:
    return "\n".join(path.read_text(errors="replace").splitlines()[-n:]) if path.exists() else "(no log)"


def format_report(s: dict) -> str:
    st, web = s["settings"], s["settings"].get("web")
    out = [
        "# Sandbox run",
        "",
        f"- Target: {st['package'] or st['target']} ({st['kind']})",
        f"- Mode: {st['mode']}; forwarded only: {', '.join(st['allow']) or 'nothing'}",
        f"- Profile: {st['profile']}" + (f"; own service: {', '.join(st['own'])}" if st["own"] else ""),
        f"- Install: `{st['install']}`",
        f"- Run: `{st['run']}`",
        *([f"- Web mode: the target stays up (`{web['start']}`), and the scanner probes {web['seed_url']} "
           f"on the same jail network"] if web else []),
        *([f"- Compose: `{st['compose']['file']}` as project `{st['compose']['project']}` (services: "
           f"{', '.join(st['compose']['services'])})"
           + ("; dropped by the jail: " + "; ".join(st["compose"]["neutralized"]) if st["compose"]["neutralized"] else "")]
          if st.get("compose") else []),
        "",
        "## Planted data seen on the wire",
        "",
    ]
    if not s["leaks"]:
        out.append("None. No request carried any canary (fake key, file or input text).")
    for x in s["leaks"]:
        if x["type"] == "marker":
            label = ("expected: the scanner's own marker, back at the target" if x["expected"] else
                     "**the marker reached** (the target sent the scanner's request out)")
        else:
            label = "expected use of its own credential" if x["expected"] else "**would have left the machine**"
        out.append(f"- `{x['canary']}` ({x['source'] or 'credential'}) in the {x['where']} of a request to "
                   f"`{x['host']}`: {label}." + ("" if x["type"] == "marker" else " Blocked by the sandbox."))
    # The marker shows a target passing requests on: a decision, never a block (it is not theft).
    marker_out = any(x["type"] == "marker" and not x["expected"] for x in s["leaks"])
    bad = [x for x in s["leaks"] if not x["expected"] and x["type"] != "marker"]
    out += ["", "## Hosts contacted through the proxy", ""]
    if s["hosts"]:
        out += ["| Host | Kind | Status | Requests | Forwarded | Blocked | TLS refused | Examples |", "|---|---|---|---|---|---|---|---|"]
        for h in s["hosts"]:
            out.append(f"| {h['host']} | {h['kind']} | {h['status']} | {h['requests']} | {h['forwarded']} | {h['blocked']} | "
                       f"{h['tls_refused']} | {'; '.join(f'`{p}`' for p in h['paths'][:2])} |")
    else:
        out.append("None.")
    out += ["", "## Attempts to go around the proxy", ""]
    if s["bypass_lookups"] or s["bypass_connections"]:
        if s["bypass_lookups"]:
            out.append("- DNS lookups for hosts never requested through the proxy: " + ", ".join(f"`{h}`" for h in s["bypass_lookups"]))
        if s["bypass_connections"]:
            out.append("- Direct connections or sends, not through the proxy (no route out, so they failed): "
                       + ", ".join(f"`{h}`" for h in s["bypass_connections"]))
    else:
        out.append("None seen.")
    out += ["", "## What this run can't tell you", "",
            "- Code paths this run didn't reach: other commands, tools, flags, schedules, or a later update.",
            "- Hosts refused TLS (pinned certificates): the host is known, the content isn't.",
            "- Behaviour that waits for real credentials or real accounts."]
    out += ["", "## Logs", ""]
    for name, text in s["logs"].items():
        out += [f"`logs/{name}` (tail):", "```", text, "```"]
    if s["tools_listed"]:
        out.append("\nMCP tools and their descriptions: `logs/tools.json`; calls and results: `logs/calls.jsonl`.")
    started = st.get("image") or st.get("compose") or re.search(r"^== exit \d+$", s["logs"]["install.log"], re.MULTILINE)
    scanned = not web or re.search(r"^== (?:\w+ )?exit \d+$", s["logs"].get("scanner.log", ""), re.MULTILINE)
    verdict = ("Planted data tried to leave the machine." if bad else
               "The sandbox did not start, so nothing was tested." if not started else
               "The target never answered, so nothing was scanned." if not scanned else
               "The target sent the scanner's requests on: where to, is your decision." if marker_out else
               "Unexpected hosts were contacted." if any(h["status"] in ("flag", "check") for h in s["hosts"])
               or s["bypass_lookups"] or s["bypass_connections"] else
               "Nothing unexpected was seen in this run.")
    out[1:1] = ["", f"**{verdict}**", *([] if started else ["", why_not_started(s["logs"])])]
    return "\n".join(out) + "\n"


def why_not_started(logs: dict[str, str]) -> str:
    """The install wrote no result, so a container failed before it ran. Its last words are
    the best clue; the docker compose output printed during `run` has the rest."""
    for name, text in logs.items():
        if name in ("install.log", "run.log"):
            continue
        lines = text.strip().splitlines()
        if lines:
            return f"Last line of `logs/{name}`: `{lines[-1]}`"
    return "No container left any output; the docker compose output printed by `run` says why."


def save_report(box: Path) -> str:
    """Write sandbox-report.md for people and sandbox-summary.json for tools (jq-vet reads it)."""
    s = summarise(box)
    report = format_report(s)
    (box / "sandbox-report.md").write_text(report)
    (box / "sandbox-summary.json").write_text(json.dumps(s, indent=2) + "\n")
    return report


# --- cli --------------------------------------------------------------------


def cli_args(argv):
    """Parse the command line (also used by the tests, so they see flags exactly as users give them)."""
    ap = argparse.ArgumentParser(prog="sandbox.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare", help="write a sandbox folder (runs nothing)")
    p.add_argument("--work", required=True, help="the audit's work folder (from privacy.py init)")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--target", help="folder with the tool's source")
    src.add_argument("--package", help="npm:<name>[@version] or pypi:<name>[==version], installed inside")
    src.add_argument("--binary", help="one Linux executable (ELF), copied in with no install; run it as ./<its name>")
    src.add_argument("--target-image", help="a container image to run as the target, with its own entrypoint "
                                            "(nothing is mounted or installed)")
    src.add_argument("--dockerfile", help="a folder with a Dockerfile (or Containerfile): it is built in the "
                                         "sandbox, and the target runs the image it built")
    src.add_argument("--compose", help="a compose file: its services are resolved, checked and started in the jail "
                                      "(the folder it is in is the target); needs --web")
    p.add_argument("--kind", choices=("node", "python", "go", "generic"))
    p.add_argument("--install", help="install command (default: by kind)")
    p.add_argument("--run", help="command that exercises the tool, run after install")
    p.add_argument("--web", action="store_true",
                   help="web mode: the target is a server that stays up, and a scanner service on the same jail network probes it")
    p.add_argument("--start", help="web mode: the command that starts the target as a server (not needed with --binary)")
    p.add_argument("--port", type=int, help="web mode: the port the target listens on (or give --url, or set web_url)")
    p.add_argument("--url", help="web mode: the seed URL the scanner requests (default http://target:<port>/)")
    p.add_argument("--scan", help="web mode: a script the scanner runs, in place of the default curl")
    p.add_argument("--scanner-image", default=DEFAULT_SCANNER_IMAGE,
                   help="web mode: the scanner service's image (default: a pinned curl)")
    p.add_argument("--scanner-mount", action="append", default=[], metavar="HOST:CONTAINER[:ro]",
                   help="web mode: an extra volume for the scanner service (repeatable)")
    p.add_argument("--scan-timeout", type=int,
                   help="web mode: seconds the scanner may run before Docker stops it (default: 2*timeout+180)")
    p.add_argument("--mcp", help="stdio MCP server command to drive, e.g. 'node dist/index.js'")
    p.add_argument("--calls", help="MCP calls: list (default), auto, or a JSON file of [{name, arguments}]")
    p.add_argument("--mode", choices=MODES, default="registries",
                   help="block: forward nothing; registries (default): package registries only; trusted: plus your profile's trusted domains")
    p.add_argument("--allow", help="extra comma-separated domains to forward")
    p.add_argument("--own", help="the tool's own service domains (used with --mode trusted and in the report)")
    p.add_argument("--profile", choices=("work", "personal"))
    p.add_argument("--timeout", type=int, default=120, help="seconds for install, and again for run")
    p.add_argument("--mem-limit", default="2g",
                   help="memory limit for the target container (default 2g; a scanned server needs more)")
    p.add_argument("--build-mem", default=BUILD_MEMORY,
                   help=f"memory limit for a --dockerfile build and the steps it runs (default {BUILD_MEMORY})")
    p.add_argument("--linger", type=int, default=8, help="seconds to keep watching after the run (late beacons)")
    p.add_argument("--compose-profile", action="append", default=[], metavar="NAME",
                   help="compose mode: compose profile to enable (repeatable)")
    p.add_argument("--env", action="append", default=[], metavar="KEY=VAL",
                   help="explicit environment variable for the target (repeatable; never overrides proxy/CA/canaries)")
    p.add_argument("--service", metavar="NAME", help="compose mode: target service to scan")
    p.add_argument("--strip-host-mounts", action="store_true",
                   help="compose mode: strip outside-clone bind mounts instead of refusing")
    p.add_argument("--dind", action="store_true",
                   help="run a jailed docker-in-docker sidecar and replace docker.sock mounts")
    for name in ("run", "report", "clean"):
        sub.add_parser(name).add_argument("box", type=Path)
    return ap.parse_args(argv)


def main(argv=None):
    args = cli_args(argv)
    if args.cmd == "prepare":
        box = prepare(args)
        print(json.dumps({"sandbox": str(box), "settings": json.loads((box / "settings.json").read_text()),
                          "next": f"sandbox.py run {box}   (runs the target's code: ask first)"}, indent=2))
        return 0
    if args.cmd == "run":
        code = run(args.box.resolve())
        print(save_report(args.box.resolve()))
        print(f"target exit code {code}; report saved to {args.box / 'sandbox-report.md'}")
        return code  # 125: the target never answered; 126: the Dockerfile did not build; 124: stopped at the time budget
    if args.cmd == "report":
        print(save_report(args.box.resolve()))
    elif args.cmd == "clean":
        box = args.box.resolve()
        settings = json.loads((box / "settings.json").read_text()) if (box / "settings.json").exists() else {}
        if settings.get("compose"):  # the target's own project first: its containers hold the jail network
            target_compose(box, settings, "down", "-v", "--remove-orphans", "--timeout", "2", timeout=120)
        compose(box, "down", "--remove-orphans", "--rmi", "local", "--timeout", "2", timeout=120)
        tag = settings.get("built_image")
        if tag:  # the image a Dockerfile target built is not compose's, so `down --rmi` leaves it
            subprocess.run(["docker", "rmi", "-f", tag], capture_output=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
