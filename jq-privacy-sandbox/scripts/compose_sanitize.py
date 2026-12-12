#!/usr/bin/env python3
"""Sanitize a target's compose file before the sandbox starts it.

A compose file from a third-party repo is a host escape by default: `privileged: true`
is every device and every kernel capability, `network_mode: host` is the host's network,
`/:/host` mounts the disk, a published port listens on the host, and an external volume
reads data that outlives the jail. So nothing in the target's file is trusted:

1. It is interpolated with a SCRUBBED environment and a temporary HOME, so `${HOME}` is
   never the real home.
2. `docker compose config` resolves it with env files left unresolved, so their paths
   can be checked before anything reads them.
3. The resolved config is checked: anything that names host state the jail cannot put
   back (a mount outside the clone, an external network or volume, a volume driver, a
   secret or env file outside the clone, a reserved name) is refused, naming the service
   and the field.
4. An override is generated that puts every service on the sandbox's jail network under
   its limits, with no host ports, no host mounts outside the clone and no extra
   capabilities. What it drops is recorded.
5. The merged config is resolved again and re-checked: a field that survived the
   override is refused too, because only docker's own merge can say what survived.

    compose_sanitize.py sanitize --source <clone> --compose <file> --box <sandbox dir> \
        --project jqvet-1 --jail <sandbox project>_jail --mem 2g

Pure functions are tested without Docker; only `compose_config` calls docker.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

TARGET_FILE = "compose.target.yaml"  # the target's resolved config, after scrubbing
OVERRIDE_FILE = "compose.override.yaml"  # what is layered on top of it: the jail
PROJECT_PREFIX = "jqvet-"
JAIL = "jail"
# The names the sandbox's own stack uses on the shared jail network: a target service with
# one of these would take over (or shadow) the proxy, the watcher or the scanner.
RESERVED = ("proxy", "watch", "target", "scanner", "build")
RESERVED_NETWORKS = ("jail", "out")
# The capabilities the sandbox's own target container has (compose.yaml.tmpl), and the one
# extra a web server may need (bind a port below 1024). Anything else is dropped.
BASE_CAPS = ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID")
ALLOWED_CAPS = (*BASE_CAPS, "NET_BIND_SERVICE")
PIDS_LIMIT = 512
NON_HTTP_PORTS = frozenset({3306, 5432, 6379, 27017, 9042, 5672, 11211, 2181, 9092, 2379, 2380})
# Fields the override resets or replaces. `!reset` removes the field from the merged config,
# `!override` replaces it; both are checked by resolving the merged config again.
NEUTRALIZED = {
    "network_mode": "!reset null",  # host, none, service:x, container:x
    "pid": "!reset null",
    "ipc": "!reset null",
    "userns_mode": "!reset null",
    "uts": "!reset null",
    "privileged": "!reset false",
    "ports": "!reset []",
    "devices": "!reset []",
    "security_opt": '!override ["no-new-privileges:true"]',
    "cgroup": "!reset null",
    "cgroup_parent": "!reset null",
    "group_add": "!reset []",
    "extra_hosts": "!reset []",
    "runtime": "!reset null",
    "shm_size": "!reset null",
    "volumes_from": "!reset []",
    "external_links": "!reset []",
    "ulimits": "!reset {}",
    "deploy": "!reset {}",
    "build": "!reset null",  # a build at up time runs on the daemon's network (ADR 0011)
    "container_name": "!reset null",
    "storage_opt": "!reset {}",
    "oom_kill_disable": "!reset false",
    "cpu_rt_runtime": "!reset null",
    "cpu_rt_period": "!reset null",
    "cpuset": "!reset null",
    "mem_swappiness": "!reset null",
    "memswap_limit": "!reset null",
    "oom_score_adj": "!reset 0",
    "restart": "!override no",
    "scale": "!reset null",
    "extends": "!reset null",
    "dns": "!override [127.0.0.1]",  # no DNS exfiltration: the jail has no route out anyway
    "dns_search": "!reset []",
    "dns_opt": "!reset []",
}
# The dangerous set is always written, even when the target did not ask for it: a field
# that appears only after a merge is still neutralized.
ALWAYS = ("network_mode", "privileged", "ports", "security_opt", "devices", "deploy", "dns")
# The fields neutralized() reports: what a target asked for that the jail took away.
RECORDED = ("privileged", "network_mode", "pid", "ipc", "userns_mode", "uts", "ports", "devices",
            "cap_add", "security_opt", "cgroup", "cgroup_parent", "group_add", "extra_hosts",
            "runtime", "shm_size", "volumes_from", "deploy", "build", "dns", "dns_search", "dns_opt")


class ComposeError(Exception):
    """The target's compose file cannot be started safely. The message names the service and field."""


# --- interpolation --------------------------------------------------------


def scrub(k: str, v: str) -> str:
    """The value the target's compose sees for one host variable: a placeholder, never the
    real one. A compose file reads env like any other program of the target, and the jail
    must never hand it the real home or a real token. A path keeps the shape of a path, so
    `${HOME}/x` stays something the deny list can name."""
    if any(word in k.upper() for word in ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL")):
        return "scrubbed"
    if v.startswith(os.sep) or re.match(r"[A-Za-z]:[\\/]", v):
        return "/scrubbed"
    return "scrubbed-" + (re.sub(r"[^A-Za-z0-9_-]+", "-", k).strip("-").lower() or "value")


def scrubbed_env(env: dict[str, str]) -> dict[str, str]:
    """The environment a compose file is interpolated with: every host variable replaced by
    scrub()'s placeholder."""
    return {k: scrub(k, v) for k, v in env.items()}


COMPOSE_VAR = re.compile(r"\$(?:(\$)|\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-+?])([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))")


def interpolate(text: str, env: dict[str, str]) -> str:
    """Compose's own variable syntax, applied to one string: $VAR, ${VAR}, ${VAR:-d},
    ${VAR-d}, ${VAR:?e}, ${VAR?e}, ${VAR:+a}, ${VAR+a}, $$. An unset variable is empty, as
    compose defaults it (with a warning)."""
    def one(m: re.Match) -> str:
        if m.group(1):
            return "$"
        name = m.group(2) or m.group(5)
        op, arg = m.group(3), m.group(4) or ""
        value = env.get(name)
        if op in (":-", "-"):
            return value if value else arg
        if op in (":+", "+"):
            return arg if value else ""
        if op in (":?", "?"):
            if not value:
                raise ComposeError(f"${{{name}{op}{arg}}}: {arg or 'required variable is not set'}")
            return value
        return value or ""
    return COMPOSE_VAR.sub(one, text)


def synthesize_required_vars(raw_text: str, env: dict[str, str], data_dir: Path) -> tuple[dict[str, str], list[str]]:
    """Synthesize safe values for unset `${VAR:?...}` / `${VAR?...}` placeholders so
    multi-service compose files resolve without host secrets or missing host paths."""
    synthesized: dict[str, str] = {}
    dirs: list[str] = []
    for m in COMPOSE_VAR.finditer(raw_text):
        if m.group(1):
            continue
        name = m.group(2) or m.group(5)
        op = m.group(3)
        if op not in (":?", "?") or env.get(name) or name in synthesized:
            continue
        upper = name.upper()
        if any(word in upper for word in ("DIR", "PATH", "HOME", "ROOT", "DATA")):
            slug = re.sub(r"[^a-z0-9_-]+", "-", name.lower()).strip("-") or "data"
            val = str(data_dir / slug)
            synthesized[name] = val
            dirs.append(val)
        elif any(word in upper for word in ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL")):
            synthesized[name] = "jqvet-fake-" + secrets.token_hex(8)
        else:
            synthesized[name] = "jqvet-placeholder"
    return synthesized, dirs


def compose_profiles(doc: dict) -> list[str]:
    """Sorted unique profile names declared across `services` in raw compose YAML."""
    found: set[str] = set()
    for cfg in ((doc or {}).get("services") or {}).values():
        if isinstance(cfg, dict) and isinstance(cfg.get("profiles"), list):
            for p in cfg["profiles"]:
                if isinstance(p, str) and p:
                    found.add(p)
    return sorted(found)


def temp_home() -> Path:
    """An empty HOME for the resolution, so `${HOME}` never resolves to the real home. The
    docker CLI finds its compose plugin under $HOME/.docker/cli-plugins on some installs, so
    that one folder is linked in (the plugin only, never the config with its registry logins)."""
    home = Path(tempfile.mkdtemp(prefix="jq-compose-home-"))
    plugins = Path.home() / ".docker" / "cli-plugins"
    if plugins.is_dir():
        (home / ".docker").mkdir()
        (home / ".docker" / "cli-plugins").symlink_to(plugins)
    return home


# --- reading the target's file before compose does ---------------------------


class Tolerant(yaml.SafeLoader):
    """A loader for the target's own file: compose tags (!reset, !override, ...) are allowed
    and read as their plain value; anchors and merge keys work as in YAML."""


def _unknown_tag(loader: yaml.SafeLoader, tag_suffix: str, node: yaml.Node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)


Tolerant.add_multi_constructor("!", _unknown_tag)


def config_time_reads(doc) -> list[str]:
    """The file paths compose reads while RESOLVING a file, which the resolved config no
    longer shows: `extends.file` and `include`. Everything else (env_file, secrets, configs,
    label_file) stays in the resolved config and is checked there."""
    found = []

    def paths(value):
        items = value if isinstance(value, list) else [value]
        for item in items:
            path = item.get("path") if isinstance(item, dict) else item
            found.extend(p for p in (path if isinstance(path, list) else [path]) if isinstance(p, str))

    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "extends":
                    for item in (v if isinstance(v, list) else [v]):
                        if isinstance(item, dict) and isinstance(item.get("file"), str):
                            found.append(item["file"])
                elif k == "include":
                    paths(v)
                else:
                    walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)
    walk(doc)
    return found


def read_problems(compose_file: Path, source: Path, env: dict[str, str]) -> list[str]:
    """Config-time reads of the target's YAML that would leave the clone. Parsed before
    docker touches the file, interpolated the way compose would, and refused unless the
    result is plainly a path inside the clone."""
    try:
        doc = yaml.load(compose_file.read_text(encoding="utf-8"), Loader=Tolerant)  # noqa: S506 - Tolerant is SafeLoader
    except yaml.YAMLError as e:
        raise ComposeError(f"{compose_file.name} is not valid YAML: {e}") from None
    problems = []
    for raw in config_time_reads(doc):
        try:
            path = interpolate(raw, env)
        except ComposeError as e:
            problems.append(f"extends/include {raw!r}: {e}")
            continue
        resolved = path if path.startswith("/") else str(compose_file.parent / path)
        if "$" in path or "~" in path:
            problems.append(f"extends/include {raw!r} is not a plain path")
        elif not inside(resolved, [source]):
            problems.append(f"extends/include reads {raw!r} outside the clone")
    return problems


# --- the resolved config --------------------------------------------------


def compose_config(files: list[Path], env: dict[str, str], project: str, timeout: int = 60,
                   profiles: list[str] | None = None) -> dict:
    """`docker compose config --no-env-resolution --format json`: what compose resolves the
    files to, interpolated with `env`, with no .env file read from the target (--env-file
    /dev/null) and no host env inherited. Env files stay paths, so nothing reads them yet."""
    cmd = ["docker", "compose", "-p", project, "--env-file", os.devnull,
           *(arg for f in files for arg in ("-f", str(f))),
           *(arg for p in (profiles or ()) for arg in ("--profile", p)),
           "config", "--no-env-resolution", "--format", "json"]
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env,
                              cwd=files[0].parent)
    except subprocess.TimeoutExpired:
        raise ComposeError(f"docker compose config did not finish in {timeout}s") from None
    if done.returncode:
        raise ComposeError(f"docker compose config failed: {(done.stderr or done.stdout).strip()}")
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError as e:
        raise ComposeError(f"docker compose config printed no JSON: {e}") from None


def services(doc: dict) -> dict[str, dict]:
    return doc.get("services") or {}


# --- paths ------------------------------------------------------------------


def inside(path: str, roots: list[Path]) -> bool:
    """Whether the host path is one of the roots or below it (resolved, so `..` and links the
    host already has are followed the way the mount would be)."""
    p = Path(path).expanduser()
    for root in roots:
        try:
            if p.resolve().is_relative_to(root.resolve()):
                return True
        except (OSError, RuntimeError):
            continue
    return False


def path_problem(what: str, path: str, roots: list[Path]) -> str | None:
    if not inside(path, roots):
        return f"{what} reads the host path {path}, outside the clone"
    return None


# --- the deny list ----------------------------------------------------------


def plain_volumes(doc: dict) -> tuple[set[str], list[str]]:
    """The target's own volumes that are safe to create project-scoped, and why the others
    are refused: an external volume is the user's, and a driver or driver_opts can bind a
    host path when docker creates it."""
    allowed, problems = set(), []
    for name, spec in (doc.get("volumes") or {}).items():
        spec = spec or {}
        if spec.get("external"):
            problems.append(f"volumes: {name} is external ({spec.get('name') or name} on the host)")
        elif spec.get("driver") or spec.get("driver_opts"):
            problems.append(f"volumes: {name} sets a driver ({spec.get('driver') or 'driver_opts'}), "
                            "which can bind a host path")
        else:
            allowed.add(name)
    return allowed, problems


def mount_problem(volume: dict, roots: list[Path], allowed_volumes: set[str]) -> str | None:
    """Why one resolved volume entry is not allowed, or None. A bind must be inside the
    clone or the sandbox's own folder; a named volume must be one the project owns."""
    kind, source, target = volume.get("type"), str(volume.get("source") or ""), volume.get("target")
    if kind == "bind":
        if not source.startswith("/"):
            return f"mounts {source!r} at {target}, which is not an absolute host path"
        if not inside(source, roots):
            return f"mounts the host path {source} at {target}, outside the clone"
        return None
    if kind == "volume":
        if source not in allowed_volumes:
            return f"mounts the volume {source} at {target}, which the target does not define"
        return None
    if kind == "tmpfs":
        return None  # memory only, gone with the container
    return f"mounts a {kind or 'unknown'} at {target}"


def service_problems(svc: str, cfg: dict, roots: list[Path], allowed_volumes: set[str]) -> list[str]:
    """Every denied field of one resolved service, each naming the service and the field."""
    out = []
    if cfg.get("privileged"):
        out.append(f"{svc}: privileged is set")
    for field in ("network_mode", "pid", "ipc", "userns_mode", "uts", "cgroup", "cgroup_parent", "runtime"):
        if cfg.get(field):
            out.append(f"{svc}: {field}: {cfg[field]}")
    if cfg.get("devices"):
        out.append(f"{svc}: devices passes host devices ({len(cfg['devices'])})")
    if cfg.get("volumes_from"):
        out.append(f"{svc}: volumes_from: {', '.join(cfg['volumes_from'])}")
    out += [f"{svc}: security_opt: {opt}" for opt in cfg.get("security_opt") or []
            if opt not in ("no-new-privileges", "no-new-privileges:true")]
    out += [f"{svc}: cap_add: {c}" for c in cfg.get("cap_add") or [] if c not in ALLOWED_CAPS]
    out += [f"{svc}: ports publishes {p.get('published') or p.get('target')} on the host"
            for p in cfg.get("ports") or []]
    out += [f"{svc}: volumes {problem}" for v in cfg.get("volumes") or []
            if (problem := mount_problem(v, roots, allowed_volumes))]
    out += [f"{svc}: {problem}" for e in cfg.get("env_file") or []
            if (problem := path_problem("env_file", str(e.get("path") if isinstance(e, dict) else e), roots))]
    out += [f"{svc}: {problem}" for e in cfg.get("label_file") or []
            if (problem := path_problem("label_file", str(e), roots))]
    return out


def is_docker_sock(source: str) -> bool:
    return source == "/var/run/docker.sock" or source.endswith("/docker.sock")


def should_strip_bind(volume: dict, roots: list[Path], strip_host_mounts: bool, dind: bool) -> bool:
    if volume.get("type") != "bind":
        return False
    source = str(volume.get("source") or "")
    if not source.startswith("/") or inside(source, roots):
        return False
    return strip_host_mounts or (dind and is_docker_sock(source))


def host_problems(doc: dict, roots: list[Path], strip_host_mounts: bool = False, dind: bool = False) -> list[str]:
    """Pass 1: what names host state the jail cannot put back. Everything else (privileged,
    network_mode, ports, caps, devices...) is neutralized by the override instead, and the
    merged pass below proves it is gone."""
    _, problems = plain_volumes(doc)
    problems += [f"networks: {name} is external ({spec.get('name') or name} on the host)"
                 for name, spec in (doc.get("networks") or {}).items() if (spec or {}).get("external")]
    problems += [f"networks: {name} is the sandbox's own network" for name in RESERVED_NETWORKS
                 if name in (doc.get("networks") or {})]
    problems += [f"services: {svc} is a name the sandbox uses" for svc in RESERVED if svc in services(doc)]
    for kind in ("secrets", "configs"):
        for name, spec in (doc.get(kind) or {}).items():
            if (file := (spec or {}).get("file")) and (problem := path_problem(f"{kind}.{name}", file, roots)):
                problems.append(problem)
    for svc, cfg in services(doc).items():
        if cfg.get("build") and not cfg.get("image"):
            problems.append(f"{svc}: builds an image but names none, and a build at up time would run on "
                            "the daemon's network; DAST starts compose targets from the image they name")
        allowed = {n for n in doc.get("volumes") or {}}
        problems += [f"{svc}: volumes {problem}" for v in cfg.get("volumes") or []
                     if not should_strip_bind(v, roots, strip_host_mounts, dind)
                     and (problem := mount_problem(v, roots, allowed))]
    if not services(doc):
        problems.append("the compose file defines no service")
    return problems


def check(doc: dict, roots: list[Path], service_names: set[str] | None = None) -> list[str]:
    """The full deny list on the resolved config: every field the jail must not see set and
    every path it must not read. Run on the merged config (over the target's services) after
    the override, so a field that survived it is refused too."""
    allowed, _ = plain_volumes(doc)
    problems = []
    for svc, cfg in services(doc).items():
        if service_names is None or svc in service_names:
            problems += service_problems(svc, cfg, roots, allowed)
    return problems


def neutralized(doc: dict) -> list[str]:
    """What the override drops from the target's own config, for the report: one line per
    service and field, so a user can see what the target asked for that the jail took away."""
    out = []
    for svc, cfg in services(doc).items():
        for field in RECORDED:
            if cfg.get(field):
                value = cfg[field]
                shown = ", ".join(map(str, value)) if isinstance(value, list) else str(value)
                out.append(f"{svc}: {field}: {shown[:120]}")
    return out


# --- the override -----------------------------------------------------------


def yaml_value(value: str) -> str:
    """A string as YAML, quoted the one way: the compose tags are written by hand, so the
    rest goes through JSON, which is valid YAML."""
    return json.dumps(value)


def override_lines(svc: str, cfg: dict, mem: str, jail_network: str, env: dict[str, str],
                   allowed_volumes: set[str] | None = None, roots: list[Path] | None = None,
                   strip_host_mounts: bool = False, dind: bool = False,
                   stripped: list[str] | None = None) -> list[str]:
    """One service's override: the neutralized fields, the volumes put back (the clone's own
    binds, project-scoped volumes, and tmpfs, then the sandbox's CA and planted home), the
    sandbox's environment (the proxy, the CA and the canaries, which win over the target's own),
    the limits and the jail network."""
    lines = [f"  {svc}:"]
    lines += [f"    {field}: {value}" for field, value in NEUTRALIZED.items() if field in cfg or field in ALWAYS]
    lines.append("    cap_drop: !override [ALL]")
    requested = [c for c in cfg.get("cap_add") or [] if c in ALLOWED_CAPS]
    lines.append("    cap_add: !override [" + ", ".join(dict.fromkeys([*BASE_CAPS, *requested])) + "]")
    allowed = set() if allowed_volumes is None else allowed_volumes
    mounts: list[str] = []
    tmpfs_targets: list[str] = []
    for v in cfg.get("volumes") or []:
        kind, source, target = v.get("type"), str(v.get("source") or ""), v.get("target")
        ro = ":ro" if v.get("read_only") else ""
        if kind == "bind":
            if roots is None or (source.startswith("/") and inside(source, roots)):
                mounts.append(f"{source}:{target}{ro}")
            elif stripped is not None and (strip_host_mounts or (dind and is_docker_sock(source))):
                if dind and is_docker_sock(source):
                    stripped.append(f"{svc}: volumes replaced docker.sock with jailed dind sidecar")
                else:
                    stripped.append(f"{svc}: volumes stripped outside-clone mount {source} -> {target}")
        elif kind == "volume" and source in allowed:
            mounts.append(f"{source}:{target}{ro}")
        elif kind == "tmpfs" and target:
            tmpfs_targets.append(str(target))
    lines += ["    volumes: !override",
              *[f"      - {yaml_value(m)}" for m in mounts],
              '      - "./ca:/ca:ro"', '      - "./home:/root"']
    if tmpfs_targets:
        all_tmpfs = list(dict.fromkeys([*(cfg.get("tmpfs") or []), *tmpfs_targets]))
        lines.append("    tmpfs: !override [" + ", ".join(yaml_value(t) for t in all_tmpfs) + "]")
    if env:
        lines.append("    environment:")
        lines += [f"      {k}: {yaml_value(v)}" for k, v in env.items()]
    lines += [f"    mem_limit: {mem}", f"    pids_limit: {PIDS_LIMIT}",
              f"    networks: !override [{JAIL}]"]
    return lines


def override(doc: dict, project: str, jail_network: str, mem: str, env: dict[str, str],
             roots: list[Path] | None = None, strip_host_mounts: bool = False,
             dind: bool = False, stripped: list[str] | None = None) -> str:
    """The compose override layered after the target's resolved config: the sandbox's jail
    network (internal: no route out but the proxy), and per service the neutralized fields,
    the limits, the sandbox's mounts and environment. The target's volumes are renamed
    project-scoped, so `down -v` removes them and never the user's."""
    allowed_volumes, _ = plain_volumes(doc)
    lines = ["# Written by jq-vet (compose_sanitize.py): the target's compose file, put back in the jail.",
             "services:"]
    for svc, cfg in services(doc).items():
        lines += override_lines(svc, cfg, mem, jail_network, env, allowed_volumes=allowed_volumes,
                                roots=roots, strip_host_mounts=strip_host_mounts, dind=dind, stripped=stripped)
    lines += ["networks:", f"  {JAIL}:", "    external: true", f"    name: {jail_network}"]
    names = list(doc.get("volumes") or {})
    if names:
        lines.append("volumes:")
        lines += [f"  {name}:\n    name: {project}_{name}" for name in names]
    return "\n".join(lines) + "\n"


def first_port(value) -> int | None:
    """The first port of a compose port value: "8000", "8000/tcp" or a range "8000-8010"."""
    m = re.match(r"\d+", str(value))
    return int(m.group()) if m else None


def port(cfg: dict) -> int | None:
    """The port a service listens on inside the jail: its first `expose`, else the container
    side of its first published port (the publish is dropped; the port the image serves is
    still where it answers)."""
    for value in cfg.get("expose") or []:
        if (p := first_port(value)):
            return p
    for published in cfg.get("ports") or []:
        if (p := first_port(published.get("target"))):
            return p
    return None


def pick_port(doc: dict, service: str | None = None) -> tuple[str, int] | None:
    """The service and port the scanner starts from: `service`'s port if named, else the first
    service in file order whose port is not a known DB/queue port, falling back to any port."""
    svcs = services(doc)
    if service is not None:
        if service not in svcs:
            raise ComposeError(
                f"service {service!r} is not in the compose file (services: {', '.join(sorted(svcs)) or 'none'})"
            )
        p = port(svcs[service])
        return (service, p) if p else None
    fallback = None
    for svc, cfg in svcs.items():
        if (p := port(cfg)):
            if p not in NON_HTTP_PORTS:
                return svc, p
            if fallback is None:
                fallback = (svc, p)
    return fallback


# --- cli --------------------------------------------------------------------


def sanitize(source: Path, compose_file: Path, box: Path, project: str, jail_network: str, mem: str,
             env: dict[str, str] | None = None, container_env: dict[str, str] | None = None,
             profiles: list[str] | None = None, extra_env: dict[str, str] | None = None,
             service: str | None = None, strip_host_mounts: bool = False, dind: bool = False) -> dict:
    """Resolve, check, write and re-check the override. Returns {target_file, override_file,
    service, port, services, profiles, synthesized_vars, neutralized} or raises ComposeError
    naming what is refused. The override is resolved again with the target's config and refused
    if a denied field survived it: the merge is docker's, so only docker can say the jail won.
    `env` is the host environment (scrubbed before use); `container_env` is what the target's
    services get (the sandbox's proxy, CA and canaries)."""
    env = dict(os.environ if env is None else env)
    home = temp_home()
    try:
        raw_text = compose_file.read_text(encoding="utf-8")
        base_scrubbed = scrubbed_env(env)
        synthesized, synth_dirs = synthesize_required_vars(
            raw_text, {**base_scrubbed, **(extra_env or {})}, box.resolve() / "target-data"
        )
        for d in synth_dirs:
            Path(d).mkdir(parents=True, exist_ok=True)
        scrubbed = {**base_scrubbed, **synthesized, **(extra_env or {}), "HOME": str(home), "COMPOSE_FILE": "",
                    "COMPOSE_PROJECT_NAME": project, "DOCKER_HOST": env.get("DOCKER_HOST", ""),
                    "PATH": env.get("PATH", "/usr/bin:/bin")}
        if problems := read_problems(compose_file, source.resolve(), scrubbed):
            raise ComposeError("the target's compose file is refused: " + "; ".join(problems))
        raw_doc = yaml.load(raw_text, Loader=Tolerant)  # noqa: S506 - Tolerant is SafeLoader
        if profiles is None:
            used_profiles: list[str] = []
            doc = compose_config([compose_file], scrubbed, project)
            raw_profiles = compose_profiles(raw_doc)
            if raw_profiles:
                picked0 = pick_port(doc)
                no_http = picked0 is None or picked0[1] in NON_HTTP_PORTS
                omits_profiled = any(
                    svc_name not in services(doc)
                    for svc_name, cfg in ((raw_doc or {}).get("services") or {}).items()
                    if isinstance(cfg, dict) and cfg.get("profiles")
                )
                if no_http or omits_profiled:
                    used_profiles = raw_profiles
                    doc = compose_config([compose_file], scrubbed, project, profiles=used_profiles)
        else:
            used_profiles = list(profiles)
            doc = compose_config([compose_file], scrubbed, project, profiles=used_profiles)
        roots = [source.resolve(), box.resolve()]
        if problems := host_problems(doc, roots, strip_host_mounts=strip_host_mounts, dind=dind):
            raise ComposeError("the target's compose file is refused: " + "; ".join(problems))
        effective_env = dict(container_env or {})
        if dind:
            effective_env["DOCKER_HOST"] = "tcp://dind:2375"
        (box / TARGET_FILE).write_text(
            "# The target's compose file as docker compose resolved it, with a scrubbed environment.\n"
            + json.dumps(doc, indent=2, sort_keys=True) + "\n")
        stripped_notes: list[str] = []
        (box / OVERRIDE_FILE).write_text(
            override(doc, project, jail_network, mem, effective_env,
                     roots=roots, strip_host_mounts=strip_host_mounts, dind=dind, stripped=stripped_notes)
        )
        merged = compose_config([box / TARGET_FILE, box / OVERRIDE_FILE], scrubbed, project, profiles=used_profiles)
        if survived := check(merged, roots, set(services(doc))):
            raise ComposeError("the override did not neutralize: " + "; ".join(survived))
        picked = pick_port(doc, service=service)
        notes = neutralized(doc) + stripped_notes
        if synthesized:
            notes.append("env: synthesized required variables: " + ", ".join(sorted(synthesized)))
        return {"target_file": str(box / TARGET_FILE), "override_file": str(box / OVERRIDE_FILE),
                "service": picked[0] if picked else service, "port": picked[1] if picked else None,
                "services": sorted(services(doc)), "profiles": used_profiles,
                "synthesized_vars": sorted(synthesized), "neutralized": notes}
    finally:
        shutil.rmtree(home, ignore_errors=True)


def parse_env_pairs(pairs: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for pair in pairs:
        if "=" not in pair:
            raise ComposeError(f"--env expects KEY=VAL, got {pair!r}")
        key, val = pair.split("=", 1)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise ComposeError(f"--env key {key!r} is not a valid variable name")
        out[key] = val
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="compose_sanitize.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sanitize", help="resolve, check and write the jail override (runs docker compose config)")
    s.add_argument("--source", type=Path, required=True, help="the target's clone")
    s.add_argument("--compose", type=Path, required=True, help="the compose file in it")
    s.add_argument("--box", type=Path, required=True, help="the sandbox folder to write into")
    s.add_argument("--project", required=True, help=f"the compose project ({PROJECT_PREFIX}<n>)")
    s.add_argument("--jail", required=True, help="the sandbox's jail network (docker network name)")
    s.add_argument("--mem", default="2g")
    s.add_argument("--profile", action="append", default=[], metavar="NAME", help="compose profile to enable")
    s.add_argument("--env", action="append", default=[], metavar="KEY=VAL", help="explicit environment variable")
    s.add_argument("--service", metavar="NAME", help="target service to scan")
    s.add_argument("--strip-host-mounts", action="store_true", help="strip outside-clone bind mounts")
    s.add_argument("--dind", action="store_true", help="replace docker.sock with jailed dind sidecar")
    args = ap.parse_args(argv)
    try:
        if not args.project.startswith(PROJECT_PREFIX):
            raise ComposeError(f"the project must start with {PROJECT_PREFIX} (never the user's own stack)")
        extra_env = parse_env_pairs(args.env)
        print(json.dumps(sanitize(
            args.source.expanduser(), args.compose.expanduser(), args.box.expanduser(),
            args.project, args.jail, args.mem,
            profiles=args.profile or None, extra_env=extra_env or None, service=args.service,
            strip_host_mounts=args.strip_host_mounts, dind=args.dind,
        ), indent=2))
    except ComposeError as e:
        print(f"compose_sanitize: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
