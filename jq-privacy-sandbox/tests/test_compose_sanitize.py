"""compose_sanitize: the deny list, the override and the interpolation, without Docker.

The resolved configs are captures of `docker compose config` (fixtures/compose/capture.sh),
so the tests see exactly what compose produces without running it."""

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import compose_sanitize as c  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "compose"


def captured(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def svc(**cfg) -> dict:
    """One resolved service with the fields given."""
    return {"image": "app:1", **cfg}


def doc(*services, **top) -> dict:
    return {"services": {name: cfg for name, cfg in services}, **top}


# --- interpolation ----------------------------------------------------------


@pytest.mark.parametrize("key, value, want", [
    ("HOME", "/Users/someone", "/scrubbed"),           # a path stays a path, never the real one
    ("PWD", "/tmp", "/scrubbed"),
    ("AWS_SECRET_ACCESS_KEY", "abc123", "scrubbed"),   # a secret-looking name is just a placeholder
    ("GITHUB_TOKEN", "ghp_x", "scrubbed"),
    ("TERM", "xterm-256color", "scrubbed-term"),
], ids=["home", "pwd", "aws", "token", "term"])
def test_a_host_variable_is_scrubbed_never_passed_through(key, value, want):
    assert c.scrub(key, value) == want


def test_scrubbing_keeps_every_variable_defined():
    """Compose errors on an undefined ${X:?}; a scrubbed env must define every host variable."""
    env = c.scrubbed_env({"HOME": "/Users/someone", "AWS_SECRET_ACCESS_KEY": "x"})
    assert env == {"HOME": "/scrubbed", "AWS_SECRET_ACCESS_KEY": "scrubbed"}


@pytest.mark.parametrize("text, want", [
    ("$HOME", "/h"),
    ("${HOME}", "/h"),
    ("${MISSING}", ""),
    ("${MISSING:-fallback}", "fallback"),
    ("${HOME:-fallback}", "/h"),
    ("${MISSING-fallback}", "fallback"),
    ("${MISSING:+alt}", ""),
    ("${HOME:+alt}", "alt"),
    ("$$HOME", "$HOME"),
    ("${HOME}/x", "/h/x"),
], ids=["short", "braced", "unset", "default", "set-default", "default-no-colon", "alt", "set-alt", "dollar", "path"])
def test_compose_interpolation_is_applied_to_the_paths_compose_would_read(text, want):
    assert c.interpolate(text, {"HOME": "/h"}) == want


def test_a_required_variable_that_is_unset_is_an_error_like_compose():
    assert c.interpolate("${X:?needed}", {"X": "v"}) == "v"
    with pytest.raises(c.ComposeError, match="needed"):
        c.interpolate("${X:?needed}", {})


# --- paths ------------------------------------------------------------------


def test_a_path_is_inside_a_root_only_below_it(tmp_path):
    root = tmp_path / "clone"
    (root / "sub").mkdir(parents=True)
    sibling = tmp_path / "clone-evil"
    sibling.mkdir()
    assert c.inside(str(root / "sub" / "x"), [root])
    assert c.inside(str(root), [root])
    assert not c.inside(str(sibling / "x"), [root])  # a name that only starts the same is not inside
    assert not c.inside("/etc", [root])


def test_a_dot_dot_path_cannot_escape_the_clone(tmp_path):
    root = tmp_path / "clone"
    root.mkdir()
    assert not c.inside(str(root / ".." / "elsewhere"), [root])


# --- reading the target's file before compose --------------------------------


def write(tmp_path: Path, rel: str, text: str) -> Path:
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_an_extends_file_outside_the_clone_is_refused_before_compose_reads_it(tmp_path):
    clone = tmp_path / "clone"
    compose = write(clone, "compose.yaml", "services:\n  a:\n    extends:\n      file: /etc/other.yaml\n      service: b\n")
    problems = c.read_problems(compose, clone, {"HOME": "/h"})
    assert problems == ["extends/include reads '/etc/other.yaml' outside the clone"]


def test_an_include_outside_the_clone_is_refused(tmp_path):
    clone = tmp_path / "clone"
    compose = write(clone, "compose.yaml", "include: [/srv/other/compose.yaml]\nservices:\n  a:\n    image: x\n")
    assert c.read_problems(compose, clone, {}) == ["extends/include reads '/srv/other/compose.yaml' outside the clone"]


def test_extends_interpolated_with_home_cannot_reach_the_real_home(tmp_path):
    """${HOME} is scrubbed first, so the path checked is the one compose would read."""
    clone = tmp_path / "clone"
    compose = write(clone, "compose.yaml", "services:\n  a:\n    extends: {file: '${HOME}/x.yaml', service: b}\n")
    assert c.read_problems(compose, clone, {"HOME": "/scrubbed"}) == \
        ["extends/include reads '${HOME}/x.yaml' outside the clone"]


def test_extends_inside_the_clone_is_allowed(tmp_path):
    clone = tmp_path / "clone"
    write(clone, "base.yaml", "services:\n  b:\n    image: x\n")
    compose = write(clone, "compose.yaml", "services:\n  a:\n    extends: {file: ./base.yaml, service: b}\n")
    assert c.read_problems(compose, clone, {}) == []


def test_a_path_that_is_not_plain_is_refused_rather_than_guessed(tmp_path):
    clone = tmp_path / "clone"
    compose = write(clone, "compose.yaml", "include: ['~/other.yaml']\nservices:\n  a:\n    image: x\n")
    assert c.read_problems(compose, clone, {}) == ["extends/include '~/other.yaml' is not a plain path"]


def test_the_targets_own_compose_tags_are_read_as_plain_values(tmp_path):
    clone = tmp_path / "clone"
    compose = write(clone, "compose.yaml", "services:\n  a:\n    image: x\n    ports: !reset []\n    privileged: !override true\n")
    assert c.read_problems(compose, clone, {}) == []


# --- the deny list ----------------------------------------------------------


def test_a_bind_mount_outside_the_clone_is_refused_naming_the_path(tmp_path):
    clone = tmp_path / "clone"
    d = doc(("app", svc(volumes=[{"type": "bind", "source": "/etc", "target": "/host-etc"}])))
    assert c.host_problems(d, [clone]) == ["app: volumes mounts the host path /etc at /host-etc, outside the clone"]


def test_a_bind_mount_inside_the_clone_is_allowed(tmp_path):
    clone = tmp_path / "clone"
    d = doc(("app", svc(volumes=[{"type": "bind", "source": str(clone / "data"), "target": "/data"}])))
    assert c.host_problems(d, [clone]) == []
    assert c.check(d, [clone]) == []


def test_an_external_volume_or_network_is_refused():
    d = doc(("app", svc()), networks={"outside": {"external": True, "name": "outside"}},
            volumes={"shared": {"external": True, "name": "shared"}})
    assert c.host_problems(d, [Path("/clone")]) == [
        "volumes: shared is external (shared on the host)",
        "networks: outside is external (outside on the host)",
    ]


def test_a_volume_driver_that_can_bind_a_host_path_is_refused():
    d = doc(("app", svc()), volumes={"data": {"driver_opts": {"type": "none", "device": "/", "o": "bind"}}})
    assert c.host_problems(d, [Path("/clone")]) == [
        "volumes: data sets a driver (driver_opts), which can bind a host path"]


def test_a_service_named_like_the_sandboxs_own_is_refused():
    d = doc(("proxy", svc()))
    assert c.host_problems(d, [Path("/clone")]) == ["services: proxy is a name the sandbox uses"]


def test_a_network_named_jail_is_refused_because_it_is_the_sandboxs():
    d = doc(("app", svc()), networks={"jail": {}})
    assert c.host_problems(d, [Path("/clone")]) == ["networks: jail is the sandbox's own network"]


def test_a_secret_file_outside_the_clone_is_refused():
    d = doc(("app", svc()), secrets={"k": {"file": "/home/me/.ssh/id_rsa"}})
    assert c.host_problems(d, [Path("/clone")]) == [
        "secrets.k reads the host path /home/me/.ssh/id_rsa, outside the clone"]


def test_a_service_that_only_builds_is_refused_with_the_reason():
    d = doc(("app", {"build": {"context": "."}}))
    assert c.host_problems(d, [Path("/clone")]) == [
        "app: builds an image but names none, and a build at up time would run on the daemon's network; "
        "DAST starts compose targets from the image they name"]


def test_a_compose_file_with_no_service_is_refused():
    assert c.host_problems({"services": {}}, [Path("/clone")]) == ["the compose file defines no service"]


@pytest.mark.parametrize("field, value, needle", [
    ("privileged", True, "privileged is set"),
    ("network_mode", "host", "network_mode: host"),
    ("network_mode", "service:proxy", "network_mode: service:proxy"),
    ("pid", "host", "pid: host"),
    ("ipc", "host", "ipc: host"),
    ("userns_mode", "host", "userns_mode: host"),
    ("ports", [{"target": 80, "published": "8080"}], "ports publishes 8080 on the host"),
    ("cap_add", ["SYS_ADMIN"], "cap_add: SYS_ADMIN"),
    ("security_opt", ["seccomp:unconfined"], "security_opt: seccomp:unconfined"),
    ("devices", [{"source": "/dev/kvm", "target": "/dev/kvm"}], "devices passes host devices"),
    ("volumes_from", ["proxy"], "volumes_from: proxy"),
    ("cgroup", "host", "cgroup: host"),
    ("runtime", "runsc", "runtime: runsc"),
], ids=["privileged", "network-host", "network-service", "pid", "ipc", "userns", "ports", "cap", "seccomp",
        "devices", "volumes-from", "cgroup", "runtime"])
def test_the_full_deny_list_names_the_service_and_the_field(field, value, needle):
    """check() runs on the MERGED config: any of these surviving the override is a refusal."""
    problems = c.check(doc(("app", svc(**{field: value}))), [Path("/clone")])
    assert any(p.startswith("app: ") and needle in p for p in problems), problems


def test_a_named_volume_the_target_does_not_define_is_refused():
    d = doc(("app", svc(volumes=[{"type": "volume", "source": "user-data", "target": "/data"}])))
    assert c.check(d, [Path("/clone")]) == [
        "app: volumes mounts the volume user-data at /data, which the target does not define"]


def test_a_named_volume_the_target_defines_is_allowed(tmp_path):
    d = doc(("app", svc(volumes=[{"type": "volume", "source": "cache", "target": "/data"}])), volumes={"cache": {}})
    assert c.check(d, [tmp_path]) == []


def test_a_tmpfs_mount_is_allowed():
    d = doc(("app", svc(volumes=[{"type": "tmpfs", "source": "", "target": "/tmp"}])))
    assert c.check(d, [Path("/clone")]) == []


def test_an_env_file_outside_the_clone_is_refused(tmp_path):
    d = doc(("app", svc(env_file=[{"path": "/home/me/.aws/credentials"}])))
    assert c.check(d, [tmp_path]) == [
        "app: env_file reads the host path /home/me/.aws/credentials, outside the clone"]


def test_an_env_file_inside_the_clone_is_allowed(tmp_path):
    d = doc(("app", svc(env_file=[{"path": str(tmp_path / "app.env")}])))
    assert c.check(d, [tmp_path]) == []


def test_a_label_file_outside_the_clone_is_refused(tmp_path):
    d = doc(("app", svc(label_file=["/etc/labels"])))
    assert c.check(d, [tmp_path]) == ["app: label_file reads the host path /etc/labels, outside the clone"]


def test_the_baseline_capabilities_are_allowed_and_more_is_not():
    d = doc(("app", svc(cap_add=["CHOWN", "NET_BIND_SERVICE"])))
    assert c.check(d, [Path("/clone")]) == []
    d = doc(("app", svc(cap_add=["CHOWN", "SYS_PTRACE"])))
    assert c.check(d, [Path("/clone")]) == ["app: cap_add: SYS_PTRACE"]


# --- the override -----------------------------------------------------------


def test_the_override_resets_every_dangerous_field_and_adds_the_jail():
    d = doc(("app", svc(privileged=True, network_mode="host", ports=[{"target": 80, "published": "8080"}])),
            volumes={"data": {}})
    text = c.override(d, "jqvet-1", "sandbox-1_jail", "2g", {"HOME": "/root"})
    for line in ('privileged: !reset false', 'network_mode: !reset null', 'ports: !reset []',
                 'security_opt: !override ["no-new-privileges:true"]', 'networks: !override [jail]',
                 'external: true', 'name: sandbox-1_jail', 'mem_limit: 2g', 'pids_limit: 512',
                 'cap_drop: !override [ALL]', 'dns: !override [127.0.0.1]'):
        assert line in text
    assert "  data:\n    name: jqvet-1_data" in text  # the target's volume is the project's, not the user's
    assert '      HOME: "/root"' in text


def test_the_override_keeps_only_the_clones_own_mounts_and_adds_the_sandboxs():
    d = doc(("app", svc(volumes=[{"type": "bind", "source": "/clone/data", "target": "/data"},
                                {"type": "bind", "source": "/etc/passwd", "target": "/host-passwd"},
                                {"type": "volume", "source": "cache", "target": "/cache"},
                                {"type": "volume", "source": "unknown", "target": "/unknown"},
                                {"type": "tmpfs", "source": "", "target": "/tmp"}])),
            volumes={"cache": {}})
    text = c.override(d, "jqvet-1", "jail", "2g", {}, roots=[Path("/clone")])
    assert '      - "/clone/data:/data"' in text
    assert '      - "cache:/cache"' in text
    assert "  cache:\n    name: jqvet-1_cache" in text
    assert "/host-passwd" not in text
    assert "/unknown" not in text
    assert '":/tmp"' not in text
    assert 'tmpfs: !override ["/tmp"]' in text
    assert '      - "./ca:/ca:ro"' in text and '      - "./home:/root"' in text


def test_the_override_gives_back_the_requested_capabilities_that_are_allowed():
    text = c.override(doc(("app", svc(cap_add=["NET_BIND_SERVICE", "SYS_ADMIN"]))), "jqvet-1", "jail", "2g", {})
    assert "cap_add: !override [CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID, NET_BIND_SERVICE]" in text


def test_the_override_writes_no_empty_environment():
    assert "environment:" not in c.override(doc(("app", svc())), "jqvet-1", "jail", "2g", {})


def test_what_the_override_drops_is_recorded_for_the_report():
    d = doc(("app", svc(privileged=True, network_mode="host", cap_add=["SYS_ADMIN"])))
    assert c.neutralized(d) == ["app: privileged: True", "app: network_mode: host", "app: cap_add: SYS_ADMIN"]


def test_the_override_leaves_a_benign_stack_alone_but_for_the_jail():
    text = c.override(captured("benign.resolved.json"), "jqvet-1", "jail", "2g", {})
    assert "privileged: !reset false" in text  # the dangerous set is always written
    assert "ports: !reset []" in text
    assert "  cache:\n    name: jqvet-1_cache" in text


# --- the seed port ------------------------------------------------------------


def test_the_seed_port_prefers_expose_then_the_published_container_port():
    assert c.port({"expose": ["8000"]}) == 8000
    assert c.port({"ports": [{"target": 3000, "published": "8080"}]}) == 3000
    assert c.port({"expose": ["9000/tcp"]}) == 9000
    assert c.port({"expose": ["7000-7010"]}) == 7000  # a range: its first port
    assert c.port({}) is None


def test_the_seed_service_is_the_first_one_that_has_a_port():
    assert c.pick_port(captured("benign.resolved.json")) == ("app", 8000)
    assert c.pick_port(doc(("db", svc()), ("web", svc(ports=[{"target": 80}])))) == ("web", 80)
    assert c.pick_port(doc(("db", svc()))) is None


# --- the captured configs -----------------------------------------------------


def test_the_captured_hostile_config_is_resolved_with_the_home_scrubbed():
    """${HOME} in the target's file must never resolve to the real home: the capture is the
    proof for the resolved config, scrub() the proof for the interpolation itself."""
    resolved = captured("hostile.resolved.json")
    assert resolved["services"]["app"]["environment"]["FROM_HOME"] == "/scrubbed"
    assert resolved["services"]["app"]["environment"]["FROM_HOME"] != str(Path.home())


def test_the_captured_hostile_config_keeps_every_escape_before_the_override():
    app = captured("hostile.resolved.json")["services"]["app"]
    assert app["privileged"] is True and app["network_mode"] == "host"
    assert app["ports"] and app["cap_add"] == ["SYS_ADMIN", "NET_BIND_SERVICE"] and app["devices"]


def test_the_captured_hostile_config_is_not_refused_for_host_names_alone():
    """Privileged, host network and ports are neutralized, not refused: the target still runs."""
    assert c.host_problems(captured("hostile.resolved.json"), [FIXTURES]) == []


def test_the_captured_merged_config_survives_the_whole_deny_list():
    """The override, merged by docker itself, leaves nothing the deny list names."""
    merged = captured("hostile.merged.json")
    assert c.check(merged, [Path("/box")], set(merged["services"])) == []
    app = merged["services"]["app"]
    assert app.get("privileged") is None and app.get("network_mode") is None and app.get("ports") is None
    assert set(app["cap_add"]) <= set(c.ALLOWED_CAPS)
    assert app["networks"] == {"jail": None} and merged["networks"]["jail"]["external"] is True


def test_a_field_that_survived_the_override_is_caught_by_the_second_check():
    merged = captured("hostile.merged.json")
    merged["services"]["app"]["privileged"] = True
    assert c.check(merged, [Path("/box")], set(merged["services"])) == ["app: privileged is set"]


def test_compose_profiles_returns_sorted_unique_profiles():
    raw = {
        "services": {
            "db": {"image": "mysql:8"},
            "api": {"image": "api:1", "profiles": ["platform", "dev"]},
            "worker": {"image": "worker:1", "profiles": ["platform", "worker"]},
        }
    }
    assert c.compose_profiles(raw) == ["dev", "platform", "worker"]
    assert c.compose_profiles({"services": {"app": {"image": "app:1"}}}) == []


def test_synthesize_required_vars_builds_paths_secrets_and_placeholders(tmp_path):
    raw_text = """
    services:
      app:
        environment:
          DB_PASS: ${LOOPFORGE_DB_PASSWORD:?missing db password}
          SESSION: ${AGENTFLOW_SESSION_SECRET?missing secret}
          API_KEY: ${API_KEY:?needed}
          MODE: ${APP_MODE:?missing mode}
          OPT: ${OPTIONAL_VAR:-fallback}
          SET_VAR: ${ALREADY_SET:?needed}
        volumes:
          - ${LOOPFORGE_DATA_DIR:?missing data dir}:${LOOPFORGE_DATA_DIR}
    """
    data_dir = tmp_path / "target-data"
    env = {"ALREADY_SET": "present"}
    synth, dirs = c.synthesize_required_vars(raw_text, env, data_dir)
    assert set(synth) == {"LOOPFORGE_DB_PASSWORD", "AGENTFLOW_SESSION_SECRET", "API_KEY", "APP_MODE", "LOOPFORGE_DATA_DIR"}
    assert synth["LOOPFORGE_DATA_DIR"] == str(data_dir / "loopforge_data_dir")
    assert dirs == [str(data_dir / "loopforge_data_dir")]
    assert synth["LOOPFORGE_DB_PASSWORD"].startswith("jqvet-fake-")
    assert synth["AGENTFLOW_SESSION_SECRET"].startswith("jqvet-fake-")
    assert synth["API_KEY"].startswith("jqvet-fake-")
    assert synth["APP_MODE"] == "jqvet-placeholder"
    assert "ALREADY_SET" not in synth and "OPTIONAL_VAR" not in synth


def test_pick_port_skips_db_ports_and_honors_service_override():
    d = doc(
        ("mysql", svc(ports=[{"target": 3306, "published": "3306"}])),
        ("redis", svc(expose=["6379"])),
        ("platform", svc(ports=[{"target": 8080, "published": "8080"}])),
        ("worker", svc()),
    )
    assert c.pick_port(d) == ("platform", 8080)
    assert c.pick_port(doc(("mysql", svc(ports=[{"target": 3306}])))) == ("mysql", 3306)
    assert c.pick_port(d, service="mysql") == ("mysql", 3306)
    assert c.pick_port(d, service="worker") is None
    with pytest.raises(c.ComposeError, match="missing"):
        c.pick_port(d, service="missing")


def test_strip_host_mounts_still_refuses_external_drivers_secrets_build_and_reserved(tmp_path):
    clone = tmp_path / "clone"
    d = doc(
        ("proxy", svc(volumes=[{"type": "bind", "source": "/etc", "target": "/host-etc"}])),
        ("builder", {"build": {"context": "."}}),
        networks={"jail": {}, "ext": {"external": True}},
        volumes={"extv": {"external": True}, "drv": {"driver": "local"}},
        secrets={"s": {"file": "/etc/secret"}},
    )
    problems = c.host_problems(d, [clone], strip_host_mounts=True)
    joined = "\n".join(problems)
    assert "/host-etc" not in joined
    assert "volumes: extv is external" in joined
    assert "volumes: drv sets a driver" in joined
    assert "networks: ext is external" in joined
    assert "networks: jail is the sandbox's own network" in joined
    assert "services: proxy is a name the sandbox uses" in joined
    assert "secrets.s reads the host path /etc/secret" in joined
    assert "builder: builds an image but names none" in joined


LOOPFORGE_COMPOSE = """
services:
  mysql:
    image: mysql:8.0
    ports:
      - "3306:3306"
    environment:
      MYSQL_ROOT_PASSWORD: ${LOOPFORGE_DB_PASSWORD:?db password required}
    volumes:
      - mysql-data:/var/lib/mysql
  artifact-migration:
    image: loopforge/migrate:1
    profiles: [platform]
  platform:
    image: loopforge/platform:1
    profiles: [platform]
    ports:
      - "8080:8080"
    environment:
      DB_PASS: ${LOOPFORGE_DB_PASSWORD:?db password required}
      SESSION_SECRET: ${AGENTFLOW_SESSION_SECRET:?session secret required}
      DATA_DIR: ${LOOPFORGE_DATA_DIR:?data dir required}
    volumes:
      - ${LOOPFORGE_DATA_DIR}:${LOOPFORGE_DATA_DIR}
      - /var/run/docker.sock:/var/run/docker.sock
      - platform-data:/app/data
volumes:
  mysql-data: {}
  platform-data: {}
"""


def fake_compose_config_for(monkeypatch):
    import yaml

    def resolve_vol(spec, allowed_vols, base_dir):
        if isinstance(spec, dict):
            return spec
        parts = spec.split(":")
        src, dst = parts[0], parts[1]
        ro = len(parts) > 2 and parts[2] == "ro"
        if src in allowed_vols:
            kind = "volume"
        elif src.startswith(".") or "/" in src:
            kind = "bind"
            if not src.startswith("/"):
                src = str((base_dir / src).resolve())
        else:
            kind = "volume"
        out = {"type": kind, "source": src, "target": dst}
        if ro:
            out["read_only"] = True
        return out

    def fake(files, env, project, timeout=60, profiles=None):
        if len(files) == 1:
            raw = yaml.load(files[0].read_text(), Loader=c.Tolerant)  # noqa: S506 - Tolerant is SafeLoader
            vols = {k: {"name": f"{project}_{k}", **(v or {})} for k, v in (raw.get("volumes") or {}).items()}
            active = set(profiles or ())
            svcs = {}
            for name, cfg in (raw.get("services") or {}).items():
                svc_profs = cfg.get("profiles") or []
                if svc_profs and not (active & set(svc_profs)):
                    continue
                interp_env = {k: c.interpolate(str(v), env) for k, v in (cfg.get("environment") or {}).items()}
                ports = []
                for p in cfg.get("ports") or []:
                    pub, tgt = str(p).split(":")
                    ports.append({"published": pub, "target": int(tgt)})
                resolved_vols = [resolve_vol(c.interpolate(v, env), vols, files[0].parent)
                                 for v in cfg.get("volumes") or []]
                entry = {"image": cfg["image"], "environment": interp_env}
                if ports:
                    entry["ports"] = ports
                if resolved_vols:
                    entry["volumes"] = resolved_vols
                if svc_profs:
                    entry["profiles"] = svc_profs
                svcs[name] = entry
            return {"name": project, "services": svcs, "volumes": vols}
        target_doc = yaml.safe_load(files[0].read_text())
        over_doc = yaml.load(files[1].read_text(), Loader=c.Tolerant)  # noqa: S506 - Tolerant is SafeLoader
        allowed_vols = set(target_doc.get("volumes") or {})
        merged_svcs = {}
        for name, cfg in (target_doc.get("services") or {}).items():
            ov = (over_doc.get("services") or {}).get(name, {})
            m = dict(cfg)
            for k in ("network_mode", "privileged", "ports", "devices", "deploy"):
                if k in ov:
                    m.pop(k, None)
            if "security_opt" in ov:
                m["security_opt"] = ov["security_opt"]
            if "cap_add" in ov:
                m["cap_add"] = ov["cap_add"]
            if "volumes" in ov:
                m["volumes"] = [resolve_vol(v, allowed_vols, files[1].parent) for v in ov["volumes"]]
            if "environment" in ov:
                m["environment"] = {**m.get("environment", {}), **ov["environment"]}
            if "networks" in ov:
                m["networks"] = {n: None for n in ov["networks"]}
            merged_svcs[name] = m
        return {"name": project, "services": merged_svcs, "volumes": target_doc.get("volumes") or {}}

    monkeypatch.setattr(c, "compose_config", fake)


def test_loopforge_compose_refuses_docker_sock_by_default(tmp_path, monkeypatch):
    fake_compose_config_for(monkeypatch)
    clone, box = tmp_path / "clone", tmp_path / "box"
    clone.mkdir()
    box.mkdir()
    cf = write(clone, "compose.yaml", LOOPFORGE_COMPOSE)
    with pytest.raises(c.ComposeError, match="/var/run/docker.sock"):
        c.sanitize(clone, cf, box, "jqvet-1", "sandbox_jail", "2g", env={})


def test_loopforge_compose_sanitizes_with_strip_profiles_and_synthesized_env(tmp_path, monkeypatch):
    fake_compose_config_for(monkeypatch)
    clone, box = tmp_path / "clone", tmp_path / "box"
    clone.mkdir()
    box.mkdir()
    cf = write(clone, "compose.yaml", LOOPFORGE_COMPOSE)
    res = c.sanitize(clone, cf, box, "jqvet-1", "sandbox_jail", "2g", env={}, strip_host_mounts=True)
    assert res["profiles"] == ["platform"]
    assert (res["service"], res["port"]) == ("platform", 8080)
    assert res["services"] == ["artifact-migration", "mysql", "platform"]
    assert res["synthesized_vars"] == ["AGENTFLOW_SESSION_SECRET", "LOOPFORGE_DATA_DIR", "LOOPFORGE_DB_PASSWORD"]
    data_dir = box.resolve() / "target-data" / "loopforge_data_dir"
    assert data_dir.is_dir()
    joined_notes = "\n".join(res["neutralized"])
    assert "jqvet-fake-" not in joined_notes
    assert "platform: volumes stripped outside-clone mount /var/run/docker.sock -> /var/run/docker.sock" in res["neutralized"]
    assert any("synthesized required variables:" in n for n in res["neutralized"])
    override_text = (box / c.OVERRIDE_FILE).read_text()
    assert '      - "mysql-data:/var/lib/mysql"' in override_text
    assert '      - "platform-data:/app/data"' in override_text
    assert f'      - "{data_dir}:{data_dir}"' in override_text
    assert "/var/run/docker.sock" not in override_text
    assert "  mysql-data:\n    name: jqvet-1_mysql-data" in override_text
    assert "  platform-data:\n    name: jqvet-1_platform-data" in override_text


def test_loopforge_compose_with_dind_strips_docker_sock_and_injects_docker_host(tmp_path, monkeypatch):
    fake_compose_config_for(monkeypatch)
    clone, box = tmp_path / "clone", tmp_path / "box"
    clone.mkdir()
    box.mkdir()
    cf = write(clone, "compose.yaml", LOOPFORGE_COMPOSE)
    res = c.sanitize(clone, cf, box, "jqvet-1", "sandbox_jail", "2g", env={}, dind=True)
    assert "platform: volumes replaced docker.sock with jailed dind sidecar" in res["neutralized"]
    override_text = (box / c.OVERRIDE_FILE).read_text()
    assert 'DOCKER_HOST: "tcp://dind:2375"' in override_text
    assert "/var/run/docker.sock" not in override_text
    assert 'NO_PROXY: "localhost,127.0.0.1,::1,artifact-migration,mysql,platform,dind"' in override_text
    assert 'no_proxy: "localhost,127.0.0.1,::1,artifact-migration,mysql,platform,dind"' in override_text


def test_sanitize_explicit_extra_env_skips_synthesis_and_passes_through(tmp_path, monkeypatch):
    fake_compose_config_for(monkeypatch)
    clone, box = tmp_path / "clone", tmp_path / "box"
    clone.mkdir()
    box.mkdir()
    cf = write(clone, "compose.yaml", LOOPFORGE_COMPOSE)
    res = c.sanitize(
        clone, cf, box, "jqvet-1", "sandbox_jail", "2g", env={},
        extra_env={"LOOPFORGE_DB_PASSWORD": "explicit-password"},
        strip_host_mounts=True,
    )
    import yaml
    assert "LOOPFORGE_DB_PASSWORD" not in res["synthesized_vars"]
    target_doc = yaml.safe_load((box / c.TARGET_FILE).read_text())
    assert target_doc["services"]["mysql"]["environment"]["MYSQL_ROOT_PASSWORD"] == "explicit-password"  # noqa: S105
    override_text = (box / c.OVERRIDE_FILE).read_text()
    assert 'NO_PROXY: "localhost,127.0.0.1,::1,artifact-migration,mysql,platform"' in override_text
    assert 'no_proxy: "localhost,127.0.0.1,::1,artifact-migration,mysql,platform"' in override_text
