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
                                {"type": "volume", "source": "cache", "target": "/cache"}])),
            volumes={"cache": {}})
    text = c.override(d, "jqvet-1", "jail", "2g", {})
    assert '      - "/clone/data:/data"' in text
    assert "/cache" not in text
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
