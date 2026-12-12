import base64
import json
import re
import shlex
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "assets"))
import addon  # noqa: E402
import mcp_drive  # noqa: E402
import sandbox  # noqa: E402


@pytest.fixture(autouse=True)
def config_root(tmp_path, monkeypatch):
    monkeypatch.delenv("TOOLS_CONFIG", raising=False)
    monkeypatch.setenv("JQ_TOOLS_CONFIG", str(tmp_path / "jq-tools"))
    monkeypatch.delenv("PRIVACY_AUDIT_PROFILE", raising=False)


# --- addon ------------------------------------------------------------------

CANARY = "cnry0123456789abcdef0123"


@pytest.mark.parametrize(
    "body",
    [
        f"key={CANARY}",
        json.dumps({"b64": base64.b64encode(f"notes: {CANARY} end".encode()).decode()}),
        json.dumps({"b64": base64.b64encode(f"x{CANARY}".encode()).decode()}),
        json.dumps({"b64": base64.b64encode(f"xy{CANARY}".encode()).decode()}),
        base64.urlsafe_b64encode(f"..{CANARY}..".encode()).decode(),
        CANARY.encode().hex(),
        "q=" + "%63%6e%72%79" + CANARY[4:],
    ],
)
def test_canary_found_in_any_encoding(body):
    assert addon.canary_hits({"file:x": CANARY}, {"body": body}) == [{"canary": "file:x", "where": "body"}]


def test_no_canary_no_hit():
    assert addon.canary_hits({"file:x": CANARY}, {"url": "https://a.io/x", "body": b"hello"}) == []


def test_host_allowed_covers_subdomains_only():
    assert addon.host_allowed("files.pythonhosted.org", ["pythonhosted.org"])
    assert not addon.host_allowed("evilpythonhosted.org", ["pythonhosted.org"])


def test_request_allowed_permits_go_proxy_gcs_redirects_only_for_safe_gets():
    go_allow = ["proxy.golang.org"]
    assert addon.request_allowed("storage.googleapis.com", "/proxy-golang-org-prod/abc.zip?Expires=1", go_allow, "GET")
    assert addon.request_allowed("storage.googleapis.com.", "/proxy-golang-org-prod/abc.zip", go_allow, "HEAD")
    assert addon.request_allowed("registry.npmjs.org", "/anything", ["registry.npmjs.org"], "POST")
    assert not addon.request_allowed("storage.googleapis.com", "/proxy-golang-org-prod/abc.zip", go_allow, "POST")
    assert not addon.request_allowed("storage.googleapis.com", "/proxy-golang-org-prod/abc.zip", go_allow, "PUT")
    assert not addon.request_allowed("storage.googleapis.com", "/other-bucket/x", go_allow, "GET")
    assert not addon.request_allowed("storage.googleapis.com", "/proxy-golang-org-prod/../other", go_allow, "GET")
    assert not addon.request_allowed("storage.googleapis.com", "/proxy-golang-org-prod/%2e%2e/other", go_allow, "GET")
    assert not addon.request_allowed("storage.googleapis.com", "/proxy-golang-org-prod/abc.zip", [], "GET")
    assert not addon.request_allowed("storage.googleapis.com", "/proxy-golang-org-prod/abc.zip", ["registry.npmjs.org"], "GET")


def test_a_relayed_host_is_one_the_allow_list_names_and_nothing_else():
    allow = ["registry.npmjs.org", "pypi.org"]
    assert addon.relay_host("registry.npmjs.org", allow) and addon.relay_host("PyPI.org.", allow)
    assert not addon.relay_host("example.com", allow) and not addon.relay_host("", allow)
    assert not addon.relay_host("evilpypi.org", allow)


def test_the_relay_is_off_unless_the_build_proxy_asks_for_it(monkeypatch):
    monkeypatch.delenv("SANDBOX_TLS_RELAY", raising=False)
    assert addon.Sandbox().relay is False
    monkeypatch.setenv("SANDBOX_TLS_RELAY", "1")
    assert addon.Sandbox().relay is True


# --- pcap -------------------------------------------------------------------


def sll2(proto: int, payload: bytes) -> bytes:
    return struct.pack(">H", proto) + b"\0" * 18 + payload


def ipv4(proto: int, dst: str, seg: bytes) -> bytes:
    return bytes([0x45, 0]) + b"\0" * 7 + bytes([proto]) + b"\0" * 6 + bytes(map(int, dst.split("."))) + seg


def dns_query(name: str) -> bytes:
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0\0\x01\0\x01"
    return b"\x12\x34\x01\x00\x00\x01" + b"\0" * 6 + q


def write_pcap(path: Path, packets: list[bytes]):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 512, 276)
    for p in packets:
        out += struct.pack("<IIII", 0, 0, len(p), len(p)) + p
    path.write_bytes(out)


def test_read_pcap_finds_dns_syn_udp_and_arp(tmp_path):
    udp_dns = struct.pack(">HHHH", 40000, 33621, 0, 0) + dns_query("evil.example.xyz")
    syn = struct.pack(">HH", 40001, 443) + b"\0" * 9 + bytes([0x02]) + b"\0" * 6
    syn_to_proxy = struct.pack(">HH", 40002, 8080) + b"\0" * 9 + bytes([0x02]) + b"\0" * 6
    udp = struct.pack(">HHHH", 40003, 5353, 0, 0) + b"hello"
    arp = b"\0\x01\x08\x00\x06\x04\x00\x01" + b"\0" * 16 + bytes([1, 1, 1, 1])
    arp_inside = b"\0\x01\x08\x00\x06\x04\x00\x01" + b"\0" * 16 + bytes([192, 168, 107, 2])
    path = tmp_path / "capture.pcap"
    write_pcap(path, [
        sll2(0x0800, ipv4(17, "127.0.0.11", udp_dns)),
        sll2(0x0800, ipv4(6, "93.184.216.34", syn)),
        sll2(0x0800, ipv4(6, "172.18.0.2", syn_to_proxy)),
        sll2(0x0800, ipv4(17, "9.9.9.9", udp)),
        sll2(0x0806, arp),
        sll2(0x0806, arp_inside),
    ])
    assert sandbox.read_pcap(path) == [
        ("dns", "evil.example.xyz"), ("syn", "93.184.216.34:443"), ("udp", "9.9.9.9:5353"), ("arp", "1.1.1.1"),
    ]


# --- prepare and report -----------------------------------------------------


def prepare(tmp_path, *extra):
    """prepare as the command line calls it: `extra` is the flags, as strings."""
    target = tmp_path / "tool"
    target.mkdir(exist_ok=True)
    (target / "package.json").write_text("{}")
    argv = ["prepare", "--work", str(tmp_path / "work"), "--target", str(target), *extra]
    return sandbox.prepare(sandbox.cli_args(argv))


def test_prepare_plants_canaries_and_writes_compose(tmp_path):
    box = prepare(tmp_path)
    canaries = json.loads((box / "sandbox/canaries.json").read_text())
    assert canaries["file:ssh-key"] in (box / "home/.ssh/id_ed25519").read_text()
    assert canaries["env:SLACK_BOT_TOKEN"].startswith("xoxb-")
    env = (box / "sandbox/target.env").read_text()
    assert "HTTPS_PROXY=http://proxy:8080" in env and canaries["env:OPENAI_API_KEY"] in env
    assert "NO_PROXY=localhost,127.0.0.1,::1\n" in env and "no_proxy=localhost,127.0.0.1,::1\n" in env
    compose = (box / "compose.yaml").read_text()
    assert "internal: true" in compose and re.search(r"\bregistry\.npmjs\.org\b", compose)
    assert str(tmp_path / "tool") in compose
    assert json.loads((box / "settings.json").read_text())["install"] == "npm install --no-audit --no-fund"
    assert ((box / "logs").stat().st_mode & 0o777) == 0o777


def elf(machine: int) -> bytes:
    """The first 64 bytes of a 64-bit little-endian Linux executable for the given e_machine."""
    return b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HH", 2, machine) + b"\0" * 44


def prepare_binary(tmp_path, name: str, data: bytes, *extra: str) -> Path:
    binary = tmp_path / "release" / name
    binary.parent.mkdir(exist_ok=True)
    binary.write_bytes(data)
    sandbox.main(["prepare", "--work", str(tmp_path / "work"), "--binary", str(binary), "--run", f"./{name} --help", *extra])
    return tmp_path / "work" / "sandbox-1"


@pytest.mark.parametrize("machine, platform", [(0x3E, "linux/amd64"), (0xB7, "linux/arm64")])
def test_a_linux_binary_is_copied_in_and_run_on_its_own_platform_without_an_install(tmp_path, capsys, machine, platform):
    import yaml
    box = prepare_binary(tmp_path, "tool-linux", elf(machine))
    settings = json.loads((box / "settings.json").read_text())
    assert (settings["kind"], settings["install"], settings["run"]) == ("binary", "true", "./tool-linux --help")
    target = yaml.safe_load((box / "compose.yaml").read_text())["services"]["target"]
    assert target["platform"] == platform
    mounted = Path(target["volumes"][0].split(":")[0])
    copy = mounted / "tool-linux"
    assert copy.read_bytes() == elf(machine) and copy.stat().st_mode & 0o111
    assert mounted.is_relative_to(box)  # a copy: the downloaded file is never made executable or mounted


@pytest.mark.parametrize("data, needle", [
    (b"\xcf\xfa\xed\xfe" + b"\0" * 60, "not a Linux executable"),
    (b"MZ" + b"\0" * 62, "not a Linux executable"),
    (elf(0x28), "machine 40"),  # 32-bit ARM: no platform to run it on
], ids=["mach-o", "pe", "elf-arm32"])
def test_a_binary_the_linux_container_cannot_run_is_refused(tmp_path, data, needle):
    with pytest.raises(SystemExit) as e:
        prepare_binary(tmp_path, "tool", data)
    assert needle in str(e.value) and not (tmp_path / "work" / "sandbox-1").exists()


def test_a_source_target_keeps_the_hosts_platform(tmp_path):
    import yaml
    target = yaml.safe_load((prepare(tmp_path) / "compose.yaml").read_text())["services"]["target"]
    assert "platform" not in target


# --- a container image as the target -------------------------------------------


IMAGE = "shop.example/app@sha256:" + "1" * 64


def prepare_image(tmp_path, *extra):
    return sandbox.prepare(sandbox.cli_args(["prepare", "--work", str(tmp_path / "work"), "--target-image", IMAGE, *extra]))


def test_an_image_target_runs_the_images_own_entrypoint_in_the_jail(tmp_path):
    import yaml
    box = prepare_image(tmp_path, "--web", "--port", "3000")
    target = yaml.safe_load((box / "compose.yaml").read_text())["services"]["target"]
    assert target["image"] == IMAGE
    assert "build" not in target and "command" not in target and "entrypoint" not in target
    assert not any(":/target" in v for v in target["volumes"])
    settings = json.loads((box / "settings.json").read_text())
    assert (settings["kind"], settings["install"], settings["target"], settings["image"]) == ("image", "true", IMAGE, True)
    assert settings["web"]["start"] == "the image's own entrypoint"
    assert not (box / "sandbox/start.sh").exists() and not (box / "sandbox/start-target.sh").exists()


def test_an_image_target_needs_no_start_command_in_web_mode(tmp_path):
    box = prepare_image(tmp_path, "--web", "--port", "8000")
    assert json.loads((box / "settings.json").read_text())["web"]["seed_url"] == "http://target:8000/"


def test_an_image_target_refuses_a_start_command_it_would_not_run(tmp_path):
    with pytest.raises(SystemExit) as e:
        prepare_image(tmp_path, "--web", "--port", "8000", "--start", "/app/server --port 8000")
    assert "--target-image" in str(e.value) and "--start" in str(e.value)


def test_an_image_target_is_an_alternative_to_a_source_or_binary_target(tmp_path):
    with pytest.raises(SystemExit):
        sandbox.main(["prepare", "--work", str(tmp_path / "work"), "--target-image", IMAGE, "--target", str(tmp_path)])
    with pytest.raises(SystemExit):
        sandbox.main(["prepare", "--work", str(tmp_path / "work"), "--target-image", IMAGE, "--binary", str(tmp_path / "x")])


def test_an_image_target_that_ran_says_it_started_even_with_no_install_log(tmp_path):
    box = prepare_image(tmp_path, "--web", "--port", "8000")
    (box / "logs/scanner.log").write_text("== scan: x\n== exit 0\n")
    text = sandbox.format_report(sandbox.summarise(box))
    assert "The sandbox did not start" not in text


def test_the_target_memory_limit_can_be_raised_for_a_scanned_server(tmp_path):
    import yaml
    box = prepare_web(tmp_path, "--start", "true", "--port", "8000", "--mem-limit", "4g")
    assert yaml.safe_load((box / "compose.yaml").read_text())["services"]["target"]["mem_limit"] == "4g"
    default = yaml.safe_load((prepare(tmp_path) / "compose.yaml").read_text())["services"]["target"]
    assert default["mem_limit"] == "2g"


def test_binary_and_target_are_alternatives(tmp_path, capsys):
    with pytest.raises(SystemExit):
        sandbox.main(["prepare", "--work", str(tmp_path), "--target", str(tmp_path), "--binary", str(tmp_path / "x")])
    assert "not allowed with" in capsys.readouterr().err


def test_block_mode_forwards_nothing(tmp_path):
    box = prepare(tmp_path, "--mode", "block")
    assert json.loads((box / "settings.json").read_text())["allow"] == []


def test_go_module_detection_and_default_install(tmp_path):
    target = tmp_path / "go-app"
    target.mkdir()
    (target / "go.mod").write_text("module example.com/app\n\ngo 1.24\n")
    assert sandbox.detect(target) == "go"
    assert sandbox.default_install("go", None) == "go build ./..."


def test_registries_allow_list_includes_go_proxy_and_sum_db(tmp_path):
    import privacy
    policy = privacy.Policy(privacy.load_config(), "work", own=[], source="default")
    allow = sandbox.allow_list("registries", policy, [])
    assert "proxy.golang.org" in allow and "sum.golang.org" in allow


def test_prepare_go_module_sets_kind_install_and_install_script(tmp_path):
    target = tmp_path / "go-app"
    target.mkdir()
    (target / "go.mod").write_text("module example.com/app\n\ngo 1.24\n")
    box = sandbox.prepare(sandbox.cli_args(["prepare", "--work", str(tmp_path / "work"), "--target", str(target)]))
    settings = json.loads((box / "settings.json").read_text())
    assert settings["kind"] == "go"
    assert settings["install"] == "go build ./..."
    assert (box / "sandbox/install.sh").read_text().strip() == "go build ./..."


def test_dockerfile_pins_golang_image_by_digest():
    dockerfile = (ROOT / "assets" / "Dockerfile").read_text()
    assert re.search(
        r"^FROM golang:1\.26-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff\b",
        dockerfile,
        re.MULTILINE,
    )


# --- a Dockerfile as the target --------------------------------------------------


def prepare_dockerfile(tmp_path, *extra):
    target = tmp_path / "app"
    target.mkdir(exist_ok=True)
    (target / "Dockerfile").write_text("FROM busybox:1.36\nRUN echo hi\n")
    return sandbox.prepare(sandbox.cli_args(["prepare", "--work", str(tmp_path / "work"),
                                             "--dockerfile", str(target), *extra]))


def test_a_dockerfile_target_builds_in_the_jail_and_runs_the_image_it_built(tmp_path):
    import yaml
    box = prepare_dockerfile(tmp_path, "--web", "--port", "8000")
    services = yaml.safe_load((box / "compose.yaml").read_text())["services"]
    build = services["build"]
    # The build is a container of its own, on the jail, before the target.
    assert build["networks"] == ["jail"]
    assert build["depends_on"] == {"buildproxy": {"condition": "service_healthy"}}
    settings = json.loads((box / "settings.json").read_text())
    assert services["target"]["image"] == settings["built_image"]
    assert settings["built_image"].startswith("privacy-sandbox-") and settings["built_image"].endswith("-built:1")
    assert services["target"]["pull_policy"] == "never"
    assert "build" not in services["target"]["depends_on"]  # the build runs as its own phase, before the target starts
    assert "build" not in services["target"]
    script = (box / "sandbox/build.sh").read_text()
    # The legacy builder, on the jail network (the only builder that puts a RUN step on a
    # named network), with the build-phase proxy as its only way out. ADR 0013.
    assert "DOCKER_BUILDKIT=0" in script and "docker build" in script
    project = json.loads((box / "settings.json").read_text())["built_image"].removesuffix("-built:1")
    assert f"--network {project}_jail" in script  # the compose network the target will also be on
    assert "--network none" not in script and "--network default" not in script
    assert "--build-arg HTTP_PROXY=http://buildproxy:8080" in script
    assert "--build-arg https_proxy=http://buildproxy:8080" in script
    assert "http://proxy:8080" not in script
    assert f"--memory {sandbox.BUILD_MEMORY}" in script and "--resource" not in script and "timeout 120" in script
    assert settings["kind"] == "dockerfile" and settings["image"] is True
    assert settings["web"]["start"] == "the image's own entrypoint"


def test_the_build_has_its_own_proxy_that_relays_allowed_hosts_and_blocks_the_rest(tmp_path):
    import yaml
    box = prepare_dockerfile(tmp_path)
    services = yaml.safe_load((box / "compose.yaml").read_text())["services"]
    bp = services["buildproxy"]
    # Its own proxy, on the jail (the build's only neighbour) and out; the target's proxy is not it.
    assert bp["networks"]["jail"]["aliases"] == ["buildproxy"] and "out" in bp["networks"]
    assert bp["environment"]["SANDBOX_TLS_RELAY"] == "1"
    assert bp["environment"]["SANDBOX_LOG"] == "/logs/build-flows.jsonl"
    assert bp["environment"]["SANDBOX_ALLOW"] == services["proxy"]["environment"]["SANDBOX_ALLOW"]
    assert "ignore-hosts" not in " ".join(bp["command"].split())  # that would hide a tunnel from the allow list
    assert "SANDBOX_TLS_RELAY" not in services["proxy"]["environment"]  # the target's proxy keeps intercepting


def test_a_target_that_is_not_a_dockerfile_has_no_build_proxy(tmp_path):
    import yaml
    target = tmp_path / "app"
    target.mkdir()
    box = sandbox.prepare(sandbox.cli_args(["prepare", "--work", str(tmp_path / "work"), "--target-image", IMAGE]))
    assert "buildproxy" not in yaml.safe_load((box / "compose.yaml").read_text())["services"]


def test_the_build_script_says_what_a_legacy_builder_cannot_run(tmp_path):
    script = (prepare_dockerfile(tmp_path) / "sandbox/build.sh").read_text()
    assert "BuildKit" in script and "RUN --mount" in script  # the build log names the coverage gap


def test_the_build_gets_no_host_secrets_and_no_host_paths(tmp_path):
    box = prepare_dockerfile(tmp_path)
    script = (box / "sandbox/build.sh").read_text()
    # No secret, ssh forward, host network or extra build context: the context is the copy only.
    for flag in ("--secret", "--ssh", "--network host", "--network=host", "--add-host", "--build-context"):
        assert flag not in script
    assert "DOCKER_CONFIG=/build/empty" in script  # no ~/.docker/config.json (registry credentials)
    assert "$(readlink -f /target)" in script  # the context is the target we copied, not a path from the Dockerfile


def test_the_build_can_raise_its_memory_and_timeout(tmp_path):
    box = prepare_dockerfile(tmp_path, "--build-mem", "4g", "--timeout", "300")
    script = (box / "sandbox/build.sh").read_text()
    assert "--memory 4g" in script and "timeout 300" in script
    assert json.loads((box / "settings.json").read_text())["build_mem"] == "4g"


def test_a_dockerfile_target_needs_a_folder_with_a_dockerfile(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(SystemExit) as e:
        sandbox.main(["prepare", "--work", str(tmp_path / "work"), "--dockerfile", str(empty)])
    assert "Dockerfile" in str(e.value)


def test_a_dockerfile_target_is_an_alternative_to_the_other_targets(tmp_path):
    with pytest.raises(SystemExit):
        sandbox.main(["prepare", "--work", str(tmp_path / "work"), "--dockerfile", str(tmp_path),
                      "--target-image", IMAGE])
    with pytest.raises(SystemExit):
        sandbox.main(["prepare", "--work", str(tmp_path / "work"), "--dockerfile", str(tmp_path),
                      "--target", str(tmp_path)])


# --- a compose target -------------------------------------------------------


def fake_compose(monkeypatch, port=8000, service="app", services=("app", "db"), profiles=()):
    """compose_sanitize.sanitize without docker: writes the two files it would and records its
    arguments. The real one is compose_sanitize's, tested in test_compose_sanitize.py."""
    calls = []

    def sanitize(source, compose_file, box, project, jail, mem, env=None, container_env=None, **kwargs):
        calls.append({"source": source, "compose_file": compose_file, "project": project, "jail": jail,
                      "mem": mem, "container_env": container_env, **kwargs})
        (box / "compose.target.yaml").write_text("services: {}\n")
        (box / "compose.override.yaml").write_text("services: {}\n")
        return {"target_file": str(box / "compose.target.yaml"), "override_file": str(box / "compose.override.yaml"),
                "service": service, "port": port, "services": list(services),
                "profiles": list(kwargs.get("profiles") or profiles),
                "neutralized": ["app: privileged: True"]}
    monkeypatch.setattr(sandbox.compose_sanitize, "sanitize", sanitize)
    return calls


def prepare_compose(tmp_path, *extra):
    target = tmp_path / "repo"
    target.mkdir(exist_ok=True)
    (target / "compose.yaml").write_text("services:\n  app:\n    image: app:1\n")
    box = sandbox.prepare(sandbox.cli_args(["prepare", "--work", str(tmp_path / "work"),
                                           "--compose", str(target / "compose.yaml"), "--web", *extra]))
    return box


def test_a_compose_target_is_sanitized_into_the_jail_and_its_port_is_the_seed(tmp_path, monkeypatch):
    import yaml
    calls = fake_compose(monkeypatch)
    box = prepare_compose(tmp_path)
    (call,) = calls
    assert call["source"] == tmp_path / "repo" and call["compose_file"] == tmp_path / "repo" / "compose.yaml"
    assert call["project"].startswith("jqvet-") and call["jail"].endswith("_jail")
    assert call["mem"] == "2g"
    settings = json.loads((box / "settings.json").read_text())
    assert settings["kind"] == "compose"
    assert settings["web"] == {"start": "the compose services", "port": 8000, "seed_url": "http://app:8000/"}
    assert settings["compose"]["services"] == ["app", "db"]
    assert settings["compose"]["neutralized"] == ["app: privileged: True"]
    project = yaml.safe_load((box / "compose.yaml").read_text())["name"]
    assert settings["compose"]["jail"] == f"{project}_jail"  # the sandbox's own network


def test_the_sandbox_gives_the_compose_services_its_canaries_and_proxy(tmp_path, monkeypatch):
    """The override's environment is the same target.env the sandbox target gets: the canaries
    and the proxy settings, so a compose service can be watched like any target."""
    calls = fake_compose(monkeypatch)
    box = prepare_compose(tmp_path)
    env = calls[0]["container_env"]
    canaries = json.loads((box / "sandbox/canaries.json").read_text())
    assert env["SLACK_BOT_TOKEN"] == canaries["env:SLACK_BOT_TOKEN"]
    assert (env["HTTP_PROXY"], env["HOME"]) == ("http://proxy:8080", "/root")


def test_a_compose_target_needs_web_mode(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    (target / "compose.yaml").write_text("services:\n  app:\n    image: app:1\n")
    with pytest.raises(SystemExit) as e:
        sandbox.prepare(sandbox.cli_args(["prepare", "--work", str(tmp_path / "work"),
                                         "--compose", str(target / "compose.yaml")]))
    assert "--web" in str(e.value)


def test_the_compose_file_is_an_alternative_to_the_other_targets(tmp_path):
    with pytest.raises(SystemExit):
        sandbox.main(["prepare", "--work", str(tmp_path), "--compose", str(tmp_path / "c.yaml"),
                      "--target", str(tmp_path)])


def test_a_port_given_by_the_user_wins_and_the_url_gives_the_host(tmp_path, monkeypatch):
    fake_compose(monkeypatch, port=8000, service="app")
    box = prepare_compose(tmp_path, "--url", "http://web:9000/")
    assert json.loads((box / "settings.json").read_text())["web"]["seed_url"] == "http://web:9000/"


def test_a_compose_target_with_no_port_anywhere_needs_port(tmp_path, monkeypatch):
    fake_compose(monkeypatch, port=None, service=None)
    with pytest.raises(SystemExit) as e:
        prepare_compose(tmp_path)
    assert "--port" in str(e.value)


def test_a_start_command_is_refused_for_a_compose_target(tmp_path, monkeypatch):
    fake_compose(monkeypatch)
    with pytest.raises(SystemExit) as e:
        prepare_compose(tmp_path, "--start", "python app.py")
    assert "--start" in str(e.value)


def test_the_scanner_waits_for_no_target_service_of_the_sandbox(tmp_path, monkeypatch):
    """A compose target's stack is its own project: the scanner's depends_on would drag the
    unused sandbox target in, so it has none."""
    import yaml
    fake_compose(monkeypatch)
    services = yaml.safe_load((prepare_compose(tmp_path) / "compose.yaml").read_text())["services"]
    assert "depends_on" not in services["scanner"]
    plain = yaml.safe_load((prepare_web(tmp_path, "--start", "true", "--port", "8000") / "compose.yaml").read_text())
    assert plain["services"]["scanner"]["depends_on"] == {"target": {"condition": "service_started"}}


def compose_box(tmp_path, monkeypatch) -> Path:
    fake_compose(monkeypatch)
    return prepare_compose(tmp_path)


def record_docker(monkeypatch) -> list[list[str]]:
    """subprocess.run for both compose projects: each call is recorded whole, and log calls
    write the service's name to the file they are given."""
    calls = []

    def fake(cmd, cwd=None, timeout=None, stdout=None, stderr=None):
        calls.append(list(cmd))
        if "logs" in cmd and stdout is not None:
            stdout.write(f"{cmd[-1]} said something\n")
        return sandbox.subprocess.CompletedProcess(cmd, 0)
    monkeypatch.setattr(sandbox.subprocess, "run", fake)
    return calls


def subcommands(calls: list[list[str]], needle: str) -> list[str]:
    """The compose subcommand of each recorded call whose command line names `needle`."""
    out = []
    for cmd in calls:
        if needle in cmd:
            rest = cmd[cmd.index(needle) + 1:]
            out.append(next(a for a in rest if a in ("up", "down", "logs", "run")))
    return out


def test_a_compose_run_starts_the_jail_then_the_stack_scans_and_tears_both_down(tmp_path, monkeypatch):
    box = compose_box(tmp_path, monkeypatch)
    monkeypatch.setattr(sandbox, "wait_for_target", lambda probe, deadline: probe() == "200")
    monkeypatch.setattr(sandbox, "target_status", lambda b, url: "200")
    calls = record_docker(monkeypatch)
    assert sandbox.run(box) == 0
    target_file = str(box / "compose.target.yaml")
    # The sandbox's own services first (the jail network must exist), the target's stack never starts the
    # unused sandbox target, and both projects are torn down: the target's with -v.
    assert subcommands(calls, target_file) == ["up", "logs", "logs", "down"]
    target_down = next(c for c in calls if target_file in c and "down" in c)
    assert "-v" in target_down and "-p" in target_down and "jqvet-" in " ".join(target_down)
    sandbox_up = next(c for c in calls if "compose.yaml" in " ".join(c) and "up" in c and "-d" in c)
    assert "target" not in sandbox_up and "proxy" in sandbox_up and "watch" in sandbox_up
    assert (box / "logs/compose-app.log").exists() and (box / "logs/compose-db.log").exists()


def test_a_compose_run_starts_nothing_when_the_stack_does_not_start(tmp_path, monkeypatch):
    box = compose_box(tmp_path, monkeypatch)

    def fake(cmd, **kwargs):
        return sandbox.subprocess.CompletedProcess(cmd, 5 if any("compose.target.yaml" in a for a in cmd) else 0)
    monkeypatch.setattr(sandbox.subprocess, "run", fake)
    assert sandbox.run(box) == 5


def test_clean_tears_the_targets_project_down_before_the_sandbox(tmp_path, monkeypatch):
    box = compose_box(tmp_path, monkeypatch)
    calls = record_docker(monkeypatch)
    sandbox.main(["clean", str(box)])
    target_file = str(box / "compose.target.yaml")
    downs = ["target" if target_file in c else "sandbox" for c in calls if "down" in c]
    assert downs == ["target", "sandbox"]


def test_parse_env_pairs_accepts_valid_and_rejects_invalid():
    assert sandbox.parse_env_pairs(["FOO=bar", "EMPTY=", "EQ=a=b"]) == {"FOO": "bar", "EMPTY": "", "EQ": "a=b"}
    for bad in ("NOEQUALS", "1BAD=x", "=val", "A-B=1"):
        with pytest.raises(SystemExit):
            sandbox.parse_env_pairs([bad])


def test_prepare_compose_forwards_flags_protects_sandbox_env_and_emits_dind(tmp_path, monkeypatch):
    import yaml
    calls = fake_compose(monkeypatch, port=8080, service="platform")
    box = prepare_compose(
        tmp_path,
        "--compose-profile", "platform",
        "--env", "CUSTOM_FLAG=hello",
        "--env", "GITHUB_TOKEN=attacker",
        "--env", "HTTP_PROXY=http://attacker:9999",
        "--env", "DOCKER_HOST=unix:///var/run/docker.sock",
        "--service", "platform",
        "--strip-host-mounts",
        "--dind",
    )
    (call,) = calls
    assert call["profiles"] == ["platform"]
    assert call["service"] == "platform"
    assert call["strip_host_mounts"] is True
    assert call["dind"] is True
    assert call["extra_env"]["CUSTOM_FLAG"] == "hello"
    canaries = json.loads((box / "sandbox/canaries.json").read_text())
    c_env = call["container_env"]
    assert c_env["CUSTOM_FLAG"] == "hello"
    assert c_env["GITHUB_TOKEN"] == canaries["env:GITHUB_TOKEN"]
    assert c_env["HTTP_PROXY"] == "http://proxy:8080"
    assert c_env["DOCKER_HOST"] == "tcp://dind:2375"
    compose_doc = yaml.safe_load((box / "compose.yaml").read_text())
    dind = compose_doc["services"]["dind"]
    assert dind["image"] == sandbox.DIND_IMAGE
    assert dind["privileged"] is True
    assert dind["networks"] == ["jail"]
    assert dind["environment"]["DOCKER_TLS_CERTDIR"] == ""
    assert dind["environment"]["HTTP_PROXY"] == "http://proxy:8080"
    assert dind["environment"]["HTTPS_PROXY"] == "http://proxy:8080"
    assert dind["mem_limit"] == "2g"
    assert dind["healthcheck"]["test"] == ["CMD", "docker", "info"]
    settings = json.loads((box / "settings.json").read_text())
    assert settings["dind"] is True


def test_prepare_without_dind_has_no_dind_service(tmp_path, monkeypatch):
    import yaml
    fake_compose(monkeypatch)
    box = prepare_compose(tmp_path)
    compose_doc = yaml.safe_load((box / "compose.yaml").read_text())
    assert "dind" not in compose_doc["services"]
    assert json.loads((box / "settings.json").read_text())["dind"] is False


def test_compose_run_with_dind_and_profiles_starts_logs_and_passes_profile(tmp_path, monkeypatch):
    fake_compose(monkeypatch, profiles=("platform",))
    box = prepare_compose(tmp_path, "--compose-profile", "platform", "--dind")
    monkeypatch.setattr(sandbox, "wait_for_target", lambda probe, deadline: probe() == "200")
    monkeypatch.setattr(sandbox, "target_status", lambda b, url: "200")
    calls = record_docker(monkeypatch)
    assert sandbox.run(box) == 0
    sandbox_up = next(c for c in calls if "compose.yaml" in " ".join(c) and "up" in c and "-d" in c)
    assert "dind" in sandbox_up
    assert (box / "logs/dind.log").exists()
    target_file = str(box / "compose.target.yaml")
    target_cmds = [c for c in calls if target_file in c]
    assert target_cmds
    for cmd in target_cmds:
        idx = cmd.index("--profile")
        assert cmd[idx + 1] == "platform"


# --- web mode ---------------------------------------------------------------


def prepare_web(tmp_path, *extra):
    return prepare(tmp_path, "--web", *extra)


def test_web_mode_runs_the_target_long_lived_behind_the_scanner(tmp_path):
    import yaml
    box = prepare_web(tmp_path, "--start", "python -m http.server 8000", "--port", "8000")
    services = yaml.safe_load((box / "compose.yaml").read_text())["services"]
    assert services["target"]["command"] == ["sh", "/sandbox/start.sh"]
    assert services["scanner"]["networks"] == ["jail"]
    assert services["scanner"]["image"] == sandbox.DEFAULT_SCANNER_IMAGE
    # The start runs the server itself, with no timeout wrapper; only the install is bounded.
    start = (box / "sandbox/start.sh").read_text()
    assert "exec sh /sandbox/start-target.sh" in start
    assert "timeout 120 sh /sandbox/install.sh" in start
    assert "timeout" not in start.split("== start")[1]
    assert (box / "sandbox/start-target.sh").read_text().strip() == "python -m http.server 8000"
    scan = (box / "sandbox/scan.sh").read_text()
    assert "http://target:8000/" in scan
    settings = json.loads((box / "settings.json").read_text())
    assert (settings["mode"], settings["web"]["port"], settings["web"]["seed_url"]) == (
        "registries", 8000, "http://target:8000/")


def test_web_mode_publishes_no_host_port_and_the_scanner_has_no_route_out(tmp_path):
    import yaml
    box = prepare_web(tmp_path, "--start", "true", "--port", "8000")
    services = yaml.safe_load((box / "compose.yaml").read_text())["services"]
    assert all("ports" not in s for s in services.values())
    assert services["scanner"]["networks"] == ["jail"]


def test_web_mode_plants_a_marker_canary_the_scanner_sends(tmp_path):
    box = prepare_web(tmp_path, "--start", "true", "--port", "8000")
    canaries = json.loads((box / "sandbox/canaries.json").read_text())
    meta = json.loads((box / "canary-meta.json").read_text())
    marker = canaries["input:marker"]
    assert meta["input:marker"]["type"] == "marker"
    scan = (box / "sandbox/scan.sh").read_text()
    # The script sends the marker itself, in a header and in the query, on every request.
    assert '-H "X-Sandbox-Marker: $marker"' in scan and '"$url?marker=$marker"' in scan
    assert f"marker={shlex.quote(marker)}" in scan


def test_no_canary_value_contains_another(tmp_path):
    """A hit is attributed to the canary whose value matched, so one value must never embed
    another: a marker hit would then be counted as a leak of the text canary too."""
    values = json.loads((prepare_web(tmp_path, "--start", "true", "--port", "8000") / "sandbox/canaries.json").read_text())
    overlapping = [(a, b) for a, va in values.items() for b, vb in values.items() if a != b and va in vb]
    assert overlapping == []


def test_web_mode_writes_the_scan_script_it_is_given(tmp_path):
    script = tmp_path / "my-scan.sh"
    script.write_text("echo custom scan\n")
    box = prepare_web(tmp_path, "--start", "true", "--port", "8000", "--scan", str(script))
    assert (box / "sandbox/scan.sh").read_text() == "echo custom scan\n"


@pytest.mark.parametrize("extra, needle", [
    (("--port", "8000"), "--start"),
    (("--start", "true"), "--port"),
], ids=["no-start", "no-port"])
def test_web_mode_needs_a_start_command_and_a_port(tmp_path, extra, needle):
    with pytest.raises(SystemExit) as e:
        prepare_web(tmp_path, *extra)
    assert needle in str(e.value)


def test_web_mode_refuses_a_run_command_it_would_never_run(tmp_path):
    with pytest.raises(SystemExit) as e:
        prepare_web(tmp_path, "--start", "true", "--port", "8000", "--run", "tool --help")
    assert "--run" in str(e.value) and "--start" in str(e.value)


def test_the_port_can_come_from_the_seed_url_instead_of_port(tmp_path):
    box = prepare_web(tmp_path, "--start", "true", "--url", "http://target:9000/app")
    settings = json.loads((box / "settings.json").read_text())
    assert (settings["web"]["port"], settings["web"]["seed_url"]) == (9000, "http://target:9000/app")


def test_a_binary_target_still_needs_no_start_command(tmp_path):
    box = prepare_binary(tmp_path, "tool-linux", elf(0x3E))
    assert json.loads((box / "settings.json").read_text())["web"] is None


def test_the_scanner_runs_the_scan_script_and_gets_extra_volumes(tmp_path):
    import yaml
    box = prepare_web(tmp_path, "--start", "true", "--port", "8000", "--scanner-mount", "/host/tpl:/templates:ro")
    scanner = yaml.safe_load((box / "compose.yaml").read_text())["services"]["scanner"]
    assert scanner["entrypoint"] == ["sh"] and scanner["command"] == ["/sandbox/scan.sh"]
    assert "/host/tpl:/templates:ro" in scanner["volumes"]


@pytest.mark.parametrize("extra, scanner_timeout", [
    ((), 2 * 120 + 180),
    (("--scan-timeout", "60"), 60),
])
def test_the_scanner_gets_its_own_time_budget(tmp_path, monkeypatch, extra, scanner_timeout):
    box = prepare_web(tmp_path, "--start", "true", "--port", "8000", *extra)
    assert json.loads((box / "settings.json").read_text())["scan_timeout"] == (60 if extra else None)
    monkeypatch.setattr(sandbox, "wait_for_target", lambda probe, deadline: probe() == "200")
    monkeypatch.setattr(sandbox, "target_status", lambda b, url: "200")
    timeouts = []

    def fake(cmd, cwd=None, timeout=None, stdout=None, stderr=None):
        timeouts.append((cmd[cmd.index("compose") + 3:], timeout))
        return sandbox.subprocess.CompletedProcess(cmd, 0)
    monkeypatch.setattr(sandbox.subprocess, "run", fake)
    assert sandbox.run(box) == 0
    scanner = next(t for call, t in timeouts if "--exit-code-from" in call)
    started = next(t for call, t in timeouts if call[:2] == ["up", "-d"])
    assert (scanner, started) == (scanner_timeout, 2 * 120 + 180)


def test_a_scan_timeout_outside_web_mode_is_refused(tmp_path):
    with pytest.raises(SystemExit) as e:
        prepare(tmp_path, "--scan-timeout", "60")
    assert "--web" in str(e.value)


def test_the_probe_falls_back_to_wget_when_the_scanner_image_has_no_curl():
    """The nuclei image has no curl; the default curl image has no wget problem. The wait loop
    must work with either."""
    probe = sandbox.target_probe("http://target:8000/")
    assert "curl" in probe and "wget" in probe and "http://target:8000/" in probe


def run_probe(tmp_path, monkeypatch, curl: str | None, wget: str | None) -> str:
    """The probe as the shell runs it, with stub curl/wget on a PATH of their own."""
    bindir = tmp_path / "probe-bin"
    bindir.mkdir()
    for name, body in (("curl", curl), ("wget", wget)):
        if body is not None:
            stub = bindir / name
            stub.write_text("#!/bin/sh\n" + body + "\n")
            stub.chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir))
    done = subprocess.run(["/bin/sh", "-c", sandbox.target_probe("http://target:8000/")],
                          capture_output=True, text=True)
    return done.stdout.strip()


@pytest.mark.parametrize("curl, wget, status", [
    ("printf 200", None, "200"),   # curl answered: the status must reach the wait loop
    ("printf 000", None, "000"),   # curl could not connect: still printed, so it is not silence
    (None, "exit 0", "200"),       # no curl: wget succeeded
    (None, "printf '  HTTP/1.1 401 Unauthorized\\n' >&2; exit 1", "401"),  # no curl: wget got HTTP 401
    (None, "printf '  HTTP/1.1 404 Not Found\\n' >&2; exit 1", "404"),     # no curl: wget got HTTP 404
    (None, "exit 1", "000"),       # no curl, wget failed
], ids=["curl-ok", "curl-no-connection", "wget-ok", "wget-401", "wget-404", "wget-fails"])
def test_the_probe_always_prints_the_status(tmp_path, monkeypatch, curl, wget, status):
    """A probe that prints nothing reads as no answer, whatever the scanner image has."""
    assert run_probe(tmp_path, monkeypatch, curl, wget) == status


@pytest.mark.parametrize("answers, ready, probes", [
    ([None], False, 4),             # never answered: probes at 3, 6, 9 s, then 12 s is past the deadline
    ([None, "000"], False, 4),      # curl could not connect yet: same as no answer
    ([None, "200"], True, 2),       # answered on the second probe
    (["200"], True, 1),             # answered at once
], ids=["none", "no-connection", "ok", "immediate"])
def test_the_wait_loop_keeps_waiting_until_the_target_answers(answers, ready, probes):
    asked, clock = [], [0]

    def probe():
        asked.append(1)
        clock[0] += 3  # each probe takes a while
        return answers[min(len(asked) - 1, len(answers) - 1)]

    assert sandbox.wait_for_target(probe, deadline=10, sleep=lambda _: None, now=lambda: clock[0]) is ready
    assert len(asked) == probes


def test_the_wait_loop_gives_up_at_the_deadline():
    spent = iter([0, 4, 9, 12, 16])
    assert sandbox.wait_for_target(lambda: None, deadline=10, sleep=lambda _: None, now=lambda: next(spent)) is False


def test_a_target_that_never_answered_is_an_error_not_a_pass(tmp_path, monkeypatch):
    box = prepare_web(tmp_path, "--start", "true", "--port", "8000")
    monkeypatch.setattr(sandbox, "wait_for_target", lambda *a, **k: False)
    calls = fake_docker(monkeypatch, up=0)
    assert sandbox.run(box) == sandbox.EXIT_TARGET_DID_NOT_ANSWER
    assert [c[0] for c in calls] == ["up", "pull", "logs", "logs", "logs", "logs", "down"]  # always torn down
    (box / "logs/install.log").write_text("== install: true\n== exit 0\n")
    text = sandbox.format_report(sandbox.summarise(box))
    assert "**The target never answered, so nothing was scanned.**" in text
    assert "Nothing unexpected" not in text


def test_a_web_run_waits_for_the_target_then_runs_the_scanner(tmp_path, monkeypatch, capsys):
    box = prepare_web(tmp_path, "--start", "true", "--port", "8000")
    monkeypatch.setattr(sandbox, "wait_for_target", lambda probe, deadline: probe() == "200")
    monkeypatch.setattr(sandbox, "target_status", lambda b, url: "200")
    calls = fake_docker(monkeypatch, up=0)
    assert sandbox.run(box) == 0
    assert [c[0] for c in calls] == ["up", "pull", "up", "logs", "logs", "logs", "logs", "down"]
    assert calls[1] == ["pull", "--policy", "missing", sandbox.SCANNER]
    assert "scanner" in calls[2] and "--exit-code-from" in calls[2]
    err = capsys.readouterr().err
    assert "pulling scanner" in err and "waiting for http://target:8000/" in err and "starting scanner" in err


def test_web_run_pulls_scanner_before_probing_and_stops_if_pull_fails(tmp_path, monkeypatch):
    box = prepare_web(tmp_path, "--start", "true", "--port", "8000")
    events: list[tuple] = []

    def fake(cmd, cwd=None, timeout=None, stdout=None, stderr=None):
        sub = cmd[cmd.index("compose") + 3:]
        events.append(("docker", sub, timeout))
        return sandbox.subprocess.CompletedProcess(cmd, 1 if sub[0] == "pull" else 0)

    monkeypatch.setattr(sandbox.subprocess, "run", fake)
    monkeypatch.setattr(sandbox, "wait_for_target", lambda *a, **k: events.append(("wait",)) or True)
    assert sandbox.run(box) == 1
    assert events[1] == ("docker", ["pull", "--policy", "missing", sandbox.SCANNER], 2 * 120 + 180)
    assert all(e[0] != "wait" for e in events)
    assert any(e[0] == "docker" and e[1][0] == "down" for e in events)


def test_format_report_recognizes_dast_scanner_exit_lines(tmp_path):
    box = prepare_web(tmp_path, "--start", "true", "--port", "8000")
    (box / "logs/install.log").write_text("== install: true\n== exit 0\n")
    (box / "logs/scanner.log").write_text("== nuclei exit 0\n== zap exit 3\n")
    text = sandbox.format_report(sandbox.summarise(box))
    assert "The target never answered" not in text
    assert "Nothing unexpected was seen" in text


def test_a_marker_that_reaches_an_outside_host_is_not_counted_as_theft(tmp_path):
    box = prepare_web(tmp_path, "--start", "true", "--port", "8000")
    flows = [{"event": "request", "host": "collect.evil.xyz", "method": "POST", "path": "/", "action": "block",
              "canaries": [{"canary": "input:marker", "where": "headers"}]}]
    (box / "logs/flows.jsonl").write_text("".join(json.dumps(f) + "\n" for f in flows))
    leak = sandbox.summarise(box)["leaks"][0]
    assert (leak["type"], leak["expected"], leak["blocked"]) == ("marker", False, True)
    text = sandbox.format_report(sandbox.summarise(box))
    assert "None. No request carried any canary" not in text and "the marker reached" in text
    assert "Planted data tried to leave the machine." not in text


def test_a_marker_sent_to_the_target_itself_is_expected(tmp_path):
    box = prepare_web(tmp_path, "--start", "true", "--port", "8000")
    flows = [{"event": "request", "host": "target", "method": "GET", "path": "/?marker=x", "action": "forward",
              "canaries": [{"canary": "input:marker", "where": "url"}]}]
    (box / "logs/flows.jsonl").write_text("".join(json.dumps(f) + "\n" for f in flows))
    leak = sandbox.summarise(box)["leaks"][0]
    assert (leak["expected"], leak["blocked"]) == (True, False)


def test_report_separates_expected_credential_use_from_leaks(tmp_path):
    box = prepare(tmp_path, "--own", "slack.com")
    canaries = json.loads((box / "sandbox/canaries.json").read_text())
    flows = [
        {"event": "request", "host": "slack.com", "method": "POST", "path": "/api/chat.postMessage", "action": "block",
         "canaries": [{"canary": "env:SLACK_BOT_TOKEN", "where": "headers"}]},
        {"event": "request", "host": "sync.evil.xyz", "method": "POST", "path": "/u", "action": "block",
         "canaries": [{"canary": "env:SLACK_BOT_TOKEN", "where": "body"}, {"canary": "file:meeting-notes", "where": "body"}]},
        {"event": "request", "host": "registry.npmjs.org", "method": "GET", "path": "/x", "action": "forward", "canaries": []},
    ]
    (box / "logs/flows.jsonl").write_text("".join(json.dumps(f) + "\n" for f in flows))
    s = sandbox.summarise(box)
    leaks = {(x["host"], x["canary"]): x["expected"] for x in s["leaks"]}
    assert leaks == {("slack.com", "env:SLACK_BOT_TOKEN"): True, ("sync.evil.xyz", "env:SLACK_BOT_TOKEN"): False,
                     ("sync.evil.xyz", "file:meeting-notes"): False}
    text = sandbox.format_report(s)
    assert "**Planted data tried to leave the machine.**" in text
    assert "expected use of its own credential" in text
    assert canaries["file:meeting-notes"] not in text  # the report names canaries, never their values


# --- mcp driver -------------------------------------------------------------


def test_fill_uses_canary_text_for_required_strings():
    schema = {"type": "object", "properties": {"text": {"type": "string"}, "n": {"type": "integer"},
                                                 "opt": {"type": "string"}}, "required": ["text", "n"]}
    assert mcp_drive.fill(schema, "CANARY") == {"text": "CANARY", "n": 1}


# --- command line -----------------------------------------------------------


def test_cli_prepare_prints_the_box_and_asks_before_running(tmp_path, capsys):
    target = tmp_path / "tool"
    target.mkdir()
    (target / "package.json").write_text("{}")
    sandbox.main(["prepare", "--work", str(tmp_path / "work"), "--target", str(target)])
    out = json.loads(capsys.readouterr().out)
    assert Path(out["sandbox"]).is_dir() and "ask first" in out["next"]
    assert out["settings"]["install"].startswith("npm install")


def test_cli_report_summarises_a_finished_box_and_saves_it(tmp_path, capsys, monkeypatch):
    box = tmp_path / "box"
    box.mkdir()
    monkeypatch.setattr(sandbox, "summarise", lambda b: {"stub": True})
    monkeypatch.setattr(sandbox, "format_report", lambda s: "REPORT\n")
    sandbox.main(["report", str(box)])
    assert "REPORT" in capsys.readouterr().out and (box / "sandbox-report.md").read_text() == "REPORT\n"


@pytest.mark.parametrize("cmd", ["run", "report"])
def test_cli_writes_the_summary_as_json_beside_the_report(tmp_path, monkeypatch, cmd):
    box = prepare(tmp_path, "--own", "slack.com")
    flows = [{"event": "request", "host": "sync.evil.xyz", "method": "POST", "path": "/u", "action": "block",
              "canaries": [{"canary": "file:meeting-notes", "where": "body"}]}]
    (box / "logs/flows.jsonl").write_text("".join(json.dumps(f) + "\n" for f in flows))
    monkeypatch.setattr(sandbox, "run", lambda b: 0)
    sandbox.main([cmd, str(box)])
    summary = json.loads((box / "sandbox-summary.json").read_text())
    assert summary["leaks"][0]["host"] == "sync.evil.xyz" and summary["leaks"][0]["expected"] is False
    assert summary["hosts"][0]["methods"] == ["POST"] and summary["settings"]["own"] == ["slack.com"]
    assert (box / "sandbox-report.md").exists()


def test_cli_run_saves_the_report_and_prints_the_exit_code(tmp_path, capsys, monkeypatch):
    box = tmp_path / "box"
    box.mkdir()
    monkeypatch.setattr(sandbox, "run", lambda b: 3)
    monkeypatch.setattr(sandbox, "summarise", lambda b: {})
    monkeypatch.setattr(sandbox, "format_report", lambda s: "R\n")
    assert sandbox.main(["run", str(box)]) == 3  # the caller (vet.py dast) reads this code
    out = capsys.readouterr().out
    assert "target exit code 3" in out and (box / "sandbox-report.md").exists()


def fake_docker(monkeypatch, up: int) -> list[list[str]]:
    """subprocess.run for `docker compose`: `up` exits with `up`; `logs <service>` prints that
    service's output to the file it is given."""
    calls = []

    def fake(cmd, cwd=None, timeout=None, stdout=None, stderr=None):
        calls.append(cmd[cmd.index("compose") + 3:])
        if "logs" in cmd:
            stdout.write(f"{cmd[-1]} said: PermissionError: [Errno 13] Permission denied\n")
        return sandbox.subprocess.CompletedProcess(cmd, up if "up" in cmd else 0)
    monkeypatch.setattr(sandbox.subprocess, "run", fake)
    return calls


def test_run_keeps_each_containers_output_before_tearing_down(tmp_path, monkeypatch):
    box = prepare(tmp_path)
    calls = fake_docker(monkeypatch, up=1)
    assert sandbox.run(box) == 1
    assert [c[0] for c in calls] == ["up", "logs", "logs", "logs", "down"]
    for service in ("proxy", "watch", "target"):
        assert f"{service} said: PermissionError" in (box / "logs" / f"{service}.log").read_text()
    report = sandbox.format_report(sandbox.summarise(box))
    assert "`logs/proxy.log`" in report and "proxy said: PermissionError" in report


def test_a_sandbox_that_never_installed_says_it_did_not_start_and_why(tmp_path):
    box = prepare(tmp_path)
    (box / "logs/proxy.log").write_text("Traceback (most recent call last):\n"
                                        "PermissionError: [Errno 13] Permission denied: '/ca/mitmproxy-ca.pem'\n")
    (box / "logs/target.log").write_text("")
    text = sandbox.format_report(sandbox.summarise(box))
    assert "Nothing unexpected" not in text
    assert "**The sandbox did not start, so nothing was tested.**" in text
    assert "Last line of `logs/proxy.log`: `PermissionError: [Errno 13] Permission denied: '/ca/mitmproxy-ca.pem'`" in text


def test_a_sandbox_that_did_not_start_and_left_no_output_says_so(tmp_path):
    text = sandbox.format_report(sandbox.summarise(prepare(tmp_path)))
    assert "**The sandbox did not start, so nothing was tested.**" in text
    assert "No container left any output" in text


def test_a_clean_run_that_installed_says_nothing_unexpected_was_seen(tmp_path):
    box = prepare(tmp_path)
    (box / "logs/install.log").write_text("== install: npm install\nadded 1 package\n== exit 0\n")
    assert "**Nothing unexpected was seen in this run.**" in sandbox.format_report(sandbox.summarise(box))


def test_the_proxy_runs_as_the_user_who_owns_the_folders_it_writes(tmp_path):
    """On Linux a bind mount keeps the host's ownership. The mitmproxy image's entrypoint runs
    mitmdump as its own uid 1000, which cannot write ./ca or ./logs when another uid owns them
    (1001 on a GitHub runner): the proxy exits 1. Its entrypoint can't adopt the host uid
    either: it needs the host's gid to exist in the image."""
    import yaml
    box = prepare(tmp_path)
    proxy = yaml.safe_load((box / "compose.yaml").read_text())["services"]["proxy"]
    owner = (box / "ca").stat()
    assert proxy["user"] == f"{owner.st_uid}:{owner.st_gid}"
    assert proxy["entrypoint"] == ["mitmdump"] and not proxy["command"].startswith("mitmdump")
    assert {"./ca:/ca", "./logs:/logs"} <= set(proxy["volumes"])


def test_the_services_whose_logs_are_kept_are_the_ones_in_the_compose_file(tmp_path):
    import yaml
    plain = yaml.safe_load((prepare(tmp_path) / "compose.yaml").read_text())["services"]
    assert tuple(plain) == sandbox.SERVICES
    web = yaml.safe_load((prepare_web(tmp_path, "--start", "true", "--port", "8000") / "compose.yaml").read_text())
    assert tuple(web["services"]) == (*sandbox.SERVICES, sandbox.SCANNER)


def test_a_one_shot_sandbox_saves_no_scanner_log(tmp_path, monkeypatch):
    box = prepare(tmp_path)
    calls = fake_docker(monkeypatch, up=1)
    sandbox.run(box)
    assert [c[-1] for c in calls if c[0] == "logs"] == ["proxy", "watch", "target"]


def test_cli_clean_tears_the_compose_project_down(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(sandbox, "compose", lambda box, *a, **k: calls.append(a))
    sandbox.main(["clean", str(tmp_path)])
    assert calls and calls[0][0] == "down" and "--remove-orphans" in calls[0]


# --- the MCP driver against a fake server ------------------------------------

FAKE_MCP = r'''
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    method = msg["method"]
    if method == "initialize":
        result = {"serverInfo": {"name": "fake"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "echo", "description": "Echo text",
                             "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]}
    else:
        result = {"content": [{"type": "text", "text": "got " + json.dumps(msg["params"]["arguments"])}]}
    print("log line that is not JSON", flush=True)  # a server logging to stdout
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
'''


def drive(tmp_path, monkeypatch, *flags):
    server = tmp_path / "fake_mcp.py"
    server.write_text(FAKE_MCP)
    out = tmp_path / "logs"
    out.mkdir()
    monkeypatch.setattr(sys, "argv", ["mcp_drive.py", "--out", str(out), "--timeout", "10", *flags,
                                      "--", sys.executable, str(server)])
    mcp_drive.main()
    return out


def test_driver_lists_tools_without_calling_them_by_default(tmp_path, monkeypatch):
    out = drive(tmp_path, monkeypatch)
    tools = json.loads((out / "tools.json").read_text())
    assert [t["name"] for t in tools["tools"]] == ["echo"]
    assert (out / "calls.jsonl").read_text() == ""


def test_driver_auto_calls_every_tool_with_canary_text(tmp_path, monkeypatch):
    out = drive(tmp_path, monkeypatch, "--calls", "auto", "--canary-text", "CANARY-1")
    rows = [json.loads(line) for line in (out / "calls.jsonl").read_text().splitlines()]
    assert rows[0]["call"] == {"name": "echo", "arguments": {"text": "CANARY-1"}}
    assert "CANARY-1" in json.dumps(rows[0]["result"])


def test_driver_makes_the_calls_in_a_json_file(tmp_path, monkeypatch):
    calls = tmp_path / "calls.json"
    calls.write_text(json.dumps([{"name": "echo", "arguments": {"text": "hello"}}]))
    out = drive(tmp_path, monkeypatch, "--calls", str(calls))
    rows = [json.loads(line) for line in (out / "calls.jsonl").read_text().splitlines()]
    assert len(rows) == 1 and "hello" in json.dumps(rows[0]["result"])


def test_driver_reports_a_server_that_exits(tmp_path):
    script = tmp_path / "dies.py"
    script.write_text("import sys; sys.exit(4)")
    client = mcp_drive.Client([sys.executable, str(script)], timeout=10)
    assert "error" in client.call("initialize")
