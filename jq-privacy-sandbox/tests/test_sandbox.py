import base64
import json
import re
import struct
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
    target = tmp_path / "tool"
    target.mkdir()
    (target / "package.json").write_text("{}")
    args = sandbox.argparse.Namespace(**{
        "work": str(tmp_path / "work"), "target": str(target), "package": None, "binary": None, "kind": None, "install": None,
        "run": None, "mcp": None, "calls": None, "mode": "registries", "allow": None, "own": None, "profile": None,
        "timeout": 60, "linger": 1,
    })
    for flag, value in zip(extra[::2], extra[1::2], strict=True):
        setattr(args, flag.lstrip("-"), value)
    return sandbox.prepare(args)


def test_prepare_plants_canaries_and_writes_compose(tmp_path):
    box = prepare(tmp_path)
    canaries = json.loads((box / "sandbox/canaries.json").read_text())
    assert canaries["file:ssh-key"] in (box / "home/.ssh/id_ed25519").read_text()
    assert canaries["env:SLACK_BOT_TOKEN"].startswith("xoxb-")
    env = (box / "sandbox/target.env").read_text()
    assert "HTTPS_PROXY=http://proxy:8080" in env and canaries["env:OPENAI_API_KEY"] in env
    compose = (box / "compose.yaml").read_text()
    assert "internal: true" in compose and re.search(r"\bregistry\.npmjs\.org\b", compose)
    assert str(tmp_path / "tool") in compose
    assert json.loads((box / "settings.json").read_text())["install"] == "npm install --no-audit --no-fund"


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


def test_binary_and_target_are_alternatives(tmp_path, capsys):
    with pytest.raises(SystemExit):
        sandbox.main(["prepare", "--work", str(tmp_path), "--target", str(tmp_path), "--binary", str(tmp_path / "x")])
    assert "not allowed with" in capsys.readouterr().err


def test_block_mode_forwards_nothing(tmp_path):
    box = prepare(tmp_path, "--mode", "block")
    assert json.loads((box / "settings.json").read_text())["allow"] == []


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
    sandbox.main(["run", str(box)])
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


def test_the_services_whose_logs_are_kept_are_the_ones_in_the_compose_file():
    import yaml
    template = sandbox.Template((ROOT / "assets" / "compose.yaml.tmpl").read_text()).safe_substitute(platform="")
    assert tuple(yaml.safe_load(template)["services"]) == sandbox.SERVICES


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
