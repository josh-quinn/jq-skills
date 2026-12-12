"""Vetting a release: release.py's checksum and provenance checks, executable recognition, and
the --release run. gh is a stub on PATH: no network."""

import hashlib
import json
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import release  # noqa: E402
from test_vet import FIXTURES, stub, write  # noqa: E402

pytestmark = pytest.mark.usefixtures("isolated")
ATTESTED = json.loads((FIXTURES / "gh-attestation-verify.json").read_text())  # gh 2.103.0, cli/cli v2.107.0, bundle trimmed
ATTESTED_COMMIT = "402901daf95f1035868ff9b3ca73ed4e5a9c9e5c"


def elf(machine: int) -> bytes:
    return b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HH", 2, machine) + b"\0" * 44


def pe() -> bytes:
    return b"MZ" + b"\0" * 58 + struct.pack("<I", 64) + b"PE\0\0" + b"\0" * 20


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sarif_results(path: Path) -> list[tuple[str, str, str]]:
    doc = json.loads(path.read_text())
    return [(r["ruleId"], r["level"], r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
            for r in doc["runs"][0]["results"]]


# --- recognise -------------------------------------------------------------------


@pytest.mark.parametrize("data, expected", [
    (elf(0x3E), {"format": "elf", "platform": "linux/amd64"}),
    (elf(0xB7), {"format": "elf", "platform": "linux/arm64"}),
    (elf(0x28), {"format": "elf", "platform": None}),
    (b"\xcf\xfa\xed\xfe" + b"\0" * 28, {"format": "mach-o", "platform": None}),
    (b"\xca\xfe\xba\xbe\0\0\0\x02" + b"\0" * 24, {"format": "mach-o", "platform": None}),  # fat, 2 architectures
    (b"\xca\xfe\xba\xbe\0\0\0\x34" + b"\0" * 24, {"format": None, "platform": None}),  # a Java class file (version 52)
    (pe(), {"format": "pe", "platform": None}),
    (b"MZ is how this text starts" + b" " * 60, {"format": None, "platform": None}),
    (b"#!/bin/sh\necho hi\n", {"format": None, "platform": None}),
], ids=["elf-amd64", "elf-arm64", "elf-arm32", "mach-o", "mach-o-fat", "java-class", "pe", "mz-text", "script"])
def test_an_executable_is_recognised_by_its_magic_bytes_not_its_name(tmp_path, data, expected):
    (tmp_path / "tool.exe").write_bytes(data)
    assert release.executable(tmp_path / "tool.exe") == expected


def test_source_archives_are_left_out_unless_asset_globs_choose(tmp_path):
    names = ["tool-linux", "tool-src.tar.gz", "Source code.zip", "checksums.txt", "tool-macos"]
    assert release.choose(names, []) == (["tool-linux", "checksums.txt", "tool-macos"], ["tool-src.tar.gz", "Source code.zip"])
    assert release.choose(names, ["tool-linux", "checksums*"]) == (["tool-linux", "checksums.txt"],
                                                                     ["tool-src.tar.gz", "Source code.zip", "tool-macos"])


# --- checksums -------------------------------------------------------------------


def release_dir(tmp_path, assets: dict[str, bytes], sums: dict[str, str] | None = None) -> Path:
    d = tmp_path / "release"
    d.mkdir(exist_ok=True)
    for name, data in assets.items():
        (d / name).write_bytes(data)
    for name, text in (sums or {}).items():
        (d / name).write_text(text)
    return d


def checksums(tmp_path, d: Path) -> list[tuple[str, str, str]]:
    assert release.main(["checksums", str(d), str(tmp_path / "out.sarif")]) == 0
    return sarif_results(tmp_path / "out.sarif")


@pytest.mark.parametrize("name, text", [
    ("checksums.txt", "{a}  tool-linux\n{b}  tool-macos\n"),
    ("SHA256SUMS", "{a} *tool-linux\n{b} *./tool-macos\n"),
    ("tool_1.0_checksums.txt", "SHA256 (tool-linux) = {a}\nSHA256 (tool-macos) = {b}\n"),
], ids=["gnu", "gnu-binary-mode", "bsd"])
def test_every_asset_matching_a_checksum_file_in_any_common_format_passes(tmp_path, name, text):
    a, b = b"linux build", b"macos build"
    d = release_dir(tmp_path, {"tool-linux": a, "tool-macos": b}, {name: text.format(a=sha256(a), b=sha256(b))})
    assert checksums(tmp_path, d) == [("checksum-match", "none", "release/tool-linux"),
                                      ("checksum-match", "none", "release/tool-macos")]


def test_a_single_digest_file_covers_the_asset_it_is_named_after(tmp_path):
    data = b"build"
    d = release_dir(tmp_path, {"tool.tar.gz": data}, {"tool.tar.gz.sha256": sha256(data) + "\n"})
    assert checksums(tmp_path, d) == [("checksum-match", "none", "release/tool.tar.gz")]


def test_a_mismatch_an_unlisted_asset_and_a_missing_checksum_file_are_reported(tmp_path):
    d = release_dir(tmp_path, {"tool-linux": b"tampered", "extra.bin": b"x"},
                    {"checksums.txt": f"{sha256(b'original')}  tool-linux\n"})
    assert checksums(tmp_path, d) == [("checksum-unlisted", "note", "release/extra.bin"),
                                      ("checksum-mismatch", "error", "release/tool-linux")]
    (d / "checksums.txt").unlink()
    assert [r[0] for r in checksums(tmp_path, d)] == ["checksum-file-missing"]


def test_a_sha512_digest_is_checked_with_sha512(tmp_path):
    data = b"build"
    d = release_dir(tmp_path, {"tool": data}, {"SHA512SUMS": f"{hashlib.sha512(data).hexdigest()}  tool\n"})
    assert checksums(tmp_path, d) == [("checksum-match", "none", "release/tool")]


# --- provenance ------------------------------------------------------------------


def fake_gh(isolated, tmp_path, stdout: str = "", stderr: str = "", code: int = 0) -> Path:
    """gh that logs its argv and answers `attestation verify` with the given output."""
    write(tmp_path, "gh.out", stdout)
    write(tmp_path, "gh.err", stderr)
    log = tmp_path / "gh.log"
    stub(isolated, "gh", f'echo "$*" >> {log}\ncat {tmp_path / "gh.out"}\ncat {tmp_path / "gh.err"} >&2\nexit {code}')
    return log


def provenance(tmp_path, isolated, commit: str, **gh) -> tuple[int, list]:
    import subprocess
    src = tmp_path / "src"
    src.mkdir()
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-C", str(src)]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "x"], check=True)
    head = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    d = release_dir(tmp_path, {"tool-linux": elf(0x3E)}, {"checksums.txt": "x"})
    stdout = json.dumps(ATTESTED).replace(ATTESTED_COMMIT, head if commit == "tag" else commit)
    fake_gh(isolated, tmp_path, stdout=stdout if gh.get("code", 0) == 0 else "", **gh)
    code = release.main(["provenance", str(d), "github.com/owner/tool", str(src), str(tmp_path / "out.sarif")])
    return code, (sarif_results(tmp_path / "out.sarif") if code == 0 else [])


def test_a_verified_attestation_from_the_tags_commit_passes_and_checksum_files_are_not_asked_about(tmp_path, isolated):
    code, results = provenance(tmp_path, isolated, "tag")
    assert (code, results) == (0, [("provenance-verified", "none", "release/tool-linux")])
    assert (tmp_path / "gh.log").read_text().splitlines() == [
        f"attestation verify {tmp_path / 'release' / 'tool-linux'} --repo owner/tool --format json"]


def test_a_verified_attestation_from_another_commit_is_a_mismatch(tmp_path, isolated):
    assert provenance(tmp_path, isolated, "1" * 40) == (0, [("provenance-commit-mismatch", "error", "release/tool-linux")])


@pytest.mark.parametrize("stderr, rule, level", [
    ("\nError: HTTP 404: Not Found (https://api.github.com/repos/o/n/attestations/sha256:ab?per_page=30)\n",
     "provenance-missing", "warning"),
    ("\nError: no attestations found\n", "provenance-missing", "warning"),
    ('\nError: verifying with issuer "sigstore.dev"\n', "provenance-invalid", "error"),
    ("\nError: expected SourceRepositoryURI to be https://github.com/o/n, got https://github.com/evil/n\n",
     "provenance-invalid", "error"),
], ids=["404", "none-for-digest", "bad-signer", "wrong-repo"])
def test_what_gh_says_when_it_does_not_verify_becomes_a_rule(tmp_path, isolated, stderr, rule, level):
    assert provenance(tmp_path, isolated, "tag", stderr=stderr, code=1) == (0, [(rule, level, "release/tool-linux")])


@pytest.mark.parametrize("stderr, code", [
    ("To get started with GitHub CLI, please run:  gh auth login\n", 4),
    ("\nError: HTTP 403: API rate limit exceeded\n", 1),
], ids=["no-auth", "rate-limit"])
def test_a_gh_failure_that_is_not_an_answer_writes_nothing_so_the_check_errors(tmp_path, isolated, capsys, stderr, code):
    assert provenance(tmp_path, isolated, "tag", stderr=stderr, code=code) == (1, [])
    assert not (tmp_path / "out.sarif").exists()
    assert stderr.strip() in capsys.readouterr().err


# --- fetch -----------------------------------------------------------------------


def test_view_and_download_put_every_flag_before_the_tag(tmp_path, isolated):
    doc = {"tagName": "v1.0", "assets": [{"name": "tool-linux"}, {"name": "tool[1].bin"}]}
    log = tmp_path / "gh.log"
    stub(isolated, "gh", f"""echo "$*" >> {log}
case "$2" in
  view) echo '{json.dumps(doc)}' ;;
  download) for n in tool-linux 'tool[1].bin'; do echo x > "$6/$n"; done ;;
esac""")
    assert release.view("o/n", "latest") == ("v1.0", ["tool-linux", "tool[1].bin"])
    assert release.view("o/n", "-x")[0] == "v1.0"
    release.download("o/n", "-x", ["tool-linux", "tool[1].bin"], tmp_path / "rel")
    view_latest, view_tag, download = log.read_text().splitlines()
    assert view_latest == "release view --repo o/n --json tagName,assets"
    assert view_tag.endswith("-- -x")
    assert download == (f"release download --repo o/n --dir {tmp_path / 'rel'} --clobber --pattern tool-linux "
                        "--pattern tool\\[1].bin -- -x")


def test_a_failed_gh_call_is_a_release_error_naming_why(tmp_path, isolated):
    stub(isolated, "gh", "echo 'release not found' >&2; exit 1")
    with pytest.raises(release.ReleaseError, match="release not found"):
        release.view("o/n", "v9")


# --- vet.py run --release --------------------------------------------------------

import subprocess  # noqa: E402

import vet  # noqa: E402
from conftest import GIT  # noqa: E402
from test_vet import SANDBOX_CLEAN, by_check, snapshot  # noqa: E402

FAKE_GH = f"""#!{sys.executable}
import json, os, pathlib, re, shutil, sys
assets = pathlib.Path(os.environ["FAKE_RELEASE"])
args = sys.argv[1:]
with (assets.parent / "gh.log").open("a") as f:
    f.write(json.dumps(args) + "\\n")
if args[:2] == ["release", "view"]:
    print(json.dumps({{"tagName": "v1.0", "assets": [{{"name": p.name}} for p in sorted(assets.iterdir())]}}))
elif args[:2] == ["release", "download"]:
    dest = pathlib.Path(args[args.index("--dir") + 1])
    for i, a in enumerate(args):
        if a == "--pattern":
            name = re.sub(r"\\\\(.)", r"\\1", args[i + 1])
            shutil.copy(assets / name, dest / name)
else:
    sys.exit("unexpected gh call: " + " ".join(args))
"""


@pytest.fixture
def tagged(tmp_path, src, isolated, monkeypatch):
    """src with origin github.com/owner/tool, tag v1.0 on its first commit and a later commit at
    HEAD, and a stub gh serving the release assets in tmp_path/assets. Returns v1.0's SHA."""
    write(src, "Cargo.toml", "[package]\nname = 'tool'\n")
    sha = snapshot(src)
    subprocess.run([*GIT, "-C", str(src), "tag", "v1.0"], check=True)
    write(src, "package.json", "{}")  # only at HEAD: a run at the tag must not see it
    snapshot(src)
    subprocess.run([*GIT, "-C", str(src), "remote", "add", "origin", "https://github.com/owner/tool"], check=True)
    (tmp_path / "assets").mkdir()
    monkeypatch.setenv("FAKE_RELEASE", str(tmp_path / "assets"))
    gh = isolated / "gh"
    gh.write_text(FAKE_GH)
    gh.chmod(0o755)
    return sha


def assets(tmp_path, files: dict[str, bytes], sums: bool = True) -> None:
    for name, data in files.items():
        (tmp_path / "assets" / name).write_bytes(data)
    if sums:
        (tmp_path / "assets" / "checksums.txt").write_text("".join(f"{sha256(d)}  {n}\n" for n, d in files.items()))


def run_release(tmp_path, src, *args: str) -> tuple[int, dict, Path]:
    out = tmp_path / "out"
    code = vet.main(["run", str(src), "--out", str(out), "--release", "v1.0", "--profile", "ci", *args])
    return code, json.loads((out / "results.json").read_text()), out


def test_a_release_run_vets_the_source_at_the_tag_and_downloads_assets_without_running_them(tmp_path, src, tagged):
    assets(tmp_path, {"tool-linux": elf(0x3E), "tool-macos": b"\xcf\xfa\xed\xfe" + b"\0" * 28})
    (tmp_path / "assets" / "tool-src.tar.gz").write_bytes(b"source")
    code, results, out = run_release(tmp_path, src, "--only", "release-checksums")
    assert code == 0
    assert results["sha"] == tagged and not (out / "source" / "package.json").exists()
    rel = results["release"]
    assert rel["tag"] == "v1.0" and rel["skipped"] == ["tool-src.tar.gz"]
    assert {a["name"]: a["format"] for a in rel["assets"]} == {"checksums.txt": None, "tool-linux": "elf", "tool-macos": "mach-o"}
    assert rel["linux_binary"] == str(out / "release" / "tool-linux")
    assert sorted(p.name for p in (out / "release").iterdir()) == ["checksums.txt", "tool-linux", "tool-macos"]
    assert not any(p.stat().st_mode & 0o111 for p in (out / "release").iterdir())
    facts = results["facts"]
    assert (facts["has_release"], facts["has_release_binary"], facts["has_linux_binary"]) == (True, True, True)
    assert by_check(results)["release-checksums"]["status"] == "PASS"
    assert results["verdict"] == "NO_ISSUES_FOUND"
    report = (out / "report.md").read_text()
    assert "tag `v1.0`" in report and "tool-linux (elf, linux/amd64)" in report and "left out: tool-src.tar.gz" in report


def test_a_tampered_asset_blocks_the_run(tmp_path, src, tagged):
    assets(tmp_path, {"tool-linux": elf(0x3E)})
    (tmp_path / "assets" / "tool-linux").write_bytes(elf(0x3E) + b"backdoor")
    code, results, _ = run_release(tmp_path, src, "--only", "release-checksums", "--fail-on", "DO_NOT_USE")
    assert code == vet.EXIT_FAILED and results["verdict"] == "DO_NOT_USE"
    [finding] = by_check(results)["release-checksums"]["findings"]
    assert (finding["rule"], finding["severity"], finding["tags"]) == ("checksum-mismatch", "critical", ["malware"])


@pytest.mark.parametrize("rule, severity, tags", [
    ("checksum-file-missing", "medium", []), ("checksum-unlisted", "low", []),
    ("provenance-missing", "medium", []), ("provenance-invalid", "critical", ["malware"]),
    ("provenance-commit-mismatch", "critical", ["malware"]), ("provenance-verified", "info", []),
])
def test_each_release_rule_is_graded_by_classify_data(rule, severity, tags):
    check = "release-provenance" if rule.startswith("provenance") else "release-checksums"
    f = vet.grade([vet.Finding(check, rule, vet.Severity.MEDIUM if rule != "provenance-verified" else vet.Severity.INFO,
                               "m", "release/x")], vet.load_config([]))[0][0]
    assert (f.severity.value, list(f.tags)) == (severity, tags)


def test_asset_globs_choose_what_is_downloaded_and_archives_make_no_binary_fact(tmp_path, src, tagged):
    assets(tmp_path, {"tool-linux": elf(0x3E), "tool.tar.gz": b"\x1f\x8b archive"})
    code, results, out = run_release(tmp_path, src, "--only", "release-checksums", "--asset", "*.tar.gz", "--asset", "checksums.txt")
    assert sorted(p.name for p in (out / "release").iterdir()) == ["checksums.txt", "tool.tar.gz"]
    assert (results["facts"]["has_release_binary"], results["release"]["linux_binary"]) == (False, None)


def test_release_checks_run_in_ci_full_and_deep_and_not_without_a_release(tmp_path, src, tagged, isolated, capsys):
    assets(tmp_path, {"tool-linux": elf(0x3E)})
    stub(isolated, "trivy", "exit 0")
    plans = {}
    for profile in ("quick", "ci", "deep"):
        assert vet.main(["run", str(src), "--dry-run", "--json", "--profile", profile, "--release", "v1.0"]) == 0
        plans[profile] = {p["check"]: p for p in json.loads(capsys.readouterr().out)["plan"]}
    assert vet.main(["run", str(src), "--dry-run", "--json", "--profile", "ci"]) == 0
    plans["no release"] = {p["check"]: p for p in json.loads(capsys.readouterr().out)["plan"]}
    for check in ("release-checksums", "release-binary-scan"):
        assert plans["quick"][check]["reason"] == "not in profile quick"
        assert plans["ci"][check]["status"] == plans["deep"][check]["status"] == "RUN"
        assert plans["no release"][check]["status"] == "NA"
    assert plans["ci"]["release-provenance"]["reason"] == "GITHUB_TOKEN not set"


@pytest.mark.parametrize("target, needle", [
    ("file", "--release needs a GitHub repository"),
    ("--asset", "--asset needs --release"),
    ("-tag", "--release: '-tag' is not a tag"),
])
def test_release_options_are_checked_before_anything_is_fetched(tmp_path, src, capsys, target, needle):
    snapshot(src)
    args = {"file": ["--release", "v1"], "--asset": ["--asset", "*"], "-tag": ["--release=-tag"]}[target]
    assert vet.main(["run", str(src), "--dry-run", *args]) == 2
    assert needle in capsys.readouterr().err


def test_a_release_gh_cannot_fetch_is_a_fetch_error(tmp_path, src, tagged, isolated, capsys):
    stub(isolated, "gh", "echo 'release not found' >&2; exit 1")
    assert vet.main(["run", str(src), "--out", str(tmp_path / "out"), "--release", "v9"]) == 2
    assert "release not found" in capsys.readouterr().err


def test_the_release_checks_get_the_release_folder_and_the_token_only_where_declared(tmp_path, src, tagged, isolated, monkeypatch):
    assets(tmp_path, {"tool-linux": elf(0x3E)})
    monkeypatch.setenv("GITHUB_TOKEN", "t0ken")
    stub(isolated, "trivy", 'echo "$*" > "$TRIVY_LOG"; echo "token=$GITHUB_TOKEN" >> "$TRIVY_LOG"; '
         'printf \'{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[]}]}\' > "$8"')
    monkeypatch.setenv("TRIVY_LOG", str(tmp_path / "trivy.log"))
    code, results, out = run_release(tmp_path, src, "--only", "release-binary-scan")
    assert by_check(results)["release-binary-scan"]["status"] == "PASS"
    assert (tmp_path / "trivy.log").read_text().splitlines() == [
        f"rootfs --quiet --scanners vuln --format sarif --output {out}/raw/release-binary-scan.sarif {out}/release",
        "token="]
    assert vet.load_config([]).checks["release-provenance"].env == ("GITHUB_TOKEN",)


# --- the sandbox runs the release's Linux binary ---------------------------------


def test_the_sandbox_runs_the_linux_release_binary_when_the_source_has_nothing_to_install(tmp_path, src, tagged, isolated, capsys):
    assets(tmp_path, {"tool-linux": elf(0x3E)})
    stub(isolated, "docker", "exit 0")
    out = tmp_path / "out"
    assert vet.main(["run", str(src), "--out", str(out), "--release", "v1.0", "--profile", "deep", "--only", "sandbox"]) == 0
    sandbox = by_check(json.loads((out / "results.json").read_text()))["sandbox"]
    assert sandbox["status"] == "PENDING"
    assert f"--binary {out / 'release' / 'tool-linux'}" in sandbox["prompt"]
    capsys.readouterr()
    assert vet.main(["run", str(src), "--dry-run", "--json", "--profile", "deep", "--only", "sandbox",
                     "--release", "v1.0", "--asset", "checksums.txt"]) == 0
    [step] = [p for p in json.loads(capsys.readouterr().out)["plan"] if p["check"] == "sandbox"]
    assert step["reason"] == "needs sandbox_installable or has_linux_binary"  # Cargo.toml at the tag, no binary chosen


def test_vet_sandbox_prepares_the_release_binary_in_place_of_the_source(tmp_path, src, tagged, isolated, fake_sandbox):
    assets(tmp_path, {"tool-linux": elf(0x3E)})
    stub(isolated, "docker", "exit 0")
    out = tmp_path / "out"
    assert vet.main(["run", str(src), "--out", str(out), "--release", "v1.0", "--profile", "deep", "--only", "sandbox"]) == 0
    fake_sandbox(SANDBOX_CLEAN)
    assert vet.main(["sandbox", str(out), "--run", "./tool-linux --help"]) == 0
    prepare = fake_sandbox()[0]
    assert prepare[prepare.index("--binary") + 1] == str(out / "release" / "tool-linux") and "--target" not in prepare
