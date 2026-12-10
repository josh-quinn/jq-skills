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
