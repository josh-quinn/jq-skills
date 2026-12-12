import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import vet  # noqa: E402
from conftest import GIT  # noqa: E402

pytestmark = pytest.mark.usefixtures("isolated")


def _snapshot(repo: Path) -> None:
    subprocess.run([*GIT, "-C", str(repo), "add", "-A"], check=True)
    subprocess.run([*GIT, "-C", str(repo), "commit", "-q", "--allow-empty", "-m", "snapshot"], check=True)


def _pending_dast(tmp_path: Path, src: Path, bindir: Path) -> Path:
    docker = bindir / "docker"
    docker.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    docker.chmod(0o755)
    (src / "index.html").write_text("<html></html>", encoding="utf-8")
    _snapshot(src)
    out = tmp_path / "out"
    assert vet.main(["run", str(src), "--out", str(out), "--only", "dast", "--profile", "deep"]) == 0
    return out


@pytest.fixture
def _fake_templates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "nuclei-templates"
    path.mkdir()
    monkeypatch.setattr(vet, "seed_templates", lambda cache, fetch=vet.http_get: path)
    return path


@pytest.fixture
def _fake_nuclei(monkeypatch: pytest.MonkeyPatch) -> None:
    def extract(image: str, dest: Path) -> Path:
        dest.write_text("fake-nuclei", encoding="utf-8")
        dest.chmod(0o755)
        return dest

    monkeypatch.setattr(vet, "extract_nuclei", extract)


# --- parse_auth_headers -------------------------------------------------------


def test_parse_auth_headers_parses_cookies_and_bearer_and_skips_blanks_and_comments():
    raw = "\n# login headers\n\n  Cookie : a=1; b=2  \n  # another comment\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.x.y\n"
    assert vet.parse_auth_headers(raw) == [
        ("Cookie", "a=1; b=2"),
        ("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.x.y"),
    ]


def test_parse_auth_headers_splits_on_first_colon():
    assert vet.parse_auth_headers("X-Api-Key: part1:part2:part3\n") == [("X-Api-Key", "part1:part2:part3")]


@pytest.mark.parametrize("bad", [
    "Bad Name: val",
    "Bad_Name: val",
    ": val",
    "no-colon-here",
    "Cookie: a=1\rX-Evil: 2",
    "Cookie: a=1\r",
])
def test_parse_auth_headers_rejects_invalid_names_missing_colon_and_crlf(bad: str):
    with pytest.raises(ValueError):
        vet.parse_auth_headers(bad)


# --- zap_auth_properties ------------------------------------------------------


def test_zap_auth_properties_starts_at_index_1_and_escapes_properties_chars():
    props = vet.zap_auth_properties([
        ("Cookie", "a=1; b=2"),
        ("X-Special", r" val\x=y:z"),
    ])
    assert "replacer.full_list(0)" not in props
    assert "replacer.full_list(1).description=dast-auth-1" in props
    assert "replacer.full_list(1).enabled=true" in props
    assert "replacer.full_list(1).matchtype=REQ_HEADER" in props
    assert "replacer.full_list(1).matchstr=Cookie" in props
    assert "replacer.full_list(1).regex=false" in props
    assert "replacer.full_list(1).replacement=a\\=1; b\\=2" in props
    assert "replacer.full_list(2).matchstr=X-Special" in props
    assert "replacer.full_list(2).replacement=\\ val\\\\x\\=y\\:z" in props


def test_zap_auth_properties_empty_returns_empty_string():
    assert vet.zap_auth_properties([]) == ""


# --- dast_auth_prep_script ----------------------------------------------------


def test_dast_auth_prep_script_writes_nuclei_and_zap_files_without_logging_secrets(tmp_path: Path):
    script = tmp_path / "auth-prep.py"
    script.write_text(vet.dast_auth_prep_script(), encoding="utf-8")
    headers_in = tmp_path / "auth-headers.txt"
    headers_in.write_text(
        "# generated\nCookie: sid=s$ecret; role=admin\nAuthorization: Bearer tok=en$val\n",
        encoding="utf-8",
    )
    nuclei_out = tmp_path / "nuclei-headers.json"
    zap_out = tmp_path / "zap-auth.conf"

    proc = subprocess.run(
        [sys.executable, str(script), str(headers_in), str(nuclei_out), str(zap_out)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert json.loads(nuclei_out.read_text(encoding="utf-8")) == [
        "-H", "Cookie: sid=s$ecret; role=admin",
        "-H", "Authorization: Bearer tok=en$val",
    ]
    zap_text = zap_out.read_text(encoding="utf-8")
    assert "replacer.full_list(0)" not in zap_text
    assert "replacer.full_list(1).matchstr=Cookie" in zap_text
    assert "replacer.full_list(1).replacement=sid\\=s$ecret; role\\=admin" in zap_text
    assert "replacer.full_list(2).matchstr=Authorization" in zap_text
    assert "replacer.full_list(2).replacement=Bearer tok\\=en$val" in zap_text
    assert proc.stdout.strip() == "== auth headers: Cookie, Authorization"
    assert "s$ecret" not in proc.stdout and "tok=en$val" not in proc.stdout
    assert "s$ecret" not in proc.stderr and "tok=en$val" not in proc.stderr


def test_dast_auth_prep_script_rejects_malformed_headers_without_leaking_values(tmp_path: Path):
    script = tmp_path / "auth-prep.py"
    script.write_text(vet.dast_auth_prep_script(), encoding="utf-8")
    headers_in = tmp_path / "auth-headers.txt"
    headers_in.write_bytes(b"Cookie: s$ecret_val\rX-Evil: 1\n")
    nuclei_out = tmp_path / "nuclei-headers.json"
    zap_out = tmp_path / "zap-auth.conf"

    proc = subprocess.run(
        [sys.executable, str(script), str(headers_in), str(nuclei_out), str(zap_out)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert json.loads(nuclei_out.read_text(encoding="utf-8")) == []
    assert zap_out.read_text(encoding="utf-8") == ""
    assert "s$ecret_val" not in proc.stdout and "s$ecret_val" not in proc.stderr


# --- dast_scan ----------------------------------------------------------------


def test_dast_scan_with_auth_runs_auth_prep_python_nuclei_and_zap_configfile():
    for active in (False, True):
        script = vet.dast_scan("http://target:3000/", "marker-abc", active=active, has_auth=True)
        sh_check = subprocess.run(["sh", "-n"], input=script, capture_output=True, text=True, check=False)
        assert sh_check.returncode == 0, sh_check.stderr
        assert 'TARGET="${url%/}"' in script
        assert 'MARKER="$marker"' in script
        assert 'probe() { curl -sS -m 30 -H "X-Sandbox-Marker: $MARKER" "$@"; }' in script
        assert "timeout 120 sh /sandbox/auth.sh > /logs/auth-headers.txt 2> /logs/auth.log" in script
        assert "echo \"== auth exit $?\"" in script
        assert "python3 /sandbox/auth-prep.py /logs/auth-headers.txt /tmp/nuclei-headers.json /tmp/zap-auth.conf" in script
        assert "[ -s /tmp/zap-auth.conf ] && zap_auth=\"-configfile /tmp/zap-auth.conf\"" in script
        assert 'timeout "$rem" python3 -c' in script
        assert "subprocess.run(cmd)" in script
        assert "$zap_auth" in script
        assert script.index("/sandbox/auth.sh") < script.index("/sandbox/nuclei")


def test_dast_scan_without_auth_omits_all_auth_steps():
    script = vet.dast_scan("http://target:3000/", "marker-abc", active=False, has_auth=False)
    assert "auth.sh" not in script
    assert "auth-prep.py" not in script
    assert "zap-auth.conf" not in script
    assert "nuclei-headers.json" not in script
    assert "timeout \"$rem\" /sandbox/nuclei" in script


# --- auth_gap -----------------------------------------------------------------


def test_auth_gap_grades_auth_outcome():
    assert vet.auth_gap("", has_auth=False) is None
    assert vet.auth_gap("== auth exit 1\n", has_auth=False) is None
    assert vet.auth_gap("== auth exit 0\n== auth headers: Cookie, Authorization\n", has_auth=True) is None

    gap_nonzero = vet.auth_gap("== auth exit 22\n== auth headers: Cookie\n", has_auth=True)
    assert gap_nonzero is not None and "22" in gap_nonzero

    gap_missing_exit = vet.auth_gap("== auth headers: Cookie\n", has_auth=True)
    assert gap_missing_exit is not None

    gap_empty_headers = vet.auth_gap("== auth exit 0\n== auth headers: \n", has_auth=True)
    assert gap_empty_headers is not None and "header" in gap_empty_headers.lower()

    gap_missing_headers = vet.auth_gap("== auth exit 0\n", has_auth=True)
    assert gap_missing_headers is not None and "header" in gap_missing_headers.lower()


# --- cmd_dast with --auth-script ----------------------------------------------


def test_cmd_dast_with_auth_script_stages_files_copies_auth_log_only_and_succeeds(
    tmp_path: Path, src: Path, isolated: Path, fake_sandbox, _fake_templates: Path, _fake_nuclei: None,
    monkeypatch: pytest.MonkeyPatch,
):
    out = _pending_dast(tmp_path, src, isolated)
    auth_script = tmp_path / "login.sh"
    auth_script.write_text("#!/bin/sh\necho 'Cookie: sid=secret123'\n", encoding="utf-8")

    fake_sandbox(
        {
            "settings": {"web": {"start": "true", "port": 8000, "seed_url": "http://target:8000/"}, "image": False},
            "hosts": [], "leaks": [], "bypass_lookups": [], "bypass_connections": [],
            "logs": {"install.log": "== exit 0", "run.log": "", "scanner.log": ""},
            "tools_listed": False,
        },
        nuclei="",
        zap=json.dumps({"site": []}),
        scanner_log="== auth exit 0\n== auth headers: Cookie\n== nuclei exit 0\n== zap exit 0\n",
    )

    real_sandbox_py = vet.sandbox_py

    def sandbox_with_auth_logs(*args: str):
        res = real_sandbox_py(*args)
        if args and args[0] == "run":
            box = Path(args[1])
            (box / "logs" / "auth.log").write_text("login ok\n", encoding="utf-8")
            (box / "logs" / "auth-headers.txt").write_text("Cookie: sid=secret123\n", encoding="utf-8")
        return res

    monkeypatch.setattr(vet, "sandbox_py", sandbox_with_auth_logs)

    rc = vet.main(["dast", str(out), "--start", "true", "--port", "8000", "--auth-script", str(auth_script)])
    assert rc == 0

    sandbox_dir = out / "sandbox" / "sandbox-1" / "sandbox"
    assert (sandbox_dir / "auth.sh").read_text(encoding="utf-8") == auth_script.read_text(encoding="utf-8")
    assert (sandbox_dir / "auth-prep.py").is_file()
    assert "/sandbox/auth.sh" in (sandbox_dir / "scan.sh").read_text(encoding="utf-8")

    assert (out / "raw" / "dast-auth.log").read_text(encoding="utf-8") == "login ok\n"
    assert not (out / "raw" / "auth-headers.txt").exists()
    assert not (out / "raw" / "dast-auth-headers.txt").exists()

    summary = json.loads((out / "raw" / "dast-summary.json").read_text(encoding="utf-8"))
    assert summary["coverage_gaps"] == []


def test_cmd_dast_surfaces_auth_gap_when_auth_fails(
    tmp_path: Path, src: Path, isolated: Path, fake_sandbox, _fake_templates: Path, _fake_nuclei: None,
):
    out = _pending_dast(tmp_path, src, isolated)
    auth_script = tmp_path / "login.sh"
    auth_script.write_text("#!/bin/sh\nexit 7\n", encoding="utf-8")

    fake_sandbox(
        {
            "settings": {"web": {"start": "true", "port": 8000, "seed_url": "http://target:8000/"}, "image": False},
            "hosts": [], "leaks": [], "bypass_lookups": [], "bypass_connections": [],
            "logs": {"install.log": "== exit 0", "run.log": "", "scanner.log": ""},
            "tools_listed": False,
        },
        nuclei="",
        zap=json.dumps({"site": []}),
        scanner_log="== auth exit 7\n== auth headers: \n== nuclei exit 0\n== zap exit 0\n",
    )

    rc = vet.main(["dast", str(out), "--start", "true", "--port", "8000", "--auth-script", str(auth_script)])
    assert rc == 0

    summary = json.loads((out / "raw" / "dast-summary.json").read_text(encoding="utf-8"))
    assert any("7" in g for g in summary["coverage_gaps"])
    results = json.loads((out / "results.json").read_text(encoding="utf-8"))
    dast_res = next(r for r in results["results"] if r["check"] == "dast")
    assert dast_res["gap"] is True


def test_cmd_dast_rejects_missing_or_oversized_auth_script(
    tmp_path: Path, src: Path, isolated: Path, capsys: pytest.CaptureFixture[str],
):
    out = _pending_dast(tmp_path, src, isolated)

    missing = tmp_path / "does-not-exist.sh"
    assert vet.main(["dast", str(out), "--start", "true", "--port", "8000", "--auth-script", str(missing)]) == 2
    assert "vet:" in capsys.readouterr().err

    too_big = tmp_path / "huge.sh"
    too_big.write_bytes(b"#" * (vet.PENTEST_MAX_SCRIPT + 1))
    assert vet.main(["dast", str(out), "--start", "true", "--port", "8000", "--auth-script", str(too_big)]) == 2
    assert "vet:" in capsys.readouterr().err
