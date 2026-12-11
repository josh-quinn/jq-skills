"""Unit 9: the devcontainer check, the SBOM artifact and the LLM-sink semgrep rules."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import devcontainer  # noqa: E402
import vet  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "static"
RULES = Path(__file__).resolve().parents[1] / "rules" / "semgrep-llm.yaml"


# --- devcontainer ------------------------------------------------------------


def rules_of(path):
    return sorted({r["ruleId"] for r in devcontainer.scan(path)})


def test_a_devcontainer_that_runs_on_the_host_or_widens_the_container_is_reported():
    assert rules_of(FIXTURES / "devcontainer-bad") == [
        "devcontainer-docker-socket", "devcontainer-folder-open-task", "devcontainer-host-mount",
        "devcontainer-host-network", "devcontainer-initialize-command", "devcontainer-lifecycle-command",
        "devcontainer-privileged"]


def test_a_plain_devcontainer_is_clean():
    assert devcontainer.scan(FIXTURES / "devcontainer-ok") == []


def test_a_named_volume_is_not_a_host_mount():
    mounts = [r for r in devcontainer.scan(FIXTURES / "devcontainer-bad") if r["ruleId"] == "devcontainer-host-mount"]
    assert len(mounts) == 1 and ".ssh" in mounts[0]["message"]["text"]


def test_each_finding_names_its_file_and_line():
    [init] = [r for r in devcontainer.scan(FIXTURES / "devcontainer-bad") if r["ruleId"] == "devcontainer-initialize-command"]
    loc = init["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == ".devcontainer/devcontainer.json" and loc["region"]["startLine"] == 6


def test_a_file_that_is_not_json_is_a_finding_not_a_crash(tmp_path):
    (tmp_path / ".devcontainer").mkdir()
    (tmp_path / ".devcontainer" / "devcontainer.json").write_text("{ not json")
    assert rules_of(tmp_path) == ["devcontainer-unreadable"]


def test_comments_and_trailing_commas_do_not_hide_a_url_with_slashes(tmp_path):
    (tmp_path / ".devcontainer").mkdir()
    (tmp_path / ".devcontainer" / "devcontainer.json").write_text(
        '{"initializeCommand": "curl https://a.example/x // not a comment", // real comment\n}')
    assert rules_of(tmp_path) == ["devcontainer-initialize-command"]


@pytest.mark.parametrize("rule, severity", [
    ("devcontainer-initialize-command", "high"), ("devcontainer-folder-open-task", "high"),
    ("devcontainer-privileged", "high"), ("devcontainer-docker-socket", "high"),
    ("devcontainer-host-mount", "medium"), ("devcontainer-host-network", "medium"),
    ("devcontainer-lifecycle-command", "low"), ("devcontainer-unreadable", "low"),
])
def test_each_devcontainer_rule_is_graded_by_classify_data(rule, severity):
    f = vet.grade([vet.Finding("devcontainer", rule, vet.Severity.MEDIUM, "m", ".devcontainer/devcontainer.json")],
                  vet.load_config([]))[0][0]
    assert f.severity.value == severity


def test_the_devcontainer_check_runs_only_where_the_repo_has_one():
    config = vet.load_config([])
    check = config.checks["devcontainer"]
    assert check.stage == "static" and check.when == ("has_devcontainer",) and "has_devcontainer" in config.facts


def test_the_script_writes_sarif_vet_can_read(tmp_path):
    out = tmp_path / "devcontainer.sarif"
    assert devcontainer.main([str(FIXTURES / "devcontainer-bad"), str(out)]) == 0
    parsed = vet.parse_sarif(out, "devcontainer", FIXTURES / "devcontainer-bad")
    assert len(parsed.findings) >= 7


# --- sbom --------------------------------------------------------------------


MINIMAL_BOM = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
               "components": [{"type": "library", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"}]}


def test_a_cyclonedx_document_passes_and_makes_no_finding(tmp_path):
    path = tmp_path / "sbom.cdx.json"
    path.write_text(json.dumps(MINIMAL_BOM))
    parsed = vet.parse_cyclonedx(path, "sbom", tmp_path)
    assert parsed.findings == [] and parsed.gaps == ()


@pytest.mark.parametrize("doc", [{}, {"bomFormat": "SPDX"}, {"bomFormat": "CycloneDX"},
                                 {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": "x"}])
def test_a_document_that_is_not_a_bom_is_an_error(tmp_path, doc):
    path = tmp_path / "sbom.cdx.json"
    path.write_text(json.dumps(doc))
    with pytest.raises(ValueError, match="CycloneDX"):
        vet.parse_cyclonedx(path, "sbom", tmp_path)


def test_the_sbom_check_is_a_static_trivy_artifact_that_never_blocks():
    check = vet.load_config([]).checks["sbom"]
    assert check.stage == "static" and check.parse == "cyclonedx" and check.output == "sbom.cdx.json"
    assert "cyclonedx" in check.run and check.requires == ("trivy",)


# --- semgrep-llm -------------------------------------------------------------


def semgrep(target, tmp_path):
    """Scan a copy outside any `tests/` folder: semgrep skips those by default."""
    if shutil.which("uvx") is None:
        pytest.skip("uvx is not installed")
    shutil.copytree(target, tmp_path / "scan")
    target = tmp_path / "scan"
    done = subprocess.run(["uvx", "--offline", "-q", "semgrep@1.189.0", "scan", "--metrics=off", "--disable-version-check",
                           "--quiet", "--json", "--config", str(RULES), str(target)], capture_output=True, text=True)
    if done.returncode not in (0, 1) or not done.stdout:
        pytest.skip(f"semgrep 1.189.0 is not cached for offline use: {done.stderr[-200:]}")
    return json.loads(done.stdout)["results"]


def test_model_output_that_reaches_a_shell_or_eval_is_flagged_in_python_and_javascript(tmp_path):
    hits = {(Path(r["path"]).name, r["check_id"].split(".")[-1]) for r in semgrep(FIXTURES / "llm-sink", tmp_path)}
    assert ("app.py", "llm-output-to-exec") in hits and ("app.js", "llm-output-to-exec") in hits


def test_a_constant_eval_and_a_returned_reply_are_not_flagged(tmp_path):
    assert semgrep(FIXTURES / "llm-safe", tmp_path) == []


def test_the_llm_rules_are_a_semgrep_check_with_its_own_ruleset():
    check = vet.load_config([]).checks["semgrep-llm"]
    assert check.stage == "static" and "{vet}/rules/semgrep-llm.yaml" in check.run and "--metrics=off" in check.run
