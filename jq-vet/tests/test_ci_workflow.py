"""The hardening rules of the CI workflow template (ADR 0008), checked without network or Docker.
A change that breaks one of these rules fails here before it reaches a runner."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

CI = Path(__file__).resolve().parents[1] / "ci"
WORKFLOW_TEXT = (CI / "vet.yml").read_text(encoding="utf-8")
WORKFLOW = yaml.safe_load(WORKFLOW_TEXT)
JOBS = WORKFLOW["jobs"]
STEPS = [step for job in JOBS.values() for step in job["steps"]]
TOKEN_RE = re.compile(r"\$\{\{\s*(github\.token|secrets\.GITHUB_TOKEN)\s*\}\}")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import vet  # noqa: E402


def step_running(needle: str) -> dict:
    [step] = [s for s in STEPS if needle in s.get("run", "")]
    return step


def test_only_a_person_can_start_it():
    assert list(WORKFLOW[True]) == ["workflow_dispatch"]  # YAML reads the key `on` as true
    inputs = WORKFLOW[True]["workflow_dispatch"]["inputs"]
    assert {k: (v["type"], v.get("default")) for k, v in inputs.items()} == {
        "target": ("string", None), "profile": ("choice", "ci"), "sandbox": ("boolean", False),
        "sandbox_run": ("string", ""), "dast": ("boolean", False), "dast_active": ("boolean", False),
        "dast_start": ("string", ""), "dast_port": ("string", ""), "fail_on": ("choice", "DO_NOT_USE")}
    assert inputs["target"]["required"] is True
    assert inputs["profile"]["options"] == ["ci", "quick"]
    assert inputs["fail_on"]["options"] == [v.value for v in vet.Verdict]


def test_the_token_has_no_permissions_but_reading_contents():
    assert WORKFLOW["permissions"] == {}
    assert all(job["permissions"] == {"contents": "read"} for job in JOBS.values())


def test_every_action_is_pinned_to_a_full_commit_sha_with_its_version():
    uses = [line.strip() for line in WORKFLOW_TEXT.splitlines() if re.match(r"\s*(-\s+)?uses:", line)]
    assert len(uses) == sum("uses" in s for s in STEPS) > 0
    for line in uses:
        assert re.fullmatch(r"(-\s+)?uses: [\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+(\.\d+)*", line), line


def test_no_expression_is_expanded_inside_a_script():
    for step in STEPS:
        assert "${{" not in step.get("run", ""), step.get("name")


def test_the_target_is_checked_before_any_step_uses_it():
    check = STEPS.index(next(s for s in STEPS if s.get("id") == "target"))
    assert check == 0
    assert all(s.get("env", {}).get("TARGET") is None for s in STEPS[1:] if "uses" in s)


@pytest.mark.parametrize("target, ok", [
    ("https://github.com/shaharia-lab/slackcli", True),
    ("https://github.com/owner/name.git", True),
    ("https://github.com/owner/name/", True),
    ("https://gitlab.com/owner/name", True),
    ("https://codeberg.org/owner/name", True),
    ("http://github.com/owner/name", False),
    ("https://evil.example/owner/name", False),
    ("https://github.com.evil.example/owner/name", False),
    ("https://github.com/owner", False),
    ("https://github.com/owner/name/tree/main", False),
    ("https://github.com/owner/name\nhttps://evil.example/x/y", False),
    ("https://github.com/owner/name;id", False),
    ("https://github.com/owner/na me", False),
    ("git@github.com:owner/name.git", False),
    ("--upload-pack=touch /tmp/x", False),
    ("/home/runner/work", False),
    ("", False),
])
def test_the_target_check_accepts_only_a_repository_url_on_a_known_forge(target, ok):
    script = next(s for s in STEPS if s.get("id") == "target")["run"]
    proc = subprocess.run(["bash", "-c", script], env={"TARGET": target, "PATH": "/usr/bin:/bin"},
                          capture_output=True, text=True)
    assert (proc.returncode == 0) is ok, proc.stdout


def test_jq_skills_is_the_only_checkout_at_one_pinned_sha_without_credentials():
    checkouts = [s for s in STEPS if s.get("uses", "").startswith("actions/checkout@")]
    assert len(checkouts) == 1
    assert checkouts[0]["with"] == {"repository": "${{ env.JQ_SKILLS_REPO }}", "ref": "${{ env.JQ_SKILLS_SHA }}",
                                    "path": "jq-skills", "persist-credentials": False}
    assert re.fullmatch(r"[0-9a-f]{40}", WORKFLOW["env"]["JQ_SKILLS_SHA"])
    assert WORKFLOW_TEXT.count("JQ_SKILLS_SHA:") == 1  # one place holds the pin


def test_scanners_are_downloaded_at_pinned_versions_and_checked_before_use():
    scripts = [s["run"] for s in STEPS if "run" in s]
    assert not any(re.search(r"\|\s*(sudo\s+)?(ba|z|da)?sh\b", run) for run in scripts)  # no curl | sh
    downloads = [run for run in scripts if "curl" in run]
    assert downloads and all("sha256sum -c" in run for run in downloads)
    env = WORKFLOW["env"]
    for tool in ("SCORECARD", "OSV_SCANNER", "TRIVY"):
        assert re.fullmatch(r"\d+\.\d+\.\d+", env[f"{tool}_VERSION"])
        assert re.fullmatch(r"[0-9a-f]{64}", env[f"{tool}_SHA256"])
        assert f"${tool}_SHA256" in downloads[0]
    assert re.fullmatch(r"pyyaml==[\d.]+", env["PYYAML"]) and re.fullmatch(r"[\d.]+", env["UV_VERSION"])


def test_the_github_token_reaches_only_the_step_that_runs_scorecard():
    holders = [s for s in STEPS if any(TOKEN_RE.search(str(v)) for v in (s.get("env") or {}).values())]
    assert holders == [step_running('"$VET_PY" run')]
    assert not TOKEN_RE.search(json.dumps({k: v for k, v in WORKFLOW.items() if k != "jobs"}))
    assert vet.load_config([]).checks["scorecard"].env == ("GITHUB_TOKEN",)  # vet.py gives it to scorecard alone


def test_the_job_times_out_and_runs_once_per_target_at_a_time():
    assert all(isinstance(job["timeout-minutes"], int) for job in JOBS.values())
    assert "inputs.target" in WORKFLOW["concurrency"]["group"]


def test_the_artifact_and_summary_are_the_report_never_the_cloned_source():
    [upload] = [s for s in STEPS if s.get("uses", "").startswith("actions/upload-artifact@")]
    assert upload["if"] == "always()"
    assert upload["with"]["path"].splitlines() == ["${{ runner.temp }}/vet/report.md", "${{ runner.temp }}/vet/results.json",
                                              "${{ runner.temp }}/vet/raw/"]
    assert upload["with"]["retention-days"] == 14
    summary = step_running("GITHUB_STEP_SUMMARY")
    assert summary["if"] == "always()" and "/vet/report.md" in summary["run"]


def test_the_sandbox_runs_only_when_the_person_starting_the_job_turns_it_on():
    assert step_running('"$VET_PY" sandbox')["if"] == "inputs.sandbox"
    assert "ci/sandbox.yaml" in step_running('"$VET_PY" run')["run"]


def test_the_dast_scan_runs_only_when_the_person_starting_the_job_turns_it_on():
    assert step_running('"$VET_PY" dast')["if"] == "inputs.dast"
    assert "ci/dast.yaml" in step_running('"$VET_PY" run')["run"]


def test_sandbox_and_dast_together_are_refused_before_anything_runs():
    # Each adds its own stage by replacing the ci/quick profile's stage list (vet.py's config
    # layers are not additive for a list value), so stacking both --config files would silently
    # drop one. Refuse the combination instead of running it wrong.
    guard = next(s for s in STEPS if "SANDBOX" in s.get("env", {}) and "DAST" in s.get("env", {})
                and "exit 1" in s.get("run", ""))
    assert STEPS.index(guard) < STEPS.index(step_running('"$VET_PY" run'))
    proc = subprocess.run(["bash", "-c", guard["run"]], env={"SANDBOX": "true", "DAST": "true", "PATH": "/usr/bin:/bin"},
                          capture_output=True, text=True)
    assert proc.returncode != 0 and proc.stdout.startswith("::error::") and "sandbox" in proc.stdout and "dast" in proc.stdout
    for sandbox, dast in (("true", "false"), ("false", "true"), ("false", "false")):
        ok = subprocess.run(["bash", "-c", guard["run"]], env={"SANDBOX": sandbox, "DAST": dast, "PATH": "/usr/bin:/bin"},
                            capture_output=True, text=True)
        assert ok.returncode == 0


def write_committed_target(tmp_path, monkeypatch, *files: tuple[str, str]) -> Path:
    monkeypatch.setenv("TOOLS_CONFIG", str(tmp_path / "jq-tools"))
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    (tmp_path / "docker").write_text("#!/bin/sh\n")
    (tmp_path / "docker").chmod(0o755)
    src = tmp_path / "target"
    src.mkdir()
    for name, text in files:
        (src / name).write_text(text)
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-C", str(src)]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "x"], check=True)
    return src


@pytest.mark.parametrize("profile", ["ci", "quick"])
def test_the_sandbox_layer_leaves_only_the_sandbox_for_vet_py_sandbox(tmp_path, monkeypatch, capsys, profile):
    src = write_committed_target(tmp_path, monkeypatch, ("package.json", "{}"))
    assert vet.main(["run", str(src), "--dry-run", "--json", "--profile", profile, "--config", str(CI / "sandbox.yaml")]) == 0
    plan = json.loads(capsys.readouterr().out)["plan"]
    assert [p["check"] for p in plan if p["status"] == "PENDING"] == ["sandbox"]


@pytest.mark.parametrize("profile", ["ci", "quick"])
def test_the_dast_layer_leaves_only_dast_for_vet_py_dast(tmp_path, monkeypatch, capsys, profile):
    src = write_committed_target(tmp_path, monkeypatch, ("index.html", "<html></html>"))
    assert vet.main(["run", str(src), "--dry-run", "--json", "--profile", profile, "--config", str(CI / "dast.yaml")]) == 0
    plan = json.loads(capsys.readouterr().out)["plan"]
    assert [p["check"] for p in plan if p["status"] == "PENDING"] == ["dast"]
