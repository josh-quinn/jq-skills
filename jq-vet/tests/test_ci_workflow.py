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
        "dast_start": ("string", ""), "dast_port": ("string", ""), "ai_privacy": ("boolean", False),
        "ai_pentest": ("boolean", False), "fail_on": ("choice", "DO_NOT_USE")}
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
    for job in JOBS.values():
        limit = job["timeout-minutes"]
        assert isinstance(limit, int) or "inputs." in limit  # a number, or one the inputs choose
    assert "inputs.target" in WORKFLOW["concurrency"]["group"]


def test_the_job_may_run_longer_only_when_a_scan_or_pentest_was_asked_for():
    # DAST has its own 60 minute budget plus a 5 minute grace, and a pentest's rounds come after it:
    # a 60 minute job would be cut off in the middle of the scan.
    limit = next(iter(JOBS.values()))["timeout-minutes"]
    assert "inputs.dast" in limit and "inputs.ai_pentest" in limit and "60" in limit
    budget_minutes = (vet.DAST_BUDGET_SECONDS + vet.DAST_BUDGET_GRACE_SECONDS) // 60
    longer = int(re.search(r"&&\s*(\d+)\s*\|\|", limit).group(1))
    assert longer > budget_minutes + 25  # the scan, a pentest agent (25 min cap) and the rest of the job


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
    assert "--stage sandbox" in step_running('"$VET_PY" run')["run"]


def test_the_dast_scan_runs_only_when_the_person_starting_the_job_turns_it_on():
    assert step_running('"$VET_PY" dast')["if"] == "inputs.dast"
    assert "--stage dast" in step_running('"$VET_PY" run')["run"]


def test_each_optional_stage_is_added_only_when_its_input_is_on():
    script = step_running('"$VET_PY" run')["run"]
    for flag, var in (("--stage sandbox", "SANDBOX"), ("--stage privacy", "AI_PRIVACY")):
        [line] = [ln for ln in script.splitlines() if flag in ln]
        assert f'"${var}" = "true"' in line  # one line each, so one input can never switch on another's stage
    # the pentest needs the dast stage and the ai-pentest check, and no dast scan unless that was asked for
    assert 'if [ "$AI_PENTEST" = "true" ]; then' in script and "--enable ai-pentest" in script
    assert 'if [ "$DAST" != "true" ]; then args+=(--skip dast); fi' in script
    assert '"$DAST" = "true"' in script and "--stage dast" in script


def test_sandbox_and_dast_can_be_turned_on_in_the_same_run():
    inputs = WORKFLOW[True]["workflow_dispatch"]["inputs"]
    assert "sandbox" in inputs and "dast" in inputs
    assert not any("cannot run in the same job" in s.get("run", "") for s in STEPS)


# --- the AI checks (Claude Code) ----------------------------------------------------------


def agent_steps() -> list[dict]:
    return [s for s in STEPS if "run-agent.sh" in s.get("run", "")]


def test_two_steps_run_the_agent_each_only_when_its_input_is_on():
    privacy = step_running("run-agent.sh privacy-audit")
    pentest = step_running("run-agent.sh ai-pentest")
    assert privacy["if"] == "inputs.ai_privacy" and pentest["if"] == "inputs.ai_pentest"
    assert len(agent_steps()) == 2


def test_the_claude_credential_reaches_only_the_agent_steps_and_never_the_workflow_or_a_script():
    ref = re.compile(r"secrets\.CLAUDE_CODE_OAUTH_TOKEN")
    holders = [s for s in STEPS if any(ref.search(str(v)) for v in (s.get("env") or {}).values())]
    assert holders == agent_steps()
    assert not ref.search(json.dumps({k: v for k, v in WORKFLOW.items() if k != "jobs"}))
    assert not any(ref.search(s.get("run", "")) for s in STEPS)
    expression = "${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}"  # noqa: S105 - a workflow expression, not a credential
    assert all(s["env"]["CLAUDE_CODE_OAUTH_TOKEN"] == expression for s in agent_steps())


def test_no_other_secret_or_token_is_given_to_an_agent_step():
    for step in agent_steps():
        assert set(step["env"]) == {"CLAUDE_CODE_OAUTH_TOKEN", "JQ_VET_RUN", "JQ_SKILLS", "CLAUDE", "PYYAML"}, step["name"]
        assert "github.token" not in json.dumps(step) and "GITHUB_TOKEN" not in json.dumps(step)


def test_claude_code_is_installed_from_the_lockfile_at_one_version_with_scripts_off_then_the_one_script_run_by_hand():
    install = step_running("npm ci")
    assert install["if"] == "inputs.ai_privacy || inputs.ai_pentest"
    script = install["run"]
    assert "cd jq-skills/jq-vet/ci/claude-code" in script and "npm ci --ignore-scripts" in script
    assert "node node_modules/@anthropic-ai/claude-code/install.cjs" in script
    assert "npm install" not in script.replace("npm ci", "") and "curl" not in script and "@latest" not in script
    pkg = json.loads((CI / "claude-code" / "package.json").read_text())
    lock = json.loads((CI / "claude-code" / "package-lock.json").read_text())
    [(name, version)] = pkg["dependencies"].items()
    assert name == "@anthropic-ai/claude-code" and re.fullmatch(r"\d+\.\d+\.\d+", version)  # exact, no range
    locked = lock["packages"]
    assert locked[f"node_modules/{name}"]["version"] == version
    assert all("integrity" in v for k, v in locked.items() if k)  # every package, platform binaries included
    assert "npm ci" in WORKFLOW_TEXT and WORKFLOW_TEXT.index("npm ci") < WORKFLOW_TEXT.index("run-agent.sh")


def test_the_agent_steps_name_the_pinned_binary_and_the_run_folder_the_workflow_made():
    for step in agent_steps():
        assert step["env"]["JQ_VET_RUN"] == "${{ runner.temp }}/vet"
        assert step["env"]["CLAUDE"] == "${{ github.workspace }}/jq-skills/jq-vet/ci/claude-code/node_modules/.bin/claude"


def test_the_agent_steps_come_after_the_run_and_the_scans_and_before_the_report_is_written():
    order = [s.get("name", "") for s in STEPS]
    run = STEPS.index(step_running('"$VET_PY" run'))
    for step in agent_steps():
        assert STEPS.index(step) > run
    dast = STEPS.index(step_running('"$VET_PY" dast'))
    assert STEPS.index(step_running("run-agent.sh ai-pentest")) > dast  # a pentest after the scanners it adds to
    assert max(STEPS.index(s) for s in agent_steps()) < order.index(next(n for n in order if "job summary" in n))
