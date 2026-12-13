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


def step_running(needle: str, steps: list[dict] = STEPS) -> dict:
    [step] = [s for s in steps if needle in s.get("run", "")]
    return step


def test_only_a_person_can_start_it():
    assert list(WORKFLOW[True]) == ["workflow_dispatch"]  # YAML reads the key `on` as true
    inputs = WORKFLOW[True]["workflow_dispatch"]["inputs"]
    assert {k: (v["type"], v.get("default")) for k, v in inputs.items()} == {
        "target": ("string", None), "profile": ("choice", "ci"), "only": ("string", ""),
        "sandbox": ("boolean", False), "sandbox_install": ("string", ""),
        "sandbox_run": ("string", ""), "sandbox_timeout": ("string", ""),
        "dast": ("boolean", False), "dast_active": ("boolean", False),
        "dast_start": ("string", ""), "dast_port": ("string", ""),
        "dast_env": ("string", ""), "dast_compose_profile": ("string", ""), "dast_service": ("string", ""),
        "dast_strip_host_mounts": ("boolean", True), "dast_dind": ("boolean", False), "dast_auth": ("string", ""),
        "ai_privacy": ("boolean", False), "ai_pentest": ("boolean", False), "fail_on": ("choice", "DO_NOT_USE")}
    assert inputs["target"]["required"] is True
    assert inputs["profile"]["options"] == ["ci", "quick"]
    assert inputs["fail_on"]["options"] == [v.value for v in vet.Verdict]


def test_the_workflow_splits_into_five_secret_isolated_jobs():
    assert list(JOBS) == ["static", "dynamic", "ai-privacy", "ai-pentest", "report"]
    assert "needs" not in JOBS["static"]
    assert JOBS["dynamic"]["needs"] == ["static"]
    assert JOBS["dynamic"]["if"] == "${{ inputs.sandbox || inputs.dast }}"
    assert JOBS["ai-privacy"]["needs"] == ["static"]
    assert JOBS["ai-privacy"]["if"] == "${{ inputs.ai_privacy }}"
    assert JOBS["ai-pentest"]["needs"] == ["static", "dynamic"]
    assert JOBS["ai-pentest"]["if"] == "${{ !cancelled() && inputs.ai_pentest && needs.static.result == 'success' }}"
    assert JOBS["report"]["needs"] == ["static", "dynamic", "ai-privacy", "ai-pentest"]
    assert JOBS["report"]["if"] == "${{ !cancelled() && needs.static.result == 'success' }}"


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
    assert len(checkouts) == len(JOBS)
    for job in JOBS.values():
        job_checkouts = [s for s in job["steps"] if s.get("uses", "").startswith("actions/checkout@")]
        assert len(job_checkouts) == 1
        assert job_checkouts[0]["with"] == {
            "repository": "${{ env.JQ_SKILLS_REPO }}", "ref": "${{ env.JQ_SKILLS_SHA }}",
            "path": "jq-skills", "persist-credentials": False}
    assert re.fullmatch(r"[0-9a-f]{40}", WORKFLOW["env"]["JQ_SKILLS_SHA"])
    assert WORKFLOW_TEXT.count("JQ_SKILLS_SHA:") == 1  # one place holds the pin


def test_scanners_are_downloaded_at_pinned_versions_and_checked_before_use():
    scripts = [s["run"] for s in STEPS if "run" in s]
    assert not any(re.search(r"\|\s*(sudo\s+)?(ba|z|da)?sh\b", run) for run in scripts)  # no curl | sh
    downloads = [run for run in scripts if "curl" in run]
    assert len(downloads) == 2 and all("sha256sum -c" in run for run in downloads)
    env = WORKFLOW["env"]
    static_dl = [s["run"] for s in JOBS["static"]["steps"] if "curl" in s.get("run", "")]
    dynamic_dl = [s["run"] for s in JOBS["dynamic"]["steps"] if "curl" in s.get("run", "")]
    assert len(static_dl) == 1 and len(dynamic_dl) == 1
    for tool in ("SCORECARD", "OSV_SCANNER", "TRIVY"):
        assert re.fullmatch(r"\d+\.\d+\.\d+", env[f"{tool}_VERSION"])
        assert re.fullmatch(r"[0-9a-f]{64}", env[f"{tool}_SHA256"])
        assert f"${tool}_SHA256" in static_dl[0]
    assert "${TRIVY_SHA256}" in dynamic_dl[0] or "$TRIVY_SHA256" in dynamic_dl[0]
    assert re.fullmatch(r"pyyaml==[\d.]+", env["PYYAML"]) and re.fullmatch(r"[\d.]+", env["UV_VERSION"])


def test_the_github_token_reaches_only_the_step_that_runs_scorecard():
    holders = [s for s in STEPS if any(TOKEN_RE.search(str(v)) for v in (s.get("env") or {}).values())]
    assert holders == [step_running('"$VET_PY" run', JOBS["static"]["steps"])]
    assert not TOKEN_RE.search(json.dumps({k: v for k, v in WORKFLOW.items() if k != "jobs"}))
    for name, job in JOBS.items():
        if name != "static":
            assert not TOKEN_RE.search(json.dumps(job))
            assert "GITHUB_TOKEN" not in json.dumps(job)
    assert vet.load_config([]).checks["scorecard"].env == ("GITHUB_TOKEN",)  # vet.py gives it to scorecard alone


def test_dynamic_and_report_jobs_hold_zero_secrets_and_report_runs_no_target_code():
    for name in ("dynamic", "report"):
        dumped = json.dumps(JOBS[name])
        assert "github.token" not in dumped
        assert "GITHUB_TOKEN" not in dumped
        assert "secrets." not in dumped
    report_runs = "\n".join(s.get("run", "") for s in JOBS["report"]["steps"])
    for forbidden in ("hydrate", "sandbox", "dast", "pentest", "run-agent.sh", "npm ci"):
        assert forbidden not in report_runs


def test_the_job_times_out_and_runs_once_per_target_at_a_time():
    for job in JOBS.values():
        limit = job["timeout-minutes"]
        assert isinstance(limit, int) or "inputs." in limit  # a number, or one the inputs choose
    assert "inputs.target" in WORKFLOW["concurrency"]["group"]


def test_the_job_may_run_longer_only_when_a_scan_or_pentest_was_asked_for():
    # DAST has its own 60 minute budget plus a 5 minute grace, and pentest runs in its own 90 min job.
    assert JOBS["static"]["timeout-minutes"] == 60
    assert JOBS["ai-privacy"]["timeout-minutes"] == 45
    assert JOBS["ai-pentest"]["timeout-minutes"] == 90
    assert JOBS["report"]["timeout-minutes"] == 15
    limit = JOBS["dynamic"]["timeout-minutes"]
    assert "inputs.dast" in limit and "60" in limit
    budget_minutes = (vet.DAST_BUDGET_SECONDS + vet.DAST_BUDGET_GRACE_SECONDS) // 60
    longer = int(re.search(r"&&\s*(\d+)\s*\|\|", limit).group(1))
    assert longer > budget_minutes


def test_the_artifact_and_summary_are_the_report_never_the_cloned_source():
    uploads = {s["with"]["name"]: s for s in STEPS if s.get("uses", "").startswith("actions/upload-artifact@")}
    assert set(uploads) == {"jq-vet-static", "jq-vet-dynamic", "jq-vet-ai-privacy", "jq-vet-ai-pentest", "jq-vet-report"}
    for name, upload in uploads.items():
        assert upload["if"] == "always()", name
        assert "source" not in upload["with"]["path"], name

    assert uploads["jq-vet-static"]["with"]["retention-days"] == 1
    assert uploads["jq-vet-static"]["with"]["path"].splitlines() == [
        "${{ runner.temp }}/vet/report.md", "${{ runner.temp }}/vet/results.json", "${{ runner.temp }}/vet/raw/"]

    assert uploads["jq-vet-dynamic"]["with"]["retention-days"] == 1
    assert uploads["jq-vet-dynamic"]["with"]["if-no-files-found"] == "ignore"
    assert uploads["jq-vet-dynamic"]["with"]["path"] == "${{ runner.temp }}/stage/raw"
    dyn_stage = next(s["run"] for s in JOBS["dynamic"]["steps"] if "Stage dynamic" in s.get("name", ""))
    for item in ("sandbox-summary.json", "sandbox-report.md", "dast-summary.json", "dast-report.md",
                 "dast-sandbox-report.md", "dast-logs",
                 "dast-auth.log", "nuclei.jsonl", "nuclei.sarif", "zap.json", "zap-plus.json",
                 "zap-coverage.json", "trivy-image.sarif", "zap-evidence"):
        assert item in dyn_stage

    assert uploads["jq-vet-ai-privacy"]["with"]["retention-days"] == 1
    assert uploads["jq-vet-ai-privacy"]["with"]["if-no-files-found"] == "ignore"
    assert uploads["jq-vet-ai-privacy"]["with"]["path"] == "${{ runner.temp }}/stage/raw"
    priv_stage = next(s["run"] for s in JOBS["ai-privacy"]["steps"] if "Stage AI privacy" in s.get("name", ""))
    assert "privacy-audit.json" in priv_stage and "privacy-audit" in priv_stage

    assert uploads["jq-vet-ai-pentest"]["with"]["retention-days"] == 1
    assert uploads["jq-vet-ai-pentest"]["with"]["if-no-files-found"] == "ignore"
    assert uploads["jq-vet-ai-pentest"]["with"]["path"] == "${{ runner.temp }}/stage/raw"
    pen_stage = next(s["run"] for s in JOBS["ai-pentest"]["steps"] if "Stage AI pentest" in s.get("name", ""))
    assert "ai-pentest.json" in pen_stage and "pentest" in pen_stage

    assert uploads["jq-vet-report"]["with"]["retention-days"] == 14
    assert uploads["jq-vet-report"]["with"]["path"].splitlines() == [
        "${{ runner.temp }}/vet/report.md", "${{ runner.temp }}/vet/results.json", "${{ runner.temp }}/vet/raw/"]

    report_steps = JOBS["report"]["steps"]
    downloads = {s["with"]["name"]: s for s in report_steps if s.get("uses", "").startswith("actions/download-artifact@")}
    assert downloads["jq-vet-static"]["with"]["path"] == "${{ runner.temp }}/vet"
    for name, cond in (("jq-vet-dynamic", "inputs.sandbox || inputs.dast"),
                       ("jq-vet-ai-privacy", "inputs.ai_privacy"),
                       ("jq-vet-ai-pentest", "inputs.ai_pentest")):
        assert downloads[name]["if"] == cond
        assert downloads[name]["continue-on-error"] is True
        assert downloads[name]["with"]["path"] == "${{ runner.temp }}/vet/raw"

    finish_write = step_running('"$VET_PY" finish "$RUNNER_TEMP/vet"\n', report_steps)
    finish_fail = step_running('--fail-on "$FAIL_ON"', report_steps)
    summary = step_running("GITHUB_STEP_SUMMARY", report_steps)
    assert summary["if"] == "always()" and "/vet/report.md" in summary["run"]
    assert report_steps.index(finish_write) < report_steps.index(summary)
    assert report_steps.index(finish_write) < report_steps.index(uploads["jq-vet-report"])
    assert report_steps.index(uploads["jq-vet-report"]) < report_steps.index(finish_fail)


def test_jobs_hydrate_from_static_artifact_before_running_dynamic_or_ai_checks():
    for name in ("dynamic", "ai-privacy", "ai-pentest"):
        steps = JOBS[name]["steps"]
        dl = next(s for s in steps if s.get("uses", "").startswith("actions/download-artifact@"))
        assert dl["with"]["name"] == "jq-vet-static"
        assert dl["with"]["path"] == "${{ runner.temp }}/vet"
        hyd = step_running('"$VET_PY" hydrate', steps)
        assert steps.index(dl) < steps.index(hyd)


def test_the_sandbox_runs_only_when_the_person_starting_the_job_turns_it_on():
    dyn_steps = JOBS["dynamic"]["steps"]
    box = step_running('"$VET_PY" sandbox', dyn_steps)
    assert box["if"] == "inputs.sandbox"
    assert dyn_steps.index(step_running('"$VET_PY" hydrate', dyn_steps)) < dyn_steps.index(box)
    assert box["env"] == {
        "SANDBOX_INSTALL": "${{ inputs.sandbox_install }}",
        "SANDBOX_RUN": "${{ inputs.sandbox_run }}",
        "SANDBOX_TIMEOUT": "${{ inputs.sandbox_timeout }}",
    }
    assert "--install" in box["run"] and "--timeout" in box["run"]
    assert "--stage sandbox" in step_running('"$VET_PY" run')["run"]


def test_the_sandbox_step_forwards_install_and_run_under_strict_bash(tmp_path):
    box = step_running('"$VET_PY" sandbox', JOBS["dynamic"]["steps"])
    bindir = tmp_path / "bin"
    bindir.mkdir()
    uv = bindir / "uv"
    uv.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
    uv.chmod(0o755)
    base = {"PATH": f"{bindir}:/usr/bin:/bin", "RUNNER_TEMP": str(tmp_path),
            "VET_PY": "vet.py", "PYYAML": "pyyaml==6.0.3",
            "SANDBOX_INSTALL": "", "SANDBOX_RUN": "", "SANDBOX_TIMEOUT": ""}
    empty = subprocess.run(["bash", "-euo", "pipefail", "-c", box["run"]],
                           env=base, capture_output=True, text=True, check=True)
    assert empty.stdout.splitlines()[9:] == ["sandbox", f"{tmp_path}/vet", "--profile", "work"]

    full = subprocess.run(["bash", "-euo", "pipefail", "-c", box["run"]], env={
        **base, "SANDBOX_INSTALL": "go build ./cmd/api",
        "SANDBOX_RUN": "api --version\napi --help\n", "SANDBOX_TIMEOUT": "300",
    }, capture_output=True, text=True, check=True)
    assert full.stdout.splitlines()[9:] == [
        "sandbox", f"{tmp_path}/vet", "--profile", "work",
        "--install", "go build ./cmd/api", "--timeout", "300",
        "--run", "api --version", "--run", "api --help",
    ]


def test_the_dast_scan_runs_only_when_the_person_starting_the_job_turns_it_on():
    dyn_steps = JOBS["dynamic"]["steps"]
    hydrate = step_running('"$VET_PY" hydrate', dyn_steps)
    dast = step_running('"$VET_PY" dast', dyn_steps)
    assert hydrate.get("id") == "hydrate"
    assert dast["if"] == "${{ !cancelled() && steps.hydrate.outcome == 'success' && inputs.dast }}"
    assert dyn_steps.index(hydrate) < dyn_steps.index(dast)
    assert "--stage dast" in step_running('"$VET_PY" run')["run"]
    assert dast["env"] == {
        "DAST_ACTIVE": "${{ inputs.dast_active }}",
        "DAST_START": "${{ inputs.dast_start }}",
        "DAST_PORT": "${{ inputs.dast_port }}",
        "DAST_ENV": "${{ inputs.dast_env }}",
        "DAST_COMPOSE_PROFILE": "${{ inputs.dast_compose_profile }}",
        "DAST_SERVICE": "${{ inputs.dast_service }}",
        "DAST_STRIP_HOST_MOUNTS": "${{ inputs.dast_strip_host_mounts }}",
        "DAST_DIND": "${{ inputs.dast_dind }}",
        "DAST_AUTH": "${{ inputs.dast_auth }}",
    }
    script = dast["run"]
    for flag in ("--env", "--compose-profile", "--service", "--strip-host-mounts", "--dind", "--auth-script"):
        assert flag in script


def test_the_dast_step_parses_empty_and_populated_inputs_under_strict_bash(tmp_path):
    dast = step_running('"$VET_PY" dast', JOBS["dynamic"]["steps"])
    bindir = tmp_path / "bin"
    bindir.mkdir()
    uv = bindir / "uv"
    uv.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
    uv.chmod(0o755)
    base = {"PATH": f"{bindir}:/usr/bin:/bin", "RUNNER_TEMP": str(tmp_path),
            "VET_PY": "vet.py", "PYYAML": "pyyaml==6.0.3",
            "DAST_ACTIVE": "false", "DAST_START": "", "DAST_PORT": "", "DAST_ENV": "",
            "DAST_COMPOSE_PROFILE": "", "DAST_SERVICE": "", "DAST_STRIP_HOST_MOUNTS": "false",
            "DAST_DIND": "false", "DAST_AUTH": ""}
    empty = subprocess.run(["bash", "-euo", "pipefail", "-c", dast["run"]],
                           env=base, capture_output=True, text=True, check=True)
    assert empty.stdout.splitlines()[-2:] == ["dast", f"{tmp_path}/vet"]

    full = subprocess.run(["bash", "-euo", "pipefail", "-c", dast["run"]], env={
        **base, "DAST_ACTIVE": "true", "DAST_START": "npm start", "DAST_PORT": "3000",
        "DAST_ENV": "A=1\n\nB=two words\n", "DAST_COMPOSE_PROFILE": "dev, staging\nprod",
        "DAST_SERVICE": "web", "DAST_STRIP_HOST_MOUNTS": "true", "DAST_DIND": "true",
        "DAST_AUTH": "#!/bin/sh\necho X-Auth: ok",
    }, capture_output=True, text=True, check=True)
    assert full.stdout.splitlines()[9:] == [
        "dast", f"{tmp_path}/vet", "--active", "--start", "npm start", "--port", "3000",
        "--env", "A=1", "--env", "B=two words",
        "--compose-profile", "dev", "--compose-profile", "staging", "--compose-profile", "prod",
        "--service", "web", "--strip-host-mounts", "--dind", "--auth-script", f"{tmp_path}/dast-auth.sh",
    ]
    assert (tmp_path / "dast-auth.sh").read_text(encoding="utf-8") == "#!/bin/sh\necho X-Auth: ok\n"


def test_each_optional_stage_is_added_only_when_its_input_is_on():
    script = step_running('"$VET_PY" run')["run"]
    for flag, var in (("--stage sandbox", "SANDBOX"), ("--stage privacy", "AI_PRIVACY")):
        [line] = [ln for ln in script.splitlines() if flag in ln]
        assert f'"${var}" = "true"' in line  # one line each, so one input can never switch on another's stage
    # the pentest needs the dast stage and the ai-pentest check, and no dast scan unless that was asked for
    assert 'if [ "$AI_PENTEST" = "true" ]; then' in script and "--enable ai-pentest" in script
    assert 'if [ "$DAST" != "true" ]; then args+=(--skip dast); fi' in script
    assert '"$DAST" = "true"' in script and "--stage dast" in script


def test_the_static_step_forwards_only_when_set_under_strict_bash(tmp_path):
    static = step_running('"$VET_PY" run')
    assert static["env"]["ONLY"] == "${{ inputs.only }}"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    uv = bindir / "uv"
    uv.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
    uv.chmod(0o755)
    base = {
        "PATH": f"{bindir}:/usr/bin:/bin", "RUNNER_TEMP": str(tmp_path),
        "VET_PY": "vet.py", "PYYAML": "pyyaml==6.0.3",
        "TARGET": "https://github.com/org/repo", "PROFILE": "ci", "ONLY": "",
        "SANDBOX": "false", "DAST": "false", "AI_PRIVACY": "false", "AI_PENTEST": "false",
        "GITHUB_TOKEN": "tok",
    }
    empty = subprocess.run(["bash", "-euo", "pipefail", "-c", static["run"]],
                           env=base, capture_output=True, text=True, check=True)
    assert empty.stdout.splitlines()[9:] == [
        "run", "https://github.com/org/repo", "--profile", "ci", "--out", f"{tmp_path}/vet",
    ]
    only_dast = subprocess.run(["bash", "-euo", "pipefail", "-c", static["run"]], env={
        **base, "ONLY": "dast", "DAST": "true",
    }, capture_output=True, text=True, check=True)
    assert only_dast.stdout.splitlines()[9:] == [
        "run", "https://github.com/org/repo", "--profile", "ci", "--out", f"{tmp_path}/vet",
        "--only", "dast", "--stage", "dast",
    ]


def test_sandbox_and_dast_can_be_turned_on_in_the_same_run():
    inputs = WORKFLOW[True]["workflow_dispatch"]["inputs"]
    assert "sandbox" in inputs and "dast" in inputs
    assert not any("cannot run in the same job" in s.get("run", "") for s in STEPS)


# --- the AI checks (Claude Code) ----------------------------------------------------------


def agent_steps() -> list[dict]:
    return [s for s in STEPS if "run-agent.sh" in s.get("run", "")]


def test_two_steps_run_the_agent_each_only_when_its_input_is_on():
    privacy = step_running("run-agent.sh privacy-audit", JOBS["ai-privacy"]["steps"])
    pentest = step_running("run-agent.sh ai-pentest", JOBS["ai-pentest"]["steps"])
    assert "inputs.ai_privacy" in JOBS["ai-privacy"]["if"]
    assert "inputs.ai_pentest" in JOBS["ai-pentest"]["if"]
    assert len(agent_steps()) == 2
    assert privacy and pentest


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
    for job_name in ("ai-privacy", "ai-pentest"):
        steps = JOBS[job_name]["steps"]
        install = step_running("npm ci", steps)
        agent = step_running("run-agent.sh", steps)
        script = install["run"]
        assert "cd jq-skills/jq-vet/ci/claude-code" in script and "npm ci --ignore-scripts" in script
        assert "node node_modules/@anthropic-ai/claude-code/install.cjs" in script
        assert "npm install" not in script.replace("npm ci", "") and "curl" not in script and "@latest" not in script
        assert steps.index(install) < steps.index(agent)
    pkg = json.loads((CI / "claude-code" / "package.json").read_text())
    lock = json.loads((CI / "claude-code" / "package-lock.json").read_text())
    [(name, version)] = pkg["dependencies"].items()
    assert name == "@anthropic-ai/claude-code" and re.fullmatch(r"\d+\.\d+\.\d+", version)  # exact, no range
    locked = lock["packages"]
    assert locked[f"node_modules/{name}"]["version"] == version
    assert all("integrity" in v for k, v in locked.items() if k)  # every package, platform binaries included


def test_the_agent_steps_name_the_pinned_binary_and_the_run_folder_the_workflow_made():
    for step in agent_steps():
        assert step["env"]["JQ_VET_RUN"] == "${{ runner.temp }}/vet"
        assert step["env"]["CLAUDE"] == "${{ github.workspace }}/jq-skills/jq-vet/ci/claude-code/node_modules/.bin/claude"


def test_the_agent_steps_come_after_the_run_and_the_scans_and_before_the_report_is_written():
    assert "static" in JOBS["ai-privacy"]["needs"]
    assert "static" in JOBS["ai-pentest"]["needs"] and "dynamic" in JOBS["ai-pentest"]["needs"]
    assert set(JOBS["report"]["needs"]) == {"static", "dynamic", "ai-privacy", "ai-pentest"}
    for job_name in ("ai-privacy", "ai-pentest"):
        steps = JOBS[job_name]["steps"]
        assert steps.index(step_running('"$VET_PY" hydrate', steps)) < steps.index(step_running("run-agent.sh", steps))
