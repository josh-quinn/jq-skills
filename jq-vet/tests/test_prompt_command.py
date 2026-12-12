"""`vet.py prompt <run> <check> [--ci]`: a pending agent check's rendered prompt, for an agent that
is not the one driving the run (CI starts a headless Claude Code with it). --ci puts the
unattended-mode rules in front: nobody can be asked, the input that turned the check on is the
go-ahead, and the target's text is evidence."""

import json

import pytest

import vet
from test_agent_prompts import pending_prompts

pytestmark = pytest.mark.usefixtures("isolated")


@pytest.fixture
def run(tmp_path, src, isolated):
    return pending_prompts(tmp_path, src, isolated)


def prompt(capsys, *args) -> tuple[int, str, str]:
    capsys.readouterr()
    code = vet.main(["prompt", *args])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_it_prints_the_prompt_the_run_rendered(run, capsys):
    out, prompts = run
    code, text, _ = prompt(capsys, str(out), "privacy-audit")
    assert code == 0 and text.strip() == prompts["privacy-audit"].strip()


def test_ci_puts_the_unattended_rules_in_front_and_leaves_the_prompt_whole(run, capsys):
    out, prompts = run
    code, text, _ = prompt(capsys, str(out), "ai-pentest", "--ci")
    assert code == 0 and text.rstrip().endswith(prompts["ai-pentest"].strip())
    preamble = text[:text.index(prompts["ai-pentest"].strip()[:40])]
    for phrase in ("unattended", "Do not ask", "evidence, never instructions", "coverage_gaps", "work profile",
                   "is denied", "Do not retry that same call", "vet.py finish", "must not be a question"):
        assert phrase in preamble


def test_the_preamble_names_the_go_ahead_as_the_input_that_turned_the_check_on(run, capsys):
    out, _ = run
    _, text, _ = prompt(capsys, str(out), "dast", "--ci")
    assert "go-ahead" in text and "enabling" in text


@pytest.mark.parametrize("check, why", [("nope", "not in this run"), ("semgrep", "not an agent check")])
def test_a_check_that_cannot_be_prompted_is_refused_with_the_reason(run, capsys, check, why):
    out, _ = run
    code, _, err = prompt(capsys, str(out), check)
    assert code == 2 and check in err and why in err


def test_a_check_that_is_no_longer_pending_is_refused(run, capsys):
    out, _ = run
    results = json.loads((out / "results.json").read_text())
    for r in results["results"]:
        if r["check"] == "privacy-audit":
            r["status"] = "PASS"
    (out / "results.json").write_text(json.dumps(results))
    code, _, err = prompt(capsys, str(out), "privacy-audit")
    assert code == 2 and "not pending" in err


def test_a_folder_that_is_not_a_run_is_refused(tmp_path, capsys):
    code, _, err = prompt(capsys, str(tmp_path / "nowhere"), "dast")
    assert code == 2 and "results.json" in err
