"""The prompts a driving agent follows: a command they name must work when copied. The `{out}` of
a check is its raw/ folder (where outputs land), but `vet.py dast`, `pentest`, `finish` and
`sandbox` take the run folder, one level up: a prompt that gives them `{out}` sends the agent to a
folder with no results.json. An unattended CI agent follows the prompt literally, so this is tested."""

import json
import re
from pathlib import Path

import pytest

import vet
from test_vet import snapshot, stub, write

pytestmark = pytest.mark.usefixtures("isolated")
VET_COMMAND = re.compile(r"vet\.py (dast|pentest|finish|sandbox) (\S+)")


def pending_prompts(tmp_path, src, isolated) -> tuple[Path, dict[str, str]]:
    stub(isolated, "docker", "exit 0")
    write(src, "index.html", "<html></html>")
    snapshot(src)
    out = tmp_path / "out"
    assert vet.main(["run", str(src), "--out", str(out), "--profile", "deep",
                     "--enable", "ai-pentest,security-audit"]) == 0
    results = json.loads((out / "results.json").read_text())["results"]
    return out, {r["check"]: r["prompt"] for r in results if r.get("prompt")}


def test_run_is_a_placeholder_for_the_folder_that_holds_results_json():
    assert "run" in vet.PLACEHOLDERS


def test_every_vet_py_command_in_an_agent_prompt_names_the_run_folder(tmp_path, src, isolated):
    out, prompts = pending_prompts(tmp_path, src, isolated)
    assert {"dast", "ai-pentest"} <= set(prompts)
    named = [(check, m.group(1), m.group(2).strip("`.,")) for check, text in prompts.items()
             for m in VET_COMMAND.finditer(text)]
    assert named, "no prompt names a vet.py command: the pattern above went stale"
    for check, command, path in named:
        assert Path(path) == out, f"{check}: `vet.py {command} {path}` is not the run folder {out}"


def test_a_prompt_that_writes_an_output_names_the_raw_folder(tmp_path, src, isolated):
    out, prompts = pending_prompts(tmp_path, src, isolated)
    assert f"{out}/raw/dast-summary.json" in prompts["dast"]
    assert f"{out}/raw/ai-pentest.json" in prompts["ai-pentest"]
    assert f"{out}/raw/privacy-audit.json" in prompts["privacy-audit"]
