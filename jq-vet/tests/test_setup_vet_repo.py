"""setup-vet-repo.sh against a stub `gh`: it only ever makes or uses a PRIVATE repository, and pushes the
workflow pinned to the jq-skills commit it is given. No network."""

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

SCRIPT = Path(__file__).resolve().parents[1] / "ci" / "setup-vet-repo.sh"
SHA = "a" * 40
STUB = f"""#!{sys.executable}
import json, os, pathlib, sys
state = pathlib.Path(os.environ["STUB_DIR"])
args = sys.argv[1:]
with (state / "calls.jsonl").open("a") as f:
    f.write(json.dumps(args) + "\\n")
vis = state / "visibility"
if args[:2] == ["repo", "view"]:
    if not vis.exists():
        sys.exit("GraphQL: Could not resolve to a Repository with the name 'o/runs'.")
    print(vis.read_text())
elif args[:2] == ["repo", "create"]:
    vis.write_text("PRIVATE" if "--private" in args else "PUBLIC")
elif args[0] == "api" and "PUT" not in args:
    if not (state / "blob").exists():
        sys.exit("gh: Not Found (HTTP 404)")
    print((state / "blob").read_text())
elif "contents" in " ".join(args) and (state / "no-workflow-scope").exists():
    sys.exit("gh: refusing to allow an OAuth App to create or update workflow without `workflow` scope (HTTP 404)")
"""


@pytest.fixture
def gh(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "gh").write_text(STUB)
    (bindir / "gh").chmod(0o755)

    def run(*args: str, sha: str = SHA, visibility: str | None = None, blob: str | None = None, flag: str = ""):
        for name, value in (("visibility", visibility), ("blob", blob), (flag, "1" if flag else None)):
            if value is not None:
                (tmp_path / name).write_text(value)
        env = {"PATH": f"{bindir}:/usr/bin:/bin", "HOME": str(tmp_path), "STUB_DIR": str(tmp_path),
               "JQ_SKILLS_SHA": sha, "JQ_SKILLS_REPO": "someone/jq-skills"}
        proc = subprocess.run(["sh", str(SCRIPT), *args], env=env, capture_output=True, text=True)
        log = tmp_path / "calls.jsonl"
        calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        log.unlink(missing_ok=True)
        return proc, calls
    return run


def pushed(calls: list[list[str]]) -> str | None:
    """The workflow file a contents PUT sent, decoded."""
    for call in calls:
        if "PUT" in call and any("contents/.github/workflows/vet.yml" in a for a in call):
            content = next(a for a in call if a.startswith("content="))
            return base64.b64decode(content.removeprefix("content=")).decode()
    return None


def test_a_missing_repository_is_created_private_and_gets_the_pinned_workflow(gh):
    proc, calls = gh("o/runs")
    assert proc.returncode == 0, proc.stderr
    [create] = [c for c in calls if c[:2] == ["repo", "create"]]
    assert "--private" in create and "--public" not in create
    workflow = yaml.safe_load(pushed(calls))
    assert (workflow["env"]["JQ_SKILLS_SHA"], workflow["env"]["JQ_SKILLS_REPO"]) == (SHA, "someone/jq-skills")
    assert "gh workflow run vet.yml -R o/runs -f target=" in proc.stdout and "gh run download" in proc.stdout


@pytest.mark.parametrize("visibility", ["PUBLIC", "INTERNAL"])
def test_an_existing_repository_that_is_not_private_is_refused_untouched(gh, visibility):
    proc, calls = gh("o/runs", visibility=visibility)
    assert proc.returncode != 0 and visibility in proc.stderr
    assert [c[:2] for c in calls] == [["repo", "view"]]


def test_a_second_run_with_the_same_pin_pushes_nothing(gh, tmp_path):
    _, calls = gh("o/runs", visibility="PRIVATE")
    (tmp_path / "vet.yml").write_text(pushed(calls))
    blob = subprocess.run(["git", "hash-object", str(tmp_path / "vet.yml")], capture_output=True, text=True,
                          check=True).stdout.strip()
    proc, calls = gh("o/runs", blob=blob)
    assert proc.returncode == 0 and "up to date" in proc.stdout
    assert pushed(calls) is None and not any(c[:2] == ["repo", "create"] for c in calls)


def test_an_update_names_the_file_it_replaces(gh):
    proc, calls = gh("o/runs", visibility="PRIVATE", blob="b" * 40)
    put = next(c for c in calls if "PUT" in c and any("contents/" in a for a in c))
    assert proc.returncode == 0 and f"sha={'b' * 40}" in put


@pytest.mark.parametrize("args, sha", [((), SHA), (("runs",), SHA), (("o/runs", "x"), SHA), (("o/runs",), "abc"),
                                       (("o/runs",), "0" * 40), (("o/r;id",), SHA)])
def test_bad_arguments_or_pins_stop_before_any_call(gh, args, sha):
    proc, calls = gh(*args, sha=sha)
    assert proc.returncode != 0 and calls == []


def test_a_token_without_the_workflow_scope_gets_the_command_that_adds_it(gh):
    proc, _ = gh("o/runs", visibility="PRIVATE", flag="no-workflow-scope")
    assert proc.returncode != 0 and "gh auth refresh -h github.com -s workflow" in proc.stderr


def test_the_script_is_posix_sh():
    assert subprocess.run(["sh", "-n", str(SCRIPT)]).returncode == 0
    assert os.access(SCRIPT, os.X_OK)
