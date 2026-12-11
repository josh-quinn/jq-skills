"""setup-vet-repo.sh against a stub `gh` and a local bare repository standing in for GitHub: it only
ever makes or uses a PRIVATE repository, and pushes the workflow pinned to the jq-skills commit it is
given. No network."""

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
if args[:2] == ["repo", "view"] and "defaultBranchRef" in " ".join(args):
    print("main" if (state / "remote.git" / "refs" / "heads" / "main").exists() else "")
elif args[:2] == ["repo", "view"]:
    if not vis.exists():
        sys.exit("GraphQL: Could not resolve to a Repository with the name 'o/runs'.")
    print(vis.read_text())
elif args[:2] == ["repo", "create"]:
    vis.write_text("PRIVATE" if "--private" in args else "PUBLIC")
"""
GIT_ID = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
          "GIT_COMMITTER_EMAIL": "t@example.com"}


@pytest.fixture
def gh(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "gh").write_text(STUB)
    (bindir / "gh").chmod(0o755)
    remote = tmp_path / "remote.git"
    # --initial-branch=main: setup-vet-repo.sh and the production vet.yml both assume a repo whose
    # default branch is "main". Pin it explicitly here instead of relying on this host's
    # init.defaultBranch config, which is unset (so "master") on a stock CI runner and may be
    # "main" on a developer machine with that global git config set -- the difference between
    # the two made this fixture pass locally and fail in CI.
    subprocess.run(["git", "init", "-q", "--bare", "--initial-branch=main", str(remote)], check=True)
    origin = subprocess.run(["git", "-C", str(SCRIPT.parent), "remote", "get-url", "origin"], capture_output=True,
                            text=True).stdout.strip()
    url = "https://github.com/o/runs.git" if origin.startswith("https://") else "git@github.com:o/runs.git"

    def run(*args: str, sha: str = SHA, visibility: str | None = None):
        if visibility is not None:
            (tmp_path / "visibility").write_text(visibility)
        env = {"PATH": f"{bindir}:/usr/bin:/bin", "HOME": str(tmp_path), "STUB_DIR": str(tmp_path),
               "JQ_SKILLS_SHA": sha, "JQ_SKILLS_REPO": "someone/jq-skills", **GIT_ID,
               # GitHub is the local bare repository.
               "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.{remote}.insteadOf", "GIT_CONFIG_VALUE_0": url}
        proc = subprocess.run(["sh", str(SCRIPT), *args], env=env, capture_output=True, text=True)
        log = tmp_path / "calls.jsonl"
        calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        log.unlink(missing_ok=True)
        return proc, calls
    return run


def remote_git(tmp_path, *args: str) -> str:
    return subprocess.run(["git", "--git-dir", str(tmp_path / "remote.git"), *args], capture_output=True, text=True).stdout


def test_a_missing_repository_is_created_private_and_gets_the_pinned_workflow(gh, tmp_path):
    proc, calls = gh("o/runs")
    assert proc.returncode == 0, proc.stderr
    [create] = [c for c in calls if c[:2] == ["repo", "create"]]
    assert "--private" in create and "--public" not in create
    workflow = yaml.safe_load(remote_git(tmp_path, "show", "main:.github/workflows/vet.yml"))
    assert (workflow["env"]["JQ_SKILLS_SHA"], workflow["env"]["JQ_SKILLS_REPO"]) == (SHA, "someone/jq-skills")
    assert ["api", "-X", "PUT", "repos/o/runs/actions/permissions/workflow"] == next(c for c in calls if c[0] == "api")[:4]
    assert "gh workflow run vet.yml -R o/runs -f target=" in proc.stdout and "gh run download" in proc.stdout


@pytest.mark.parametrize("visibility", ["PUBLIC", "INTERNAL"])
def test_an_existing_repository_that_is_not_private_is_refused_untouched(gh, tmp_path, visibility):
    proc, calls = gh("o/runs", visibility=visibility)
    assert proc.returncode != 0 and visibility in proc.stderr
    assert [c[:2] for c in calls] == [["repo", "view"]]
    assert remote_git(tmp_path, "rev-list", "--all") == ""


def test_a_second_run_with_the_same_pin_pushes_nothing_and_a_new_pin_moves_it(gh, tmp_path):
    assert gh("o/runs", visibility="PRIVATE")[0].returncode == 0
    proc, calls = gh("o/runs")
    assert proc.returncode == 0 and "up to date" in proc.stdout
    assert not any(c[:2] == ["repo", "create"] for c in calls)
    assert len(remote_git(tmp_path, "rev-list", "main").split()) == 1
    assert gh("o/runs", sha="b" * 40)[0].returncode == 0
    assert len(remote_git(tmp_path, "rev-list", "main").split()) == 2
    assert f'JQ_SKILLS_SHA: "{"b" * 40}"' in remote_git(tmp_path, "show", "main:.github/workflows/vet.yml")


@pytest.mark.parametrize("args, sha", [((), SHA), (("runs",), SHA), (("o/runs", "x"), SHA), (("o/runs",), "abc"),
                                       (("o/runs",), "0" * 40), (("o/r;id",), SHA)])
def test_bad_arguments_or_pins_stop_before_any_call(gh, args, sha):
    proc, calls = gh(*args, sha=sha)
    assert proc.returncode != 0 and calls == []


def test_a_push_refused_for_the_workflow_scope_gets_the_command_that_adds_it(gh, tmp_path):
    hook = tmp_path / "remote.git" / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\necho 'refusing to allow an OAuth App to create or update workflow without `workflow` scope'\nexit 1\n")
    hook.chmod(0o755)
    proc, _ = gh("o/runs", visibility="PRIVATE")
    assert proc.returncode != 0 and "gh auth refresh -h github.com -s workflow" in proc.stderr


def test_the_script_is_posix_sh():
    assert subprocess.run(["sh", "-n", str(SCRIPT)]).returncode == 0
    assert os.access(SCRIPT, os.X_OK)
