"""Fixtures every jq-vet test module shares."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import vet  # noqa: E402


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    """No real config, no real scanners, no tokens: only the stubs a test writes are on PATH. A module
    turns it on for all its tests with `pytestmark = pytest.mark.usefixtures("isolated")`."""
    monkeypatch.setenv("TOOLS_CONFIG", str(tmp_path / "jq-tools"))
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    return bindir


GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
       "-c", "core.hooksPath=/dev/null"]


@pytest.fixture
def src(tmp_path):
    """A git repository. Tests write files into it; snapshot() commits them before a run."""
    d = tmp_path / "target"
    d.mkdir()
    subprocess.run([*GIT, "init", "-q", str(d)], check=True)
    return d


FAKE_SANDBOX = """
import json, pathlib, sys
here = pathlib.Path(sys.argv[0])
cmd, rest = sys.argv[1], sys.argv[2:]
with here.with_suffix(".log").open("a") as f:
    f.write(json.dumps([cmd, *rest]) + "\\n")
if cmd == "prepare":
    box = pathlib.Path(rest[rest.index("--work") + 1]) / "sandbox-1"
    box.mkdir(parents=True)
    print(json.dumps({"sandbox": str(box)}))
elif cmd == "run":
    box = pathlib.Path(rest[0])
    (box / "sandbox-summary.json").write_text(here.with_suffix(".json").read_text())
    (box / "sandbox-report.md").write_text("# Sandbox run")
"""


@pytest.fixture
def fake_sandbox(tmp_path, monkeypatch):
    """vet.py's sandbox.py replaced by a script that logs its calls and 'runs' to the summary it is given."""
    script = tmp_path / "fake" / "sandbox.py"
    script.parent.mkdir(exist_ok=True)
    script.write_text(FAKE_SANDBOX)
    monkeypatch.setattr(vet, "SANDBOX_SCRIPT", script)

    def calls(summary: dict | None = None) -> list[list[str]]:
        if summary is not None:
            (tmp_path / "fake" / "sandbox.json").write_text(json.dumps(summary))
        log = script.with_suffix(".log")
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    return calls
