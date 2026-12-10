"""Fixtures every jq-vet test module shares."""

import subprocess

import pytest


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


