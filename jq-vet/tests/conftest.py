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
    work = pathlib.Path(rest[rest.index("--work") + 1])
    n = 1
    while (work / f"sandbox-{n}").exists():  # the real prepare counts up, one folder per run
        n += 1
    box = work / f"sandbox-{n}"
    (box / "sandbox").mkdir(parents=True)
    port = int(rest[rest.index("--port") + 1]) if "--port" in rest else 8000
    (box / "sandbox" / "canaries.json").write_text(json.dumps({"input:marker": "marker-fake"}))
    (box / "sandbox" / "scan.sh").write_text("placeholder\\n")
    (box / "settings.json").write_text(json.dumps({"web": {
        "start": rest[rest.index("--start") + 1] if "--start" in rest else "",
        "port": port, "seed_url": f"http://target:{port}/"},
        "built_image": "fake-built:1" if "--dockerfile" in rest else None,
        "compose": json.loads(here.with_suffix(".compose.json").read_text())
        if here.with_suffix(".compose.json").exists() else None}))
    print(json.dumps({"sandbox": str(box)}))
elif cmd == "run":
    box = pathlib.Path(rest[0])
    (box / "logs").mkdir(exist_ok=True)
    if here.with_suffix(".json").exists():
        (box / "sandbox-summary.json").write_text(here.with_suffix(".json").read_text())
        (box / "sandbox-report.md").write_text("# Sandbox run")
    if here.with_suffix(".nuclei.jsonl").exists():
        (box / "logs" / "nuclei.jsonl").write_text(here.with_suffix(".nuclei.jsonl").read_text())
    if here.with_suffix(".zap.json").exists():
        (box / "logs" / "zap.json").write_text(here.with_suffix(".zap.json").read_text())
    if here.with_suffix(".zap-plus.json").exists():
        (box / "logs" / "zap-plus.json").write_text(here.with_suffix(".zap-plus.json").read_text())
    if here.with_suffix(".scanner.log").exists():
        (box / "logs" / "scanner.log").write_text(here.with_suffix(".scanner.log").read_text())
    if here.with_name(here.stem + ".evidence").is_dir():  # what a probe script saved under /logs/evidence
        import shutil
        shutil.copytree(here.with_name(here.stem + ".evidence"), box / "logs" / "evidence")
    sys.exit(int(here.with_suffix(".exit").read_text()) if here.with_suffix(".exit").exists() else 0)
"""


@pytest.fixture
def fake_sandbox(tmp_path, monkeypatch):
    """vet.py's sandbox.py replaced by a script that logs its calls and 'runs' to the summary it is given."""
    script = tmp_path / "fake" / "sandbox.py"
    script.parent.mkdir(exist_ok=True)
    script.write_text(FAKE_SANDBOX)
    monkeypatch.setattr(vet, "SANDBOX_SCRIPT", script)

    def calls(summary: dict | None = None, nuclei: str | None = None, zap: str | None = None,
              zap_plus: str | None = None, scanner_log: str | None = None,
              run_exit: int | None = None, compose: dict | None = None) -> list[list[str]]:
        fake = tmp_path / "fake"
        if summary is not None:
            (fake / "sandbox.json").write_text(json.dumps(summary))
        if compose is not None:
            (fake / "sandbox.compose.json").write_text(json.dumps(compose))
        for ext, text in (("nuclei.jsonl", nuclei), ("zap.json", zap), ("zap-plus.json", zap_plus)):
            if text is not None:
                (fake / f"sandbox.{ext}").write_text(text)
        if scanner_log is None:  # by default each scanner that wrote output also exited 0
            scanner_log = "".join(f"== {name} exit 0\n" for name, out in (("nuclei", nuclei), ("zap", zap or zap_plus))
                                  if out is not None)
        (fake / "sandbox.scanner.log").write_text(scanner_log)
        if run_exit is not None:
            (fake / "sandbox.exit").write_text(str(run_exit))
        log = script.with_suffix(".log")
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    return calls
