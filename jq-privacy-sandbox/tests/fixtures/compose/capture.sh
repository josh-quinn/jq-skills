#!/bin/sh
# Regenerate the captured compose configs beside this script. Needs docker compose; the
# tests themselves never run it (they read the JSON).
set -eu
cd "$(dirname "$0")"
export DOCKER_CONFIG="${HOME}/.docker"  # where the compose plugin lives
gen() { HOME=/scrubbed docker compose -p jqvet-1 --env-file /dev/null "$@" config --no-env-resolution --format json; }
gen -f hostile.yaml > hostile.resolved.json
gen -f benign.yaml > benign.resolved.json
uv run -q --no-project --with pyyaml python - <<'PY'
import json
import sys
sys.path.insert(0, "../../../scripts")
import compose_sanitize as c
doc = json.load(open("hostile.resolved.json"))
open("hostile.override.yaml", "w").write(c.override(doc, "jqvet-1", "sandbox_jail", "2g",
                                                    {"HOME": "/root", "HTTP_PROXY": "http://proxy:8080"}))
PY
gen -f hostile.resolved.json -f hostile.override.yaml > hostile.merged.json
rm hostile.override.yaml
# The override's sandbox mounts (./ca, ./home) resolve to this checkout's path: rewrite it
# to /box, the path the tests use as the sandbox folder, so the snapshot is portable.
uv run -q --no-project --with pyyaml python - <<'PY'
import json
from pathlib import Path
here = str(Path.cwd())
doc = json.loads(Path("hostile.merged.json").read_text())
def walk(node):
    if isinstance(node, dict):
        return {k: walk(v) for k, v in node.items()}
    if isinstance(node, list):
        return [walk(v) for v in node]
    return node.replace(here, "/box") if isinstance(node, str) else node
Path("hostile.merged.json").write_text(json.dumps(walk(doc), indent=2) + "\n")
PY
