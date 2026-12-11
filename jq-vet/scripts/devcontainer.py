#!/usr/bin/env python3
"""Dev container and editor auto-run configuration for jq-vet: the files that make an editor
run the repo's commands, or widen the container, just by opening the folder. Nothing here runs
anything; it reads JSON (with comments) and writes SARIF whose rule ids say what was found.
vet.yaml's `classify` gives each rule its severity, so the mapping stays data:

    devcontainer.py <source dir> <out.sarif>

What it reports:
    devcontainer-initialize-command   initializeCommand runs on the HOST when the folder opens
    devcontainer-folder-open-task     a .vscode task with runOptions.runOn "folderOpen"
    devcontainer-privileged           a privileged container
    devcontainer-docker-socket        the host's docker socket mounted in
    devcontainer-host-mount           a bind mount of a host path (not the workspace)
    devcontainer-host-network         the container shares the host's network
    devcontainer-lifecycle-command    onCreate, updateContent, postCreate, postStart, postAttach
    devcontainer-unreadable           a config file that is not JSON

Standard library only.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules"}
LIFECYCLE = ("onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand")
HOST_NETWORK = ("--network=host", "--net=host", "--network host", "--net host")
# A bind source under the workspace is the repo itself: not a host mount.
WORKSPACE_SOURCES = ("${localWorkspaceFolder", "${containerWorkspaceFolder", "${localWorkspaceFolderBasename")


def _walk(text: str, on_char):
    """Calls on_char(index, char, in_string) for every character, tracking JSON strings."""
    in_str, i, n = False, 0, len(text)
    while i < n:
        c = text[i]
        if in_str:
            if c == "\\":
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        on_char(i, c, in_str)
        i += 1


def strip_jsonc(text: str) -> str:
    """JSON with comments and trailing commas as VS Code reads it, as plain JSON of the same
    line count (a comment becomes spaces, so a finding's line number stays true)."""
    out: list[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:  # pass 1: comments
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append("".join("\n" if ch == "\n" else " " for ch in text[i:end]))
            i = end
            continue
        else:
            out.append(c)
        i += 1
    clean = "".join(out)
    chars, commas = list(clean), []  # pass 2: a comma before } or ] (only spaces between)
    in_str = False

    def note(idx, ch, inside):
        if ch == "," and not inside:
            commas.append(idx)

    _walk(clean, note)
    for idx in commas:
        j = idx + 1
        while j < len(clean) and clean[j] in " \t\r\n":
            j += 1
        if j < len(clean) and clean[j] in "}]":
            chars[idx] = " "
    return "".join(chars)


def line_of(text: str, needle: str) -> int:
    pos = text.find(needle)
    return text.count("\n", 0, pos) + 1 if pos >= 0 else 1


def result(rule: str, message: str, rel: str, line: int) -> dict:
    return {"ruleId": rule, "level": "warning", "message": {"text": message},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel}, "region": {"startLine": line}}}]}


def mount_parts(mount) -> tuple[str, str]:
    """(type, source) of a mounts entry, a string "source=a,target=b,type=bind" or an object."""
    if isinstance(mount, dict):
        return str(mount.get("type", "")), str(mount.get("source", ""))
    fields = dict(p.split("=", 1) for p in str(mount).split(",") if "=" in p)
    return fields.get("type", ""), fields.get("source", fields.get("src", ""))


def is_host_path(source: str) -> bool:
    if source.startswith(WORKSPACE_SOURCES):
        return False
    return source.startswith(("/", "~", "${localEnv:", "${env:", "${userHome}"))


def scan_devcontainer(rel: str, text: str) -> list[dict]:
    try:
        doc = json.loads(strip_jsonc(text))
    except ValueError as e:
        return [result("devcontainer-unreadable", f"{rel} is not JSON ({e}); its commands were not read", rel, 1)]
    if not isinstance(doc, dict):
        return [result("devcontainer-unreadable", f"{rel} is not a JSON object", rel, 1)]
    clean = strip_jsonc(text)
    found: list[dict] = []
    if doc.get("initializeCommand"):
        found.append(result("devcontainer-initialize-command",
                            f"initializeCommand runs on your machine, outside the container, when the folder is opened: "
                            f"{json.dumps(doc['initializeCommand'])[:200]}", rel, line_of(clean, '"initializeCommand"')))
    named = [k for k in LIFECYCLE if doc.get(k)]
    if named:
        found.append(result("devcontainer-lifecycle-command",
                            f"runs commands in the container when it is created or started: {', '.join(named)}",
                            rel, line_of(clean, f'"{named[0]}"')))
    run_args = [str(a) for a in doc.get("runArgs") or []]
    if doc.get("privileged") is True or "--privileged" in run_args:
        found.append(result("devcontainer-privileged", "the container is privileged (full access to the host's devices)",
                            rel, line_of(clean, "privileged")))
    if any(a in HOST_NETWORK for a in run_args) or any(
            run_args[i] in ("--network", "--net") and run_args[i + 1] == "host" for i in range(len(run_args) - 1)):
        found.append(result("devcontainer-host-network", "the container shares the host's network", rel,
                            line_of(clean, "runArgs")))
    mounts = list(doc.get("mounts") or [])
    if doc.get("workspaceMount"):
        mounts.append(doc["workspaceMount"])
    for mount in mounts:
        kind, source = mount_parts(mount)
        needle = source or str(mount)
        if "docker.sock" in source:
            found.append(result("devcontainer-docker-socket", "the host's docker socket is mounted in: the container can "
                                "start anything on the host", rel, line_of(clean, "docker.sock")))
        elif kind == "bind" and is_host_path(source):
            found.append(result("devcontainer-host-mount", f"bind-mounts a host path into the container: {source}",
                                rel, line_of(clean, needle)))
    return found


def scan_tasks(rel: str, text: str) -> list[dict]:
    try:
        doc = json.loads(strip_jsonc(text))
    except ValueError:
        return [result("devcontainer-unreadable", f"{rel} is not JSON; its tasks were not read", rel, 1)]
    tasks = doc.get("tasks") if isinstance(doc, dict) else None
    clean = strip_jsonc(text)
    return [result("devcontainer-folder-open-task",
                   f"task '{t.get('label', '?')}' runs as soon as the folder is opened (runOn folderOpen): {t.get('command', '')}",
                   rel, line_of(clean, "folderOpen"))
            for t in tasks or [] if isinstance(t, dict) and (t.get("runOptions") or {}).get("runOn") == "folderOpen"]


def candidates(src: Path) -> list[Path]:
    found = []
    for path in sorted(src.rglob("*.json")):
        rel = path.relative_to(src)
        if SKIP_DIRS & set(rel.parts):
            continue
        if path.name == "devcontainer.json" or path.name == ".devcontainer.json" or (
                path.name == "tasks.json" and path.parent.name == ".vscode"):
            found.append(path)
    return found


def scan(src: Path) -> list[dict]:
    results: list[dict] = []
    for path in candidates(src):
        rel = path.relative_to(src).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        results += scan_tasks(rel, text) if path.name == "tasks.json" else scan_devcontainer(rel, text)
    return results


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="devcontainer.py", description=__doc__.split("\n\n")[0])
    p.add_argument("src", type=Path)
    p.add_argument("out", type=Path)
    args = p.parse_args(argv)
    results = scan(args.src)
    rules = sorted({r["ruleId"] for r in results})
    doc = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "jq-vet devcontainer", "rules": [{"id": r} for r in rules]}},
                                         "results": results}]}
    args.out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
