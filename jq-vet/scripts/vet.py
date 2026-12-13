#!/usr/bin/env python3
"""Vet a third-party repository with configured security checks and write a verdict.

Pipeline: fetch -> detect facts -> plan -> run -> verdict -> report. Each check is a YAML
file (checks/<id>.yaml); vet.yaml holds the facts, profiles and policy. Config is parsed
into the types below when it is loaded, and the rest of the script trusts them. Every
check runs and records a result; the verdict is computed once, at the end. Agent checks are
left PENDING for the coding agent; `finish` reads their output and recomputes the verdict.

Run with: uv run --no-project --with pyyaml python -I vet.py run <target> [options]
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import inspect
import io
import json
import os
import re
import shlex
import shutil
import string
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, date, datetime
from enum import Enum
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python -I leaves the script's folder out
import release  # noqa: E402

SKILL_DIR = Path(__file__).resolve().parents[1]
BUILTIN_CONFIG = SKILL_DIR / "vet.yaml"
BUILTIN_CHECKS = SKILL_DIR / "checks"
SANDBOX_SCRIPT = SKILL_DIR.parent / "jq-privacy-sandbox" / "scripts" / "sandbox.py"
SANDBOX_CHECK = "sandbox"
DAST_CHECK = "dast"
PENTEST_CHECK = "ai-pentest"
# sandbox.py run in web mode: the target never answered, so nothing was scanned.
EXIT_TARGET_DID_NOT_ANSWER = 125
# sandbox.py run in web mode: the target's Dockerfile did not build, so nothing was started.
EXIT_BUILD_FAILED = 126
# The DAST scanners and their templates. The image digests pin the scanners (the ZAP baseline
# container runs both: nuclei is copied out of its own pinned image on the host, because the ZAP
# image has none); the templates archive is pinned by version and sha256 and seeded on the host,
# so the jail needs no route out to scan.
ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
NUCLEI_IMAGE = "projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"
NUCLEI_TEMPLATES_VERSION = "10.5.4"
NUCLEI_TEMPLATES_URL = f"https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v{NUCLEI_TEMPLATES_VERSION}.tar.gz"
NUCLEI_TEMPLATES_SHA256 = "403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2"
# ZAP is a Java process. Left alone, the JVM sizes its heap at a quarter of the host's memory,
# whatever the sandbox is allowed; bound it instead (2g handles large active-scan targets cleanly).
ZAP_HEAP = "2g"
# The baseline: a one-minute spider, then the passive scan, with five minutes to start ZAP and
# finish that scan. Passive only: it reads what the spider fetched and never attacks.
ZAP_SPIDER_MINUTES = 1
ZAP_PASSIVE_MINUTES = 5
# Cap each individual active-scan rule so one noisy check cannot spend the whole budget on a
# single route while later rules never run.
ZAP_MAX_RULE_MINUTES = 3
# The whole DAST scan's wall clock (nuclei, then ZAP), enforced in scan.sh: each scanner gets the
# time that is left, ZAP's active scan is capped at what remains, and a scan stopped at the
# deadline is a coverage gap, never a pass. DAST_BUDGET_GRACE_SECONDS is what the sandbox command
# gets on top, so the script's own deadline and ZAP's report write fire before Docker stops it.
DAST_BUDGET_SECONDS = 60 * 60
DAST_BUDGET_GRACE_SECONDS = 300
# --active runs ZAP's full scan (spider, active scan, passive scan) with this policy: the active
# rules that run commands or code, crash the target, flood it, or mutate parameters are off.
ZAP_POLICY = SKILL_DIR / "policies" / "zap-active-policy.conf"
# What the DAST scan may run. Safe templates only report what a site looks like and what it exposes
# (tech-detect, headers, exposure, misconfig); --active adds vulnerability checks. Fuzzing, DoS,
# brute force, OAST callbacks and anything tagged intrusive never run, at any level.
NUCLEI_SAFE_TAGS = ("tech", "detect", "exposure", "misconfig")
NUCLEI_ACTIVE_TAGS = ("vuln", "xss", "sqli", "ssti", "redirect", "lfi")
NUCLEI_EXCLUDED_TAGS = ("fuzz", "dos", "intrusive", "brute-force", "oast")
# A target under a full template scan holds far more than a one-shot run: Juice Shop's node
# process hits its heap limit at the sandbox's 2g default. Still a bound, just a scan-sized one.
DAST_MEM_LIMIT = "4g"
PENTEST_MAX_ROUNDS = 8  # the agent's probe rounds per run; data here, not the agent's to widen
PENTEST_MAX_SCRIPT = 64 * 1024  # bytes of probe script
PENTEST_ROUND_SECONDS = 600  # a probe round's wall clock
PENTEST_EVIDENCE_FILES, PENTEST_EVIDENCE_BYTES = 200, 1_000_000
PENTEST_SHOW_CHARS = 6000  # of a round's output printed back to the agent
# The web-mode marker: the sandbox plants it and both scanners send it on every request, so a
# request the target forwards out is attributable to the scan. ZAP's replacer add-on (shipped in
# the image) adds it as a request header; nuclei takes the same header with -H.
MARKER_HEADER = "X-Sandbox-Marker"
ZAP_MARKER_RULE = "replacer.full_list(0)"
TOOL = "vet"
# vet: this skill's folder; release: the downloaded assets; binary: the release's Linux x86-64
# executable, or "none"; python: the interpreter running vet.py, for scripts in {vet}/scripts.
# {out} is the run's raw/ folder (where a check writes its output); {run} is the run folder above
# it, the one `vet.py dast`, `pentest`, `sandbox` and `finish` take.
PLACEHOLDERS = frozenset({"src", "out", "run", "repo", "vet", "release", "binary", "python"})
TARGET_FACTS = frozenset({"github_repo", "has_release", "has_release_binary", "has_linux_binary"})
SKIP_DIRS = (".git", "node_modules")
ADDITIVE_KEYS = ("suppress", "classify", "check_dirs")
# Git never runs the target's hooks or fsmonitor command.
GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"]
URL_RE = re.compile(r"^(https?|ssh|git|file)://|^[\w.-]+@[\w.-]+:")
GITHUB_RE = re.compile(r"github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?/?$")
# name@version with a dotted version (1.16.0, v0.0.0-2024...), so a commit SHA or @v4 is not a package.
PACKAGE_RE = re.compile(r"(?<![\w@./-])((?:@[\w.-]+/)?\w[\w./-]*@v?\d+(?:\.\d+)+(?:[-+][\w.+-]*)?)(?!\w)")
TAIL_LINES = 20
REPORT_LIMIT = 50


class ConfigError(Exception):
    """Bad configuration. The message names the file and the key."""


class FetchError(Exception):
    """The target could not be fetched, so nothing can be checked."""


class RunDirError(Exception):
    """`finish` or `sandbox` was given a folder that holds no run, or no run it can act on."""


class SandboxError(Exception):
    """`sandbox` could not prepare the sandbox or got no summary back from it."""


class DastError(Exception):
    """`dast` could not seed its templates or prepare the scan."""


class Kind(Enum):
    TOOL = "tool"  # vet.py runs a command
    AGENT = "agent"  # the coding agent driving vet.py runs a skill, then `vet.py finish`


class Status(Enum):
    PASS = "PASS"  # noqa: S105 - a status name, not a password
    FINDINGS = "FINDINGS"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"
    NA = "NA"
    TIMEOUT = "TIMEOUT"
    PENDING = "PENDING"  # an agent check whose output is not written yet


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


RANK = {s: n for n, s in enumerate(reversed(Severity))}  # info 0 .. critical 4


class Verdict(Enum):
    DO_NOT_USE = "DO_NOT_USE"
    NEEDS_DECISION = "NEEDS_DECISION"
    CANT_TELL = "CANT_TELL"
    NO_ISSUES_FOUND = "NO_ISSUES_FOUND"


VERDICT_RANK = {v: n for n, v in enumerate(reversed(Verdict))}  # NO_ISSUES_FOUND 0 .. DO_NOT_USE 3
EXIT_FAILED = 3  # --fail-on: the verdict is at least as bad as the one given
EXIT_SANDBOX_ERROR = 4  # `vet.py sandbox`: the sandbox it was asked to run ended ERROR (wins over 3)


def exit_code(verdict: Verdict, fail_on: str | None) -> int:
    return EXIT_FAILED if fail_on and VERDICT_RANK[verdict] >= VERDICT_RANK[Verdict(fail_on)] else 0


VERDICT_TEXT = {
    Verdict.DO_NOT_USE: "A blocker was found. Do not install or run this.",
    Verdict.NEEDS_DECISION: "No blocker, but some findings need your judgement before you use it.",
    Verdict.CANT_TELL: "No blocker or decision finding, but some checks could not run, so the picture is incomplete.",
    Verdict.NO_ISSUES_FOUND: "Every applicable check ran and found nothing the policy flags. That is not proof of safety.",
}


@dataclass(frozen=True)
class Check:
    id: str
    stage: str
    kind: Kind
    output: str  # file name under {out}
    parse: str
    timeout: int
    run: tuple[str, ...] = ()  # kind tool: argv template; never a shell string
    skill: str = ""  # kind agent: the skill the agent loads
    prompt: str = ""  # kind agent: what the agent does, with the same placeholders as run
    when: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()
    env: tuple[str, ...] = ()
    enabled: bool = True
    stdout: bool = False  # the tool prints its output; save stdout as `output`
    consent: bool = False  # kind agent: runs the target's code, so the agent asks the user before each run
    report: str = ""  # a report for people, relative to {out}; report.md links it once the check has run
    notes: str = ""


@dataclass(frozen=True)
class Finding:
    check: str
    rule: str
    severity: Severity
    message: str
    location: str
    tags: tuple[str, ...] = ()
    package: str = ""  # name@version, for findings about a dependency
    aliases: tuple[str, ...] = ()  # other ids for the same advisory (CVE, GHSA)


@dataclass(frozen=True)
class Parsed:
    """What a parser read from a check's output. Each entry in `gaps` names something the check
    could not cover, and makes the check a coverage gap even when it finished."""

    findings: list[Finding]
    gaps: tuple[str, ...] = ()


@dataclass(frozen=True)
class Merged:
    """One problem as reported by one or more checks: the same advisory (by id or alias) for the
    same package. `finding` carries the worst severity and every tag."""

    finding: Finding
    checks: tuple[str, ...]
    ids: tuple[str, ...]
    locations: tuple[str, ...]


@dataclass(frozen=True)
class Matcher:
    severity: Severity | None = None  # this level or worse
    tag: str | None = None
    check: str | None = None
    rule: str | None = None

    def matches(self, f: Finding) -> bool:
        return ((self.severity is None or RANK[f.severity] >= RANK[self.severity])
                and (self.tag is None or self.tag in f.tags)
                and (self.check is None or fnmatch.fnmatchcase(f.check, self.check))
                and (self.rule is None or fnmatch.fnmatchcase(f.rule, self.rule)))


def path_matches(pattern: str, location: str) -> bool:
    """Shell-style match on a finding's location (file or file:line), where `*` also matches `/`.
    A leading `**/` also matches at the root, and a pattern without `/` also matches the file
    name in any folder."""
    file = re.sub(r":\d+$", "", location)
    names = {location, file} | ({file.rsplit("/", 1)[-1]} if "/" not in pattern else set())
    return any(fnmatch.fnmatchcase(name, p) for name in names for p in {pattern, pattern.removeprefix("**/")})


@dataclass(frozen=True)
class Suppression:
    check: str
    reason: str
    rule: str = "*"
    path: str = "*"

    def matches(self, f: Finding) -> bool:
        return (fnmatch.fnmatchcase(f.check, self.check) and fnmatch.fnmatchcase(f.rule, self.rule)
                and path_matches(self.path, f.location))


@dataclass(frozen=True)
class Classification:
    """Re-grades a check's findings by rule and place: sets the severity (if given) and adds tags."""

    check: str
    rules: tuple[str, ...]
    severity: Severity | None = None
    tags: tuple[str, ...] = ()
    paths: tuple[str, ...] = ("*",)

    def matches(self, f: Finding) -> bool:
        return (fnmatch.fnmatchcase(f.check, self.check) and any(fnmatch.fnmatchcase(f.rule, r) for r in self.rules)
                and any(path_matches(p, f.location) for p in self.paths))

    def apply(self, f: Finding) -> Finding:
        return replace(f, severity=self.severity or f.severity, tags=tuple(dict.fromkeys((*f.tags, *self.tags))))


@dataclass(frozen=True)
class Policy:
    blocker: tuple[Matcher, ...]
    decide: tuple[Matcher, ...]


@dataclass(frozen=True)
class Config:
    data_dir: Path
    default_profile: str
    profiles: Mapping[str, tuple[str, ...]]
    facts: Mapping[str, tuple[str, ...]]
    policy: Policy
    classify: tuple[Classification, ...]  # later layers first, each in its own order; the first match wins
    suppress: tuple[Suppression, ...]
    checks: Mapping[str, Check]


@dataclass(frozen=True)
class Suppressed:
    finding: Finding
    reason: str


@dataclass
class CheckResult:
    check: str
    stage: str
    status: Status
    reason: str = ""
    findings: list[Finding] = field(default_factory=list)
    suppressed: list[Suppressed] = field(default_factory=list)
    duration_s: float = 0.0
    output: str | None = None
    stderr_tail: str = ""
    gap: bool = False  # should have run but could not; makes the verdict CANT_TELL
    prompt: str = ""  # an agent check's rendered prompt


@dataclass(frozen=True)
class Target:
    spec: str
    src: Path
    sha: str | None
    repo: str | None  # github.com/<owner>/<name>
    tag: str | None = None  # --release: the source is cloned at this tag


# --- config: parse YAML into the types above, rejecting bad input here ---------------


def user_config_path() -> Path:
    root = os.environ.get("TOOLS_CONFIG") or os.environ.get("JQ_TOOLS_CONFIG") or "~/.config/jq-tools"
    return Path(root).expanduser() / TOOL / "config.yaml"


def read_mapping(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as e:
        raise ConfigError(f"{path}: cannot read: {e}") from e
    except yaml.YAMLError as e:
        raise ConfigError(f"{path}: not valid YAML: {e}") from e
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a mapping at the top level")
    return data


def expect(value, kind: type, where: str):
    ok = isinstance(value, kind) and not (kind is int and isinstance(value, bool))
    if not ok:
        raise ConfigError(f"{where}: expected {kind.__name__}, got {type(value).__name__}")
    return value


def str_list(value, where: str) -> tuple[str, ...]:
    expect(value, list, where)
    for i, item in enumerate(value):
        expect(item, str, f"{where}[{i}]")
    return tuple(value)


def no_unknown_keys(data: dict, allowed, where: str) -> None:
    for key in data:
        if key not in allowed:
            raise ConfigError(f"{where}: unknown key '{key}' (allowed: {', '.join(sorted(allowed))})")


def parse_severity(value, where: str) -> Severity:
    try:
        return Severity(expect(value, str, where))
    except ValueError as e:
        raise ConfigError(f"{where}: unknown severity '{value}' (use {', '.join(s.value for s in Severity)})") from e


def parse_matcher(data, where: str) -> Matcher:
    expect(data, dict, where)
    no_unknown_keys(data, {"severity", "tag", "check", "rule"}, where)
    if not data:
        raise ConfigError(f"{where}: a matcher needs at least one of severity, tag, check, rule")
    return Matcher(severity=parse_severity(data["severity"], f"{where}.severity") if "severity" in data else None,
                   **{k: expect(data[k], str, f"{where}.{k}") for k in ("tag", "check", "rule") if k in data})


def parse_policy(data, where: str) -> Policy:
    expect(data, dict, where)
    no_unknown_keys(data, {"blocker", "decide"}, where)
    return Policy(*(tuple(parse_matcher(m, f"{where}.{key}[{i}]") for i, m in enumerate(expect(data.get(key, []), list, f"{where}.{key}")))
                    for key in ("blocker", "decide")))


def parse_suppression(data, where: str) -> Suppression:
    expect(data, dict, where)
    no_unknown_keys(data, {"check", "rule", "path", "reason"}, where)
    for key in ("check", "reason"):
        if not str(data.get(key) or "").strip():
            raise ConfigError(f"{where}: '{key}' is required" + (" (say why this finding is acceptable)" if key == "reason" else ""))
    return Suppression(**{k: expect(v, str, f"{where}.{k}") for k, v in data.items()})


def parse_classification(data, where: str) -> Classification:
    expect(data, dict, where)
    no_unknown_keys(data, {"check", "rules", "paths", "severity", "tags"}, where)
    if "check" not in data:
        raise ConfigError(f"{where}: 'check' is required")
    rules = str_list(data.get("rules", []), f"{where}.rules")
    if not rules:
        raise ConfigError(f"{where}: 'rules' needs at least one rule pattern")
    return Classification(check=expect(data["check"], str, f"{where}.check"), rules=rules,
                          severity=parse_severity(data["severity"], f"{where}.severity") if "severity" in data else None,
                          tags=str_list(data.get("tags", []), f"{where}.tags"),
                          paths=str_list(data["paths"], f"{where}.paths") if "paths" in data else ("*",))


CHECK_FIELDS: dict[str, type] = {"id": str, "stage": str, "kind": str, "when": list, "requires": list, "env": list,
                                 "run": list, "skill": str, "prompt": str, "output": str, "parse": str,
                                 "timeout": int, "enabled": bool, "stdout": bool, "consent": bool, "report": str,
                                 "notes": str}
KIND_FIELDS = {Kind.TOOL: ("run",), Kind.AGENT: ("prompt",)}
CONSENT_TEXT = "needs your go-ahead: runs the target's code in Docker"


def validate_check_fragment(data, where: str) -> dict:
    expect(data, dict, where)
    no_unknown_keys(data, CHECK_FIELDS, where)
    for key, value in data.items():
        if CHECK_FIELDS[key] is list:
            str_list(value, f"{where}.{key}")
        else:
            expect(value, CHECK_FIELDS[key], f"{where}.{key}")
    return data


LAYER_KEYS = {"data_dir": str, "timeout": int, "default_profile": str, "profiles": dict, "facts": dict,
              "policy": dict, "classify": list, "suppress": list, "check_dirs": list, "checks": dict}


def read_layer(path: Path) -> dict:
    """One config file, checked on its own so errors name the file."""
    data = read_mapping(path)
    where = str(path)
    no_unknown_keys(data, LAYER_KEYS, where)
    for key, value in data.items():
        expect(value, LAYER_KEYS[key], f"{where}: {key}")
    for name, stages in (data.get("profiles") or {}).items():
        str_list(stages, f"{where}: profiles.{name}")
    for name, globs in (data.get("facts") or {}).items():
        if name in TARGET_FACTS:
            raise ConfigError(f"{where}: facts.{name}: this fact comes from the target and cannot be set")
        str_list(globs, f"{where}: facts.{name}")
    if "policy" in data:
        parse_policy(data["policy"], f"{where}: policy")
    for i, entry in enumerate(data.get("suppress") or []):
        parse_suppression(entry, f"{where}: suppress[{i}]")
    for i, entry in enumerate(data.get("classify") or []):
        parse_classification(entry, f"{where}: classify[{i}]")
    for cid, frag in (data.get("checks") or {}).items():
        validate_check_fragment(frag, f"{where}: checks.{cid}")
    if "check_dirs" in data:
        data["check_dirs"] = [str(path.parent / Path(d).expanduser()) for d in str_list(data["check_dirs"], f"{where}: check_dirs")]
    return data


def merge(base: dict, over: dict, additive=ADDITIVE_KEYS) -> dict:
    out = dict(base)
    for key, value in over.items():
        if key in additive and isinstance(out.get(key), list):
            out[key] = out[key] + value
        elif isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = merge(out[key], value, ())
        else:
            out[key] = value
    return out


def read_check_files(dirs: list[str]) -> dict[str, tuple[dict, str]]:
    found: dict[str, tuple[dict, str]] = {}
    for d in dirs:
        folder = Path(d)
        if not folder.is_dir():
            raise ConfigError(f"check_dirs: {folder} is not a folder")
        for path in sorted(folder.glob("*.yaml")):
            frag = validate_check_fragment(read_mapping(path), str(path))
            cid = frag.pop("id", path.stem)
            if cid != path.stem:
                raise ConfigError(f"{path}: id '{cid}' must match the file name '{path.stem}'")
            if cid in found:
                raise ConfigError(f"{path}: check '{cid}' is already defined in {found[cid][1]}")
            found[cid] = (frag, str(path))
    return found


def placeholders(arg: str, where: str) -> set[str]:
    try:
        return {name for _, name, _, _ in string.Formatter().parse(arg) if name is not None}
    except ValueError as e:
        raise ConfigError(f"{where}: bad placeholder in '{arg}': {e}") from e


def build_check(cid: str, data: dict, where: str, stages: set[str], facts: set[str], timeout: int) -> Check:
    try:
        kind = Kind(data.get("kind", "tool"))
    except ValueError as e:
        raise ConfigError(f"{where}: kind: unknown kind '{data['kind']}' (use {', '.join(k.value for k in Kind)})") from e
    missing = [k for k in ("stage", *KIND_FIELDS[kind], "output", "parse") if not data.get(k)]
    if missing:
        raise ConfigError(f"{where}: missing {', '.join(missing)} (needed by kind {kind.value})")
    if data.get("consent") and kind is not Kind.AGENT:
        raise ConfigError(f"{where}: consent: only an agent check can ask for the user's go-ahead; vet.py runs a tool unasked")
    if data["stage"] not in stages:
        raise ConfigError(f"{where}: stage: '{data['stage']}' is in no profile (stages: {', '.join(sorted(stages))})")
    for fact in (f for entry in data.get("when", []) for f in entry.split("|")):
        if fact not in facts:
            raise ConfigError(f"{where}: when: unknown fact '{fact}' (facts: {', '.join(sorted(facts))})")
    if data["parse"] not in PARSERS:
        raise ConfigError(f"{where}: parse: unknown parser '{data['parse']}' (use {', '.join(PARSERS)})")
    templates = [("run", arg) for arg in data.get("run", [])] + ([("prompt", data["prompt"])] if "prompt" in data else [])
    for key, text in templates:
        unknown = placeholders(text, f"{where}: {key}") - PLACEHOLDERS
        if unknown:
            raise ConfigError(f"{where}: {key}: unknown placeholder {{{unknown.pop()}}} "
                              f"(use {', '.join('{' + p + '}' for p in sorted(PLACEHOLDERS))})")
    if Path(data["output"]).name != data["output"] or data["output"] in ("", ".", ".."):
        raise ConfigError(f"{where}: output: '{data['output']}' must be a plain file name")
    if "report" in data and (Path(data["report"]).is_absolute() or ".." in Path(data["report"]).parts):
        raise ConfigError(f"{where}: report: '{data['report']}' must be a path inside {{out}}")
    check_timeout = data.get("timeout", timeout)
    if check_timeout <= 0:
        raise ConfigError(f"{where}: timeout: must be more than 0 seconds")
    return Check(id=cid, stage=data["stage"], kind=kind, run=tuple(data.get("run", ())), skill=data.get("skill", ""),
                 prompt=data.get("prompt", ""), output=data["output"],
                 parse=data["parse"], timeout=check_timeout, when=tuple(data.get("when", ())),
                 requires=tuple(data.get("requires", ())), env=tuple(data.get("env", ())),
                 enabled=data.get("enabled", True), stdout=data.get("stdout", False), consent=data.get("consent", False),
                 report=data.get("report", ""), notes=data.get("notes", ""))


def load_config(extra: list[Path]) -> Config:
    """Built-in vet.yaml <- user config.yaml (if present) <- each extra file, in order."""
    user = user_config_path()
    paths = [BUILTIN_CONFIG, *([user] if user.exists() else []), *extra]
    layers = [(p, read_layer(Path(p))) for p in paths]
    merged: dict = {}
    for _, data in layers:
        merged = merge(merged, data)

    profiles = {name: tuple(stages) for name, stages in merged["profiles"].items()}
    if merged["default_profile"] not in profiles:
        raise ConfigError(f"default_profile: unknown profile '{merged['default_profile']}'")
    stages = {s for ss in profiles.values() for s in ss}
    facts = {name: tuple(globs) for name, globs in merged["facts"].items()}
    known_facts = set(facts) | TARGET_FACTS

    files = read_check_files([str(BUILTIN_CHECKS), *merged.get("check_dirs", [])])
    overrides = merged.get("checks") or {}
    checks = {}
    for cid in sorted(set(files) | set(overrides)):
        sources = [files[cid][1]] if cid in files else []
        sources += [str(p) for p, data in layers if cid in (data.get("checks") or {})]
        data = merge(files[cid][0] if cid in files else {}, overrides.get(cid, {}), ())
        where = f"checks.{cid} (from {', '.join(sources)})"
        checks[cid] = build_check(cid, data, where, stages, known_facts, merged["timeout"])

    return Config(data_dir=Path(merged["data_dir"]).expanduser(), default_profile=merged["default_profile"],
                  profiles=profiles, facts=facts, policy=parse_policy(merged["policy"], "policy"),
                  classify=tuple(parse_classification(c, "classify") for _, layer in reversed(layers)
                                 for c in layer.get("classify") or []),
                  suppress=tuple(parse_suppression(s, "suppress") for s in merged.get("suppress", [])),
                  checks=checks)


def select(checks: Mapping[str, Check], only: list[str], skip: list[str], enable: list[str]) -> dict[str, Check]:
    """The command-line layer: --only, then --enable, then --skip."""
    for flag, ids in (("--only", only), ("--skip", skip), ("--enable", enable)):
        for cid in ids:
            if cid not in checks:
                raise ConfigError(f"{flag}: unknown check '{cid}' (checks: {', '.join(checks)})")
    out = {}
    for cid, check in checks.items():
        enabled = (cid in only if only else check.enabled) or cid in enable
        out[cid] = replace(check, enabled=enabled and cid not in skip)
    return out


# --- fetch and facts -------------------------------------------------------------------


def git_out(args: list[str]) -> str | None:
    try:
        proc = subprocess.run([*GIT, *args], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else None


def locate(spec: str) -> tuple[str, str | None]:
    """(what to clone, its origin URL). A folder that is not a git repository is refused: it has
    no committed state to vet, and checks that write into the source (the agent stage does)
    would change it."""
    if URL_RE.match(spec):
        return spec, spec
    path = Path(spec).expanduser().resolve()
    if not path.is_dir():
        raise FetchError(f"{spec}: not a folder or a URL")
    if not (path / ".git").exists():
        raise FetchError(f"{spec}: not a git repository (no .git here), so there is no committed state to vet. "
                         "Give the repository root or its git URL. For a folder with no history, commit a copy "
                         "first: cp -R <folder> <copy> && git -C <copy> init -q && git -C <copy> add -A && "
                         "git -C <copy> commit -qm snapshot")
    return str(path), git_out(["-C", str(path), "config", "--get", "remote.origin.url"])


def github_repo(origin: str | None) -> str | None:
    m = GITHUB_RE.search(origin or "")
    return f"github.com/{m[1]}/{m[2]}" if m else None


def fetch(spec: str, dest: Path, tag: str | None = None) -> Target:
    """Shallow-clone a URL or a local repository into dest at HEAD, or at `tag`, without hooks,
    submodules or LFS. A local repository is cloned too, so only its committed state is vetted
    and the original is never touched."""
    source, origin = locate(spec)
    if dest.exists():
        shutil.rmtree(dest)  # our own clone from an earlier run into the same --out
    env = {**os.environ, "GIT_LFS_SKIP_SMUDGE": "1", "GIT_TERMINAL_PROMPT": "0"}
    at = [f"--branch={tag}"] if tag else []
    proc = subprocess.run([*GIT, "clone", "--quiet", "--no-local", "--depth", "1", "--no-recurse-submodules", *at,
                           "--", source, str(dest)], capture_output=True, text=True, env=env, timeout=1800)
    if proc.returncode:
        raise FetchError(f"git clone {spec}{f' at {tag}' if tag else ''} failed: {proc.stderr.strip()}")
    return Target(spec=spec, src=dest, sha=git_out(["-C", str(dest), "rev-parse", "HEAD"]), repo=github_repo(origin),
                  tag=tag)


def fetch_release(repo: str, tag: str, globs: list[str], dest: Path) -> dict:
    """Download a GitHub release's assets into dest (never run) and say what each one is. With
    no globs, every asset but source archives: the clone at the tag is the source."""
    name = repo.removeprefix("github.com/")
    try:
        tag, names = release.view(name, tag)
        chosen, skipped = release.choose(names, globs)
        if not chosen:
            raise FetchError(f"--release {tag}: no asset matches {', '.join(globs) or 'the default'} "
                             f"(assets: {', '.join(names) or 'none'})")
        if dest.exists():
            shutil.rmtree(dest)  # our own download from an earlier run into the same --out
        release.download(name, tag, chosen, dest)
    except release.ReleaseError as e:
        raise FetchError(f"--release {tag}: {e}") from e
    assets = [{"name": n, **release.executable(dest / n)} for n in chosen]
    linux = next((str(dest / a["name"]) for a in assets if a["platform"] == "linux/amd64"), None)
    return {"tag": tag, "dir": str(dest), "assets": assets, "skipped": skipped, "linux_binary": linux}


def release_facts(rel: dict | None) -> dict[str, bool]:
    assets = rel["assets"] if rel else []
    return {"has_release": rel is not None, "has_release_binary": any(a["format"] for a in assets),
            "has_linux_binary": bool(rel and rel["linux_binary"])}


def glob_regex(pattern: str) -> re.Pattern[str]:
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        else:
            out.append({"*": "[^/]*", "?": "[^/]"}.get(pattern[i], re.escape(pattern[i])))
            i += 1
    return re.compile("".join(out) + r"\Z")


def detect_facts(src: Path, fact_globs: Mapping[str, tuple[str, ...]]) -> dict[str, bool]:
    """A fact holds when any of its globs matches a file under src. .git and node_modules
    are skipped unless the glob names them."""
    globs = [(name, glob_regex(g), {d for d in SKIP_DIRS if d in g.split("/")})
             for name, gs in fact_globs.items() for g in gs]
    named = set().union(*(n for _, _, n in globs))
    facts = dict.fromkeys(fact_globs, False)
    for root, dirs, names in os.walk(src):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS or d in named]
        rel = Path(root).relative_to(src)
        skipped_in_path = {d for d in SKIP_DIRS if d in rel.parts}
        for name in names:
            path = (rel / name).as_posix()
            for fact, regex, allows in globs:
                if not facts[fact] and skipped_in_path <= allows and regex.match(path):
                    facts[fact] = True
    return facts


# --- plan and run ---------------------------------------------------------------------


def blocked(check: Check, profile: str, stages: tuple[str, ...], facts: Mapping[str, bool],
            environ: Mapping[str, str], which: Callable[[str], str | None]) -> CheckResult | None:
    """Why this check will not run, or None if it will."""
    def result(status: Status, reason: str, gap: bool = False) -> CheckResult:
        return CheckResult(check=check.id, stage=check.stage, status=status, reason=reason, gap=gap)

    if not check.enabled:
        return result(Status.SKIPPED, "disabled")
    if check.stage not in stages:
        return result(Status.SKIPPED, f"not in profile {profile}")
    for entry in check.when:  # a|b holds when either does
        if not any(facts[f] for f in entry.split("|")):
            return result(Status.NA, f"needs {entry.replace('|', ' or ')}")
    for binary in check.requires:
        if which(binary) is None:
            return result(Status.SKIPPED, f"{binary} not installed", gap=True)
    for var in check.env:
        if not environ.get(var):
            return result(Status.SKIPPED, f"{var} not set", gap=True)
    return None


def tail(data: bytes | str | None) -> str:
    if not data:
        return ""
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    return "\n".join(text.strip().splitlines()[-TAIL_LINES:])


def grade(findings: list[Finding], cfg: Config) -> tuple[list[Finding], list[Suppressed]]:
    """Re-grade each finding (the first matching classify entry wins), then drop suppressed ones."""
    kept, dropped = [], []
    for f in findings:
        f = next((c.apply(f) for c in cfg.classify if c.matches(f)), f)
        rule = next((s for s in cfg.suppress if s.matches(f)), None)
        if rule:
            dropped.append(Suppressed(f, rule.reason))
        else:
            kept.append(f)
    return kept, dropped


def outcome(kept: list[Finding], dropped: list[Suppressed]) -> tuple[Status, str]:
    real = [f for f in kept if f.severity is not Severity.INFO]
    counts = ", ".join(f"{n} {s.value}" for s in Severity if (n := sum(f.severity is s for f in real)))
    reason = "; ".join(part for part in (f"{len(real)} findings ({counts})" if real else "",
                                         f"{len(dropped)} suppressed" if dropped else "") if part)
    return (Status.FINDINGS if real else Status.PASS), reason


def read_output(check: Check, output: Path, src: Path, cfg: Config) -> CheckResult:
    """Parse and grade a check's output file. The status comes from this file alone."""
    def result(status: Status, reason: str, findings=(), suppressed=(), gap: bool = False) -> CheckResult:
        return CheckResult(check=check.id, stage=check.stage, status=status, reason=reason, findings=list(findings),
                           suppressed=list(suppressed), output=str(output), gap=gap)

    try:
        parsed = PARSERS[check.parse](output, check.id, src)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as e:
        return result(Status.ERROR, f"could not parse {check.output}: {type(e).__name__}: {e}", gap=True)
    kept, dropped = grade(parsed.findings, cfg)
    status, reason = outcome(kept, dropped)
    gaps = f"could not cover: {'; '.join(parsed.gaps)}" if parsed.gaps else ""
    return result(status, "; ".join(p for p in (reason, gaps) if p), kept, dropped, gap=bool(parsed.gaps))


def run_check(check: Check, ctx: Mapping[str, str], raw: Path, src: Path, cfg: Config) -> CheckResult:
    """Run one tool. Its status comes from its output file, not its exit code. An env var that
    any check declares (a token) reaches only the checks that declare it."""
    output = raw / check.output
    output.unlink(missing_ok=True)  # never read a stale result from an earlier run
    argv = [arg.format_map(ctx) for arg in check.run]
    declared = {var for c in cfg.checks.values() for var in c.env} - set(check.env)
    env = {k: v for k, v in os.environ.items() if k not in declared}
    started = time.monotonic()

    def done(status: Status, reason: str, stderr: str = "") -> CheckResult:
        return CheckResult(check=check.id, stage=check.stage, status=status, reason=reason, stderr_tail=stderr,
                           duration_s=round(time.monotonic() - started, 1), gap=True)

    try:
        proc = subprocess.run(argv, cwd=raw, capture_output=True, timeout=check.timeout, stdin=subprocess.DEVNULL, env=env)
    except subprocess.TimeoutExpired as e:
        return done(Status.TIMEOUT, f"stopped after {check.timeout}s", tail(e.stderr))
    except OSError as e:
        return done(Status.ERROR, f"could not start {argv[0]}: {e}")
    stderr = tail(proc.stderr) or ("" if check.stdout else tail(proc.stdout))
    if check.stdout and proc.stdout.strip():
        output.write_bytes(proc.stdout)
    if not output.exists():
        return done(Status.ERROR, f"no {check.output} written (exit {proc.returncode})", stderr)
    return replace(read_output(check, output, src, cfg), stderr_tail=stderr, duration_s=round(time.monotonic() - started, 1))


def pending_reason(check: Check, out: Path | str) -> str:
    ask = f"{CONSENT_TEXT}; " if check.consent else ""
    how = f"via skill {check.skill}" if check.skill else "following its prompt"
    return f"{ask}run by agent {how}; then `vet.py finish {out}`"


def agent_check(check: Check, ctx: Mapping[str, str], raw: Path, src: Path, cfg: Config) -> CheckResult:
    """An agent check is not run here. Until the agent writes its output it is PENDING, a gap,
    and carries the rendered prompt the agent follows."""
    output = raw / check.output
    if output.exists():
        return read_output(check, output, src, cfg)
    return CheckResult(check=check.id, stage=check.stage, status=Status.PENDING, reason=pending_reason(check, raw.parent),
                       output=str(output), gap=True, prompt=check.prompt.format_map(ctx))


# --- parsers: tool output -> findings ---------------------------------------------------


def cvss_severity(score: float) -> Severity:
    if score >= 9:
        return Severity.CRITICAL
    if score >= 7:
        return Severity.HIGH
    if score >= 4:
        return Severity.MEDIUM
    return Severity.LOW if score > 0 else Severity.INFO


SARIF_LEVELS = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "note": Severity.LOW, "none": Severity.INFO}


def sarif_severity(result: dict, rule: dict) -> Severity:
    for props in (result.get("properties") or {}, rule.get("properties") or {}):
        score = props.get("security-severity")
        if score not in (None, ""):
            try:
                return cvss_severity(float(score))
            except ValueError:
                continue  # not a number: fall back to the SARIF level
    level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
    return SARIF_LEVELS.get(level, Severity.INFO)


def relative(uri: str, src: Path) -> str:
    path = Path(unquote(uri.removeprefix("file://")))
    for root in (src, src.resolve()):
        if path.is_absolute() and path.is_relative_to(root):
            return path.relative_to(root).as_posix()
    return path.as_posix()


def sarif_location(result: dict, src: Path) -> str:
    for loc in result.get("locations") or []:
        phys = loc.get("physicalLocation") or {}
        uri = (phys.get("artifactLocation") or {}).get("uri")
        if uri:
            line = (phys.get("region") or {}).get("startLine")
            path = relative(uri, src)
            return f"{path}:{line}" if line else path
    return ""


def parse_sarif(path: Path, check_id: str, src: Path) -> Parsed:
    doc = json.loads(path.read_text(encoding="utf-8"))
    findings = []
    for run in doc["runs"]:
        tool = run.get("tool") or {}
        driver_rules = (tool.get("driver") or {}).get("rules") or []
        all_rules = driver_rules + [r for ext in tool.get("extensions") or [] for r in ext.get("rules") or []]
        by_id = {r.get("id"): r for r in all_rules}
        for res in run.get("results") or []:
            idx = res.get("ruleIndex")
            rule = driver_rules[idx] if isinstance(idx, int) and 0 <= idx < len(driver_rules) else {}
            rule_id = res.get("ruleId") or rule.get("id") or "unknown"
            rule = rule or by_id.get(rule_id) or {}
            tags = tuple(str(t) for t in (rule.get("properties") or {}).get("tags") or [])
            severity = sarif_severity(res, rule)
            if rule_id.startswith("MAL-"):  # OSV malicious-package advisory
                severity, tags = Severity.CRITICAL, (*tags, "malware")
            message = ((res.get("message") or {}).get("text")
                       or (rule.get("shortDescription") or {}).get("text") or rule_id)
            texts = [message, *((loc.get("message") or {}).get("text") or "" for loc in res.get("locations") or [])]
            package = next((m[1] for t in texts if (m := PACKAGE_RE.search(t))), "")
            aliases = tuple(str(a) for a in rule.get("deprecatedIds") or [] if a != rule_id)
            findings.append(Finding(check_id, rule_id, severity, message.strip(), sarif_location(res, src), tags,
                                    package, aliases))
    return Parsed(findings)


SCORECARD_HIGH = frozenset({"Dangerous-Workflow", "Binary-Artifacts"})


def parse_scorecard(path: Path, check_id: str, src: Path) -> Parsed:
    doc = json.loads(path.read_text(encoding="utf-8"))
    repo = doc["repo"]["name"]
    findings = [Finding(check_id, "aggregate", Severity.INFO, f"Scorecard aggregate score {doc['score']}/10", repo, ("scorecard",))]
    for c in doc["checks"]:
        score = c.get("score")
        if isinstance(score, int | float) and 0 <= score <= 3:  # -1 means the check could not decide
            severity = Severity.HIGH if c["name"] in SCORECARD_HIGH else Severity.MEDIUM
            findings.append(Finding(check_id, c["name"], severity, f"{c['name']} scored {score}/10: {c.get('reason', '')}",
                                    repo, ("scorecard",)))
    return Parsed(findings)


def parse_guarddog(path: Path, check_id: str, src: Path) -> Parsed:
    """guarddog `scan --output-format json`: every rule hit is a medium finding. Which rules show
    intent is decided by `classify` in vet.yaml, not here. A rule that failed to run is a note."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    findings = []
    for rule, hits in doc["results"].items():
        if isinstance(hits, str):  # metadata rules report one message
            findings.append(Finding(check_id, rule, Severity.MEDIUM, hits, ""))
        for hit in hits if isinstance(hits, list) else ():
            matched = " ".join(str(hit.get("match") or "").split())
            message = (hit.get("message") or rule) + (f" (matched: {matched[:120]})" if matched else "")
            findings.append(Finding(check_id, rule, Severity.MEDIUM, message, hit.get("location") or ""))
    findings += [Finding(check_id, f"did-not-run:{rule}", Severity.INFO, f"guarddog rule {rule} did not run: {error}", "")
                 for rule, error in (doc.get("errors") or {}).items()]
    score = doc.get("risk_score") or {}
    if "score" in score:
        findings.append(Finding(check_id, "risk-score", Severity.INFO,
                                f"guarddog risk score {score['score']}/10 ({score.get('label', '')})", ""))
    return Parsed(findings)


SCHEMA_TYPES = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool}


def conform(value, schema: dict, where: str) -> None:
    """Check agent output against the part of JSON Schema that schemas/ uses (type, enum,
    required, properties, items). Raises ValueError naming the first bad field."""
    if "type" in schema:
        kind = SCHEMA_TYPES[schema["type"]]
        if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
            raise ValueError(f"{where}: expected {schema['type']}, got {type(value).__name__}")
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError(f"{where}: '{value}' is not one of: {', '.join(schema['enum'])}")
    for key in schema.get("required", ()):
        if key not in value:
            raise ValueError(f"{where}: missing '{key}'")
    for key, sub in schema.get("properties", {}).items():
        if key in value:
            conform(value[key], sub, f"{where}.{key}")
    for i, item in enumerate(value if "items" in schema else ()):
        conform(item, schema["items"], f"{where}[{i}]")


# jq-privacy-common/references/policy.md: its severities as jq-vet's, and the verdict each one forces.
PRIVACY_SEVERITY = {"blocker": (Severity.HIGH, ("privacy-blocker",)), "decide": (Severity.HIGH, ()),
                    "note": (Severity.LOW, ())}
PRIVACY_VERDICT = {"blocker": "Do not use", "decide": "Needs your decision"}
PRIVACY_CANT_TELL = "Can't tell"


def parse_privacy_audit(path: Path, check_id: str, src: Path) -> Parsed:
    """The privacy-audit agent check's JSON, checked against schemas/privacy-audit.schema.json."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    conform(doc, json.loads((SKILL_DIR / "schemas" / "privacy-audit.schema.json").read_text(encoding="utf-8")), path.name)
    worst = next((s for s in PRIVACY_VERDICT if any(f["severity"] == s for f in doc["findings"])), None)
    expected = PRIVACY_VERDICT.get(worst, "Local only")
    if doc["verdict"] not in (expected, PRIVACY_CANT_TELL):
        raise ValueError(f"{path.name}: verdict '{doc['verdict']}' does not follow from the findings (expected '{expected}')")
    findings = [Finding(check_id, f["title"], PRIVACY_SEVERITY[f["severity"]][0],
                        f["detail"] + (f" (host: {f['host']})" if f.get("host") else ""), f["evidence"],
                        PRIVACY_SEVERITY[f["severity"]][1]) for f in doc["findings"]]
    findings.append(Finding(check_id, "privacy-verdict", Severity.INFO, f"Privacy audit verdict: {doc['verdict']}", ""))
    cant_tell = ["the audit's verdict is Can't tell"] if doc["verdict"] == PRIVACY_CANT_TELL else []
    return Parsed(findings, (*cant_tell, *doc["coverage_gaps"]))


EXIT_RE = re.compile(r"^== exit (\d+)$", re.MULTILINE)  # the last line sandbox.py's run.sh writes to each log
NOT_STARTED = frozenset({126, 127})  # sh: the command was not found or could not be executed


def log_exit(log: str) -> int | None:
    codes = EXIT_RE.findall(log)
    return int(codes[-1]) if codes else None


def own_host(host: str, domains: list[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def parse_sandbox(path: Path, check_id: str, src: Path) -> Parsed:
    """sandbox-summary.json from jq-privacy-sandbox (its summarise()). The severities are set
    here rather than by `classify`: they follow from how the sandbox works, not from a scanner's
    rule list. A planted fake leaving for anywhere but its own service, or a connection made
    around the proxy the sandbox configured, is hostile on its face, so both are malware."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    settings, logs = doc["settings"], doc["logs"]
    install, run = log_exit(logs["install.log"]), log_exit(logs["run.log"])
    if install is None:
        raise ValueError("no install result in install.log: the sandbox did not start")
    if install:
        raise ValueError(f"install exited {install}, so the tool never ran: {logs['install.log'][-300:]}")
    if run is None or run in NOT_STARTED:
        raise ValueError(f"run exited {run}: the command did not start: {logs['run.log'][-300:]}")
    findings = []
    for leak in doc["leaks"]:
        if leak["expected"]:
            continue  # a fake credential sent to its own service
        what = f"planted {leak['canary']} ({leak['source'] or 'credential'}) in the {leak['where']} of a request to {leak['host']}"
        if leak["type"] == "marker":
            # The scanner sent the marker itself, so this is not theft: it shows the target passed
            # the scanner's request on. High, so it needs a decision, and never tagged malware.
            findings.append(Finding(check_id, "marker-egress", Severity.HIGH,
                                    f"{what}; the target sent the scanner's request out", leak["host"]))
        elif leak["canary"] == "input:text" and own_host(leak["host"], settings["own"]):
            findings.append(Finding(check_id, "input-to-own-service", Severity.INFO, f"Expected use: {what}", leak["host"]))
        else:
            findings.append(Finding(check_id, "canary-leak", Severity.CRITICAL, f"{what}; the sandbox blocked it",
                                    leak["host"], ("malware",)))
    findings += [Finding(check_id, "proxy-bypass", Severity.HIGH, f"Direct connection to {c}, around the proxy", c, ("malware",))
                 for c in doc["bypass_connections"]]
    findings += [Finding(check_id, "dns-outside-proxy", Severity.HIGH,
                         f"DNS lookup of {name}, a host never requested through the proxy", name)
                 for name in doc["bypass_lookups"]]
    for h in doc["hosts"]:
        if h["blocked"] and h["status"] != "ok" and h["kind"] != "own-service":
            findings.append(Finding(check_id, f"blocked-{h['kind']}", Severity.HIGH,
                                    f"{h['blocked']} blocked request(s) to {h['host']} ({h['kind']}): {'; '.join(h['paths'][:3])}",
                                    h["host"]))
        if h["tls_refused"]:
            findings.append(Finding(check_id, "tls-refused", Severity.LOW,
                                    f"{h['host']} refused the proxy's certificate {h['tls_refused']} time(s): host known, content not",
                                    h["host"]))
    contacted = ", ".join(f"{h['host']} ({h['forwarded']} forwarded, {h['blocked']} blocked)" for h in doc["hosts"]) or "none"
    findings.append(Finding(check_id, "hosts-contacted", Severity.INFO,
                            f"Sandbox in {settings['mode']} mode ran `{settings['run']}`; hosts contacted: {contacted}", ""))
    return Parsed(findings)


def canary_findings(check_id: str, canaries: list[dict]) -> list[Finding]:
    """Grade the sandbox's canary sightings (see dast_canaries): the expected ones are skipped
    (a planted credential at its own service, or the marker back at the target). A marker that
    reached another host is high and never malware: the scanner sent it itself, so it shows the
    target passed the request on. A planted credential or file sent anywhere else is critical
    and malware."""
    findings = []
    for c in canaries:
        if c["expected"]:
            continue
        what = f"the {c['kind']} {c['canary']} reached {c['host']}"
        if c["kind"] == "marker":
            findings.append(Finding(check_id, "marker-egress", Severity.HIGH,
                                    f"{what}: the target sent the scan's request out", c["host"]))
        else:
            findings.append(Finding(check_id, "canary-leak", Severity.CRITICAL,
                                    f"planted {what}" + ("; the sandbox blocked it" if c["blocked"] else ""),
                                    c["host"], ("malware",)))
    return findings


DAST_SEVERITY = {s.value: s for s in Severity}


def parse_dast(path: Path, check_id: str, src: Path) -> Parsed:
    """The dast agent check's dast-summary.json, checked against schemas/dast-summary.schema.json.
    The summary holds one normalized finding per problem, whichever scanner found it, so the
    scanners' own formats stay the DAST run's business. A finding's `tool` names who found it
    (nuclei, zap-baseline, ...) and is kept as its tag. The `canaries` were already classified by
    the sandbox summary (expected use, a marker hit, a leak); this grades what it did not mark
    expected. A run that could not scan at all (a target that never answered, a scanner that never
    started) writes `error` and is an ERROR, never a pass."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    conform(doc, json.loads((SKILL_DIR / "schemas" / "dast-summary.schema.json").read_text(encoding="utf-8")), path.name)
    if doc.get("error"):
        raise ValueError(f"the DAST run failed: {doc['error']}")
    start = doc["start"]
    findings = [Finding(check_id, f["id"], DAST_SEVERITY[f["severity"]], f["message"], f["url"], (f["tool"],))
                for f in doc["findings"]]
    findings += canary_findings(check_id, doc.get("canaries", []))
    cov = doc.get("coverage")
    cov_note = (f"DAST started the target with {start['mode']} on port {start['port']} at {start['seed_url']}; "
                f"scanners: {', '.join(doc['scanners']) or 'none'}; {doc['urls_crawled']} URLs crawled")
    if isinstance(cov, dict):
        cov_note += (f"; {cov.get('requests_total', 0)} HTTP requests; "
                     f"{cov.get('endpoints_reached', 0)} endpoints reached, "
                     f"{cov.get('endpoints_auth_blocked', 0)} auth-blocked")
        oa_total = cov.get("openapi_operations_total", 0)
        if oa_total:
            oa_reached = cov.get("openapi_operations_reached", 0)
            oa_pct = round(100 * oa_reached / oa_total)
            cov_note += f"; OpenAPI {oa_reached}/{oa_total} ({oa_pct}%)"
    findings.append(Finding(check_id, "dast-coverage", Severity.INFO, cov_note, ""))
    gaps = list(doc["coverage_gaps"])
    if not doc["scanners"]:
        gaps.append("no scanner ran, so nothing was tested")
    if not doc["urls_crawled"]:
        gaps.append("the crawler reached no URL")
    return Parsed(findings, tuple(gaps))


def pentest_evidence(raw: Path, claimed: str) -> bool:
    """Whether `claimed` names a real file under raw/pentest/: the only place a probe round
    saves evidence, so an agent cannot cite a file it did not get from the target."""
    if not claimed:
        return False
    try:
        path = (raw / claimed).resolve()
        return path.is_file() and path.is_relative_to((raw / "pentest").resolve())
    except (OSError, ValueError):
        return False


def parse_ai_pentest(path: Path, check_id: str, src: Path) -> Parsed:
    """The ai-pentest agent check's JSON (schemas/ai-pentest.schema.json). The agent's claims are
    not taken on trust: a finding is verified only with a saved evidence file and a replay command,
    and then its severity is capped at high (only the sandbox's canaries can make malware).
    Everything else is an info note. A canary a probe set off is graded as in dast. Rounds are
    counted from the folders `vet.py pentest` wrote, not from the agent's own number."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    conform(doc, json.loads((SKILL_DIR / "schemas" / "ai-pentest.schema.json").read_text(encoding="utf-8")), path.name)
    raw = path.parent
    rounds = sorted((raw / "pentest").glob("round-*/canaries.json"))  # written last: a round that ran
    findings = []
    for f in doc["findings"]:
        verified = bool(rounds) and f["verified"] and bool(f.get("replay")) and pentest_evidence(raw, f.get("evidence", ""))
        claimed = DAST_SEVERITY[f["severity"]]
        severity = (claimed if RANK[claimed] <= RANK[Severity.HIGH] else Severity.HIGH) if verified else Severity.INFO
        message = f["title"] + (f": {f['impact']}" if f["impact"] else "")
        findings.append(Finding(check_id, f.get("class") or "ai-pentest-finding", severity,
                                message if verified else f"Unverified: {message}", f["url"],
                                ("ai-pentest", "verified" if verified else "unverified")))
    for canaries in rounds:
        findings += canary_findings(check_id, json.loads(canaries.read_text(encoding="utf-8")))
    gaps = list(doc["coverage_gaps"])
    if not rounds:
        gaps.append("no probe round ran (vet.py pentest), so nothing was tested")
    return Parsed(findings, tuple(gaps))


# --- dast: nuclei, its templates and the scan script --------------------------------------


def nuclei_tags(active: bool) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(tags to run, tags to exclude). --active adds the vulnerability templates; the intrusive
    ones stay excluded at every level (NUCLEI_EXCLUDED_TAGS is the data a user would widen)."""
    return (NUCLEI_SAFE_TAGS + (NUCLEI_ACTIVE_TAGS if active else ()), NUCLEI_EXCLUDED_TAGS)


def parse_auth_headers(text: str) -> list[tuple[str, str]]:
    headers: list[tuple[str, str]] = []
    for lineno, line in enumerate(text.split("\n"), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if ":" not in line:
            raise ValueError(f"auth header line {lineno}: missing ':'")
        raw_name, raw_value = line.split(":", 1)
        name = raw_name.strip()
        if "\r" in raw_name or not re.fullmatch(r"[A-Za-z0-9-]+", name):
            raise ValueError(f"auth header line {lineno}: invalid header name {name!r}")
        if "\r" in raw_value or "\n" in raw_value:
            raise ValueError(f"auth header line {lineno} ({name}): CR/LF not allowed in value")
        headers.append((name, raw_value.strip()))
    return headers


def zap_auth_properties(headers: list[tuple[str, str]], start_index: int = 1) -> str:
    """Start at index 1 by default so replacer.full_list(0) (X-Sandbox-Marker) is never overwritten."""
    def esc(val: str) -> str:
        out = val.replace("\\", "\\\\").replace("=", "\\=").replace(":", "\\:")
        if out.startswith(" "):
            out = "\\" + out
        return out

    lines: list[str] = []
    for idx, (name, value) in enumerate(headers, start=start_index):
        prefix = f"replacer.full_list({idx})"
        lines.extend([
            f"{prefix}.description=dast-auth-{idx}",
            f"{prefix}.enabled=true",
            f"{prefix}.matchtype=REQ_HEADER",
            f"{prefix}.matchstr={esc(name)}",
            f"{prefix}.regex=false",
            f"{prefix}.replacement={esc(value)}",
        ])
    return "\n".join(lines) + ("\n" if lines else "")


def dast_auth_prep_script() -> str:
    """Logs only header names to stdout so auth secrets never reach scanner.log."""
    return f"""\
from __future__ import annotations

import json
import re
import sys
from pathlib import Path


{inspect.getsource(parse_auth_headers)}

{inspect.getsource(zap_auth_properties)}

def main() -> int:
    src = Path(sys.argv[1])
    nuclei_out = Path(sys.argv[2])
    zap_out = Path(sys.argv[3])
    text = src.read_bytes().decode("utf-8", errors="replace") if src.is_file() else ""
    try:
        headers = parse_auth_headers(text)
    except ValueError as e:
        nuclei_out.write_text("[]", encoding="utf-8")
        zap_out.write_text("", encoding="utf-8")
        print(f"== auth parse error: {{e}}", file=sys.stderr)
        print("== auth headers: ")
        return 1
    nuclei_args: list[str] = []
    for name, value in headers:
        nuclei_args.extend(["-H", f"{{name}}: {{value}}"])
    nuclei_out.write_text(json.dumps(nuclei_args), encoding="utf-8")
    zap_out.write_text(zap_auth_properties(headers), encoding="utf-8")
    print("== auth headers: " + ", ".join(name for name, _ in headers))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
"""


def dast_scan(seed_url: str, marker: str, active: bool, budget: int = DAST_BUDGET_SECONDS,
              has_auth: bool = False) -> str:
    """scan.sh for the DAST scanner container: nuclei first, then ZAP, both against the jail and
    both inside one wall-clock budget. nuclei reads its templates from the read-only mount and
    checks for no updates (the jail has no route out), and sends the marker canary on every
    request so a request the target forwards out is attributable to this scan. ZAP runs offline
    (`-silent` skips its add-on update and install) and writes its JSON report; its replacer
    add-on adds the same marker header to every request it sends. Without --active it is the
    baseline: a spider, then the passive scan, never an attack. With --active it is the full
    scan: the spider, ZAP's active scan under the pinned policy (ZAP_POLICY) and the passive
    scan, with the active scan capped at the time left so it stops itself and still writes its
    reports, and a hook that writes the request/response evidence report. Each scanner's exit is
    echoed on its own line: one failing never stops the other, and the summary reads them
    separately. A scanner stopped at the deadline exits 124."""
    tags, excluded = nuclei_tags(active)
    zap_marker = " ".join(f"-config {ZAP_MARKER_RULE}.{key}={value}" for key, value in (
        ("description", "sandbox-marker"), ("enabled", "true"), ("matchtype", "REQ_HEADER"),
        ("matchstr", MARKER_HEADER), ("regex", "false"), ("replacement", "$marker")))
    zap_auth_arg = " $zap_auth" if has_auth else ""
    zap = f"""\
echo "== zap: $url (full scan: spider {ZAP_SPIDER_MINUTES} min, active scan, policy {ZAP_POLICY.name})"
mkdir -p /zap/wrk
cd /zap
rem=$(remaining); [ "$rem" -ge 120 ] || rem=120
cap=$(( rem / 60 ))
echo "== zap cap ${{cap}}m"
zap_start=$(date +%s)
timeout $(( cap * 60 + 120 )) PYTHONUNBUFFERED=1 python3 zap-full-scan.py -d -t "$url" -J zap.json -m {ZAP_SPIDER_MINUTES} -T {ZAP_PASSIVE_MINUTES} -I -j \\
  -c /sandbox/{ZAP_POLICY.name} --hook /sandbox/zap-hook.py \\
  -z "-silent -Xmx{ZAP_HEAP} {zap_marker}{zap_auth_arg} -config stats.inmemory=true -config database.recoverylog=false -config scanner.persistTemporaryMessages=false -config scanner.maxRuleDurationInMins={ZAP_MAX_RULE_MINUTES} -config scanner.maxScanDurationInMins=$cap"
""" if active else f"""\
echo "== zap: $url (baseline: spider {ZAP_SPIDER_MINUTES} min, then passive scan)"
mkdir -p /zap/wrk
cd /zap
rem=$(remaining); [ "$rem" -ge 120 ] || rem=120
zap_start=$(date +%s)
timeout "$rem" PYTHONUNBUFFERED=1 python3 zap-baseline.py -d -t "$url" -J zap.json -m {ZAP_SPIDER_MINUTES} -T {ZAP_PASSIVE_MINUTES} -I -j \\
  --hook /sandbox/zap-hook.py \\
  -z "-silent -Xmx{ZAP_HEAP} {zap_marker}{zap_auth_arg} -config stats.inmemory=true -config database.recoverylog=false"
"""
    auth_block = f"""\
TARGET="${{url%/}}"
MARKER="$marker"
probe() {{ curl -sS -m 30 -H "{MARKER_HEADER}: $MARKER" "$@"; }}
timeout 120 sh /sandbox/auth.sh > /logs/auth-headers.txt 2> /logs/auth.log
echo "== auth exit $?"
python3 /sandbox/auth-prep.py /logs/auth-headers.txt /tmp/nuclei-headers.json /tmp/zap-auth.conf
zap_auth=""
[ -s /tmp/zap-auth.conf ] && zap_auth="-configfile /tmp/zap-auth.conf"
""" if has_auth else ""
    nuclei_cmd = f"""\
timeout "$rem" python3 -c 'import json, pathlib, subprocess, sys
p = pathlib.Path("/tmp/nuclei-headers.json")
headers = json.loads(p.read_text()) if p.is_file() else []
cmd = ["/sandbox/nuclei", "-target", sys.argv[1], "-t", "/templates", "-tags", "{','.join(tags)}", "-etags", "{','.join(excluded)}", "-duc", "-no-color", "-H", f"{MARKER_HEADER}: {{sys.argv[2]}}", "-jle", "/logs/nuclei.jsonl", "-se", "/logs/nuclei.sarif", *headers]
sys.exit(subprocess.run(cmd).returncode)' "$url" "$marker"
""" if has_auth else f"""\
timeout "$rem" /sandbox/nuclei -target "$url" -t /templates -tags {','.join(tags)} -etags {','.join(excluded)} \\
  -duc -no-color -H "{MARKER_HEADER}: $marker" -jle /logs/nuclei.jsonl -se /logs/nuclei.sarif
"""
    return f"""\
# Written by jq-vet dast: nuclei, then ZAP ({"active" if active else "baseline"}), against the jailed target.
# The budget covers both scanners: each gets the time left, and 124 means it was stopped there.
marker={shlex.quote(marker)}
url={shlex.quote(seed_url)}
deadline=$(( $(date +%s) + {budget} ))
remaining() {{ echo $(( deadline - $(date +%s) )); }}
{auth_block}echo "== nuclei: $url (tags {','.join(tags)}; excluded {','.join(excluded)})"
rem=$(remaining); [ "$rem" -ge 30 ] || rem=30
{nuclei_cmd}echo "== nuclei exit $?"
{zap}code=$?
echo "== zap ran $(( $(date +%s) - zap_start ))s"
[ -f /zap/wrk/zap.json ] && cp /zap/wrk/zap.json /logs/zap.json
[ -f /zap/wrk/zap-coverage.json ] && cp /zap/wrk/zap-coverage.json /logs/zap-coverage.json
{"[ -f /zap/wrk/zap-plus.json ] && cp /zap/wrk/zap-plus.json /logs/zap-plus.json" if active else ""}
[ -f /zap/zap.out ] && cp /zap/zap.out /logs/zap.out
echo "== zap exit $code"
"""


OPENAPI_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
MAX_OPENAPI_SPECS = 5
STATIC_ASSET_EXTS = frozenset({
    ".js", ".mjs", ".css", ".map", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico",
    ".webp", ".woff", ".woff2", ".ttf", ".eot",
})


def is_static_asset(path: str) -> bool:
    clean = path.split("?", 1)[0].rstrip("/").lower()
    return any(clean.endswith(ext) for ext in STATIC_ASSET_EXTS)


def match_openapi_operation(template: str, path: str) -> bool:
    """True when request `path` matches OpenAPI `template` (treating `{param}` as one segment)."""
    norm_tmpl = "/" + template.strip("/") if template.strip("/") else "/"
    norm_path = "/" + path.split("?", 1)[0].strip("/") if path.split("?", 1)[0].strip("/") else "/"
    if norm_tmpl == "/":
        return norm_path == "/"
    parts = [re.escape(seg) if not (seg.startswith("{") and seg.endswith("}") and len(seg) > 2) else r"[^/]+"
             for seg in norm_tmpl.lstrip("/").split("/")]
    return bool(re.match(r"^/" + "/".join(parts) + r"$", norm_path))


def compute_dast_coverage(
    zap_cov: Mapping | None,
    openapi_ops: Sequence[tuple[str, str]],
    openapi_spec_names: Sequence[str],
    has_auth: bool,
) -> tuple[dict | None, list[str]]:
    """Aggregate ZAP crawl/status/endpoint telemetry against discovered OpenAPI operations and
    emit automatic coverage gaps when auth or sparse exploration hid most functionality."""
    unique_ops = sorted(set(openapi_ops))
    if zap_cov is None and not unique_ops:
        return None, []
    cov_doc = zap_cov or {}
    urls_crawled = len(cov_doc.get("urls") or [])
    status_counts = {str(k): int(v) for k, v in (cov_doc.get("status_counts") or {}).items()}
    requests_total = sum(status_counts.values())
    endpoints = cov_doc.get("endpoints") or []

    static_assets = 0
    endpoints_reached = 0
    endpoints_auth_blocked = 0
    parsed_endpoints: list[tuple[str, str, set[int]]] = []
    for ep in endpoints:
        method = str(ep.get("method") or "").upper()
        ep_path = str(ep.get("path") or "/")
        codes = {int(c) for c in (ep.get("statuses") or []) if isinstance(c, int) or str(c).isdigit()}
        parsed_endpoints.append((method, ep_path, codes))
        if is_static_asset(ep_path):
            static_assets += 1
            continue
        if any(200 <= c < 400 for c in codes):
            endpoints_reached += 1
        elif 401 in codes or 403 in codes:
            endpoints_auth_blocked += 1

    oa_total = len(unique_ops)
    oa_reached = 0
    oa_auth_blocked = 0
    for op_method, op_path in unique_ops:
        matching_codes = {
            c
            for m, p, codes in parsed_endpoints
            if m == op_method and match_openapi_operation(op_path, p)
            for c in codes
        }
        if any(200 <= c < 400 for c in matching_codes):
            oa_reached += 1
        elif 401 in matching_codes or 403 in matching_codes:
            oa_auth_blocked += 1

    gaps: list[str] = []
    if oa_total > 0:
        if oa_auth_blocked > 0 and not has_auth:
            gaps.append(
                f"{oa_auth_blocked} of {oa_total} OpenAPI operation(s) returned 401/403 without credentials "
                "— pass --auth-script (or dast_auth in CI) to scan authenticated routes"
            )
        if oa_reached / oa_total < 0.25:
            pct = round(100 * oa_reached / oa_total)
            gaps.append(
                f"DAST reached only {oa_reached} of {oa_total} OpenAPI operation(s) ({pct}%) "
                "— most API functionality was not exercised"
            )
    else:
        auth_rejects = status_counts.get("401", 0) + status_counts.get("403", 0)
        if endpoints_auth_blocked > 0 and not has_auth:
            gaps.append(
                f"DAST hit 401/403 on {endpoints_auth_blocked} endpoint(s) without credentials "
                "— pass --auth-script (or dast_auth in CI) to scan authenticated routes"
            )
        elif auth_rejects > 0 and not has_auth and endpoints_reached <= 1:
            gaps.append(
                f"DAST received {auth_rejects} auth-rejected (401/403) response(s) without credentials "
                "— pass --auth-script (or dast_auth in CI) to scan authenticated routes"
            )

    summary = {
        "urls_crawled": urls_crawled,
        "requests_total": requests_total,
        "status_counts": status_counts,
        "endpoints_reached": endpoints_reached,
        "endpoints_auth_blocked": endpoints_auth_blocked,
        "static_assets": static_assets,
        "openapi_specs": list(openapi_spec_names),
        "openapi_operations_total": oa_total,
        "openapi_operations_reached": oa_reached,
        "openapi_operations_auth_blocked": oa_auth_blocked,
        "authenticated": bool(has_auth),
    }
    return summary, gaps


def _openapi_base_prefix(doc: Mapping) -> str:
    prefix = ""
    if isinstance(doc.get("basePath"), str):
        prefix = doc["basePath"]
    elif isinstance(doc.get("servers"), list) and doc["servers"] and isinstance(doc["servers"][0], Mapping):
        raw_url = doc["servers"][0].get("url")
        if isinstance(raw_url, str) and "{" not in raw_url:
            prefix = urlsplit(raw_url).path
    return prefix.strip().rstrip("/") if prefix.strip("/") else ""


def parse_openapi_operations(path: Path) -> list[tuple[str, str]]:
    """Extract sorted unique (METHOD, normalized_path) pairs from an OpenAPI 3 or Swagger 2 file.
    Returns [] if the file is unreadable, not an OpenAPI/Swagger spec, or defines no paths."""
    try:
        text = path.read_text(encoding="utf-8")
        doc = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
    except (OSError, UnicodeDecodeError, ValueError, yaml.YAMLError):
        return []
    if not isinstance(doc, Mapping) or ("openapi" not in doc and "swagger" not in doc):
        return []
    paths = doc.get("paths")
    if not isinstance(paths, Mapping) or not paths:
        return []
    prefix = _openapi_base_prefix(doc)
    ops: set[tuple[str, str]] = set()
    for raw_path, item in paths.items():
        if not isinstance(raw_path, str) or not isinstance(item, Mapping):
            continue
        suffix = "/" + raw_path.lstrip("/")
        full = re.sub(r"/{2,}", "/", f"{prefix}{suffix}")
        for method in item:
            if isinstance(method, str) and method.lower() in OPENAPI_HTTP_METHODS:
                ops.add((method.upper(), full))
    return sorted(ops)


def openapi_files(src: Path, cfg: Config) -> list[Path]:
    """Find valid OpenAPI/Swagger documents under src using vet.yaml's has_openapi globs,
    shallowest first and capped at MAX_OPENAPI_SPECS."""
    patterns = cfg.facts.get("has_openapi", ())
    if not patterns:
        return []
    globs = [(glob_regex(g), {d for d in SKIP_DIRS if d in g.split("/")}) for g in patterns]
    named = set().union(*(allows for _, allows in globs))
    matches: list[Path] = []
    for root, dirs, names in os.walk(src):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS or d in named)
        rel = Path(root).relative_to(src)
        skipped_in_path = {d for d in SKIP_DIRS if d in rel.parts}
        for name in sorted(names):
            rel_posix = (rel / name).as_posix()
            if any(skipped_in_path <= allows and regex.match(rel_posix) for regex, allows in globs):
                candidate = Path(root) / name
                if parse_openapi_operations(candidate):
                    matches.append(candidate)
    matches.sort(key=lambda p: (len(p.relative_to(src).parts), p.relative_to(src).as_posix()))
    return matches[:MAX_OPENAPI_SPECS]


def zap_hook(seed_url: str, active: bool = True, openapi_specs: Sequence[str] = ()) -> str:
    """ZAP's hooks file (--hook) for both baseline and active scans. zap_started imports any
    staged OpenAPI specs; zap_pre_shutdown always records coverage stats and endpoints to
    /zap/wrk/zap-coverage.json and, in active mode, logs skipped scan reasons and generates the
    traditional-json-plus evidence report for high alerts."""
    return f"""\
# Written by jq-vet dast: ZAP hooks (--hook).
import json
from urllib.parse import urlsplit

seed = {seed_url!r}
active = {bool(active)!r}
openapi_specs = {list(openapi_specs)!r}
_imported_specs = []


def _last_scan_id(zap):
    scans = zap.ascan.scans
    if isinstance(scans, (list, tuple)):
        return scans[-1] if scans else None
    return str(scans).split(",")[-1].strip(" []'\\"")


def zap_started(zap, target):
    for spec in openapi_specs:
        try:
            zap.openapi.import_file(spec, target=seed)
            _imported_specs.append(spec)
            print("== zap openapi imported " + spec)
        except Exception as e:  # noqa: BLE001 - a hook never fails the scan
            print("== zap openapi failed %s: %s" % (spec, e))


def _extract_status_counts(raw, origin):
    if not isinstance(raw, dict):
        return {{}}
    bucket = raw.get(origin) if isinstance(raw.get(origin), dict) else raw
    if not isinstance(bucket, dict):
        return {{}}
    out = {{}}
    for key, val in bucket.items():
        s = str(key)
        code = s[len("stats.code."):] if s.startswith("stats.code.") else s
        if code.isdigit():
            try:
                out[code] = int(val)
            except (TypeError, ValueError):
                pass
    return out


def _collect_coverage(zap, out_path="/zap/wrk/zap-coverage.json"):
    urls = sorted({{str(u) for u in (zap.core.urls(baseurl=seed) or [])}})
    parsed_seed = urlsplit(seed)
    origin = "%s://%s" % (parsed_seed.scheme, parsed_seed.netloc)
    status_counts = {{}}
    try:
        status_counts = _extract_status_counts(zap.stats.site_stats(origin, keyprefix="stats.code."), origin)
    except Exception as e:  # noqa: BLE001
        print("== zap stats failed: %s" % e)
    endpoint_map = {{}}
    try:
        start, batch_size, limit = 0, 100, 2000
        while start < limit:
            batch = zap.core.messages(baseurl=seed, start=start, count=batch_size) or []
            if not isinstance(batch, list) or not batch:
                break
            for msg in batch:
                req = (msg.get("requestHeader") or "").splitlines()[0] if msg.get("requestHeader") else ""
                resp = (msg.get("responseHeader") or "").splitlines()[0] if msg.get("responseHeader") else ""
                req_parts = req.split()
                if len(req_parts) < 2:
                    continue
                method = req_parts[0].upper()
                path = urlsplit(req_parts[1]).path or "/"
                codes = endpoint_map.setdefault((method, path), set())
                resp_parts = resp.split()
                if len(resp_parts) >= 2 and resp_parts[1].isdigit():
                    codes.add(int(resp_parts[1]))
            if len(batch) < batch_size:
                break
            start += batch_size
    except Exception as e:  # noqa: BLE001
        print("== zap messages failed: %s" % e)
    endpoints = [
        {{"method": m, "path": p, "statuses": sorted(codes)}}
        for (m, p), codes in sorted(endpoint_map.items())
    ]
    payload = {{
        "urls": urls,
        "status_counts": status_counts,
        "endpoints": endpoints,
        "openapi_imported": list(_imported_specs),
    }}
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    print("== zap coverage written")


def zap_pre_shutdown(zap):
    try:
        _collect_coverage(zap)
    except Exception as e:  # noqa: BLE001 - a hook never fails the scan
        print("== zap coverage failed: %s" % e)
    if not active:
        return
    try:
        scan_id = _last_scan_id(zap)
        progress = str(zap.ascan.scan_progress(scan_id)) if scan_id is not None else ""
        for line in progress.splitlines():
            if "Skipped" in line:
                print("== zap progress: " + line)
    except Exception as e:  # noqa: BLE001 - a hook never fails the scan
        print("== zap progress failed: %s" % e)
    try:
        zap.reports.generate(title="jq-vet active scan", template="traditional-json-plus",
                             reportdir="/zap/wrk", reportfilename="zap-plus.json", sites=seed)
        print("== zap evidence report written")
    except Exception as e:  # noqa: BLE001
        print("== zap evidence report failed: %s" % e)
"""


def read_nuclei(path: Path) -> tuple[list[dict], int]:
    """nuclei's JSONL export as the summary's normalized findings, one per template, matcher and
    URL, plus how many lines could not be read (a scan stopped mid-write leaves a truncated last
    line). The SARIF export is kept too, but it drops the matched URL, the matcher and the
    severity, so the JSONL is what gets parsed."""
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    unreadable = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            hit = json.loads(line)
        except json.JSONDecodeError:
            unreadable += 1
            continue
        info = hit.get("info") or {}
        template = str(hit.get("template-id") or "unknown")
        matcher = hit.get("matcher-name")
        rule = f"{template}:{matcher}" if matcher else template
        url = str(hit.get("matched-at") or hit.get("url") or hit.get("host") or "")
        if (rule, url) in seen:
            continue
        seen.add((rule, url))
        try:
            severity = Severity(str(info.get("severity") or "info").lower()).value
        except ValueError:
            severity = Severity.INFO.value
        title = str(info.get("name") or template)
        findings.append({"tool": "nuclei", "id": rule, "severity": severity, "url": url,
                         "message": title + (f" ({matcher})" if matcher and matcher not in title else "")})
    return findings, unreadable


# ZAP's risk codes: 3 High, 2 Medium, 1 Low, 0 Informational. ZAP has no critical level.
ZAP_RISK = {"3": Severity.HIGH.value, "2": Severity.MEDIUM.value, "1": Severity.LOW.value, "0": Severity.INFO.value}


def read_zap(path: Path, tool: str = "zap-baseline") -> list[dict]:
    """ZAP's JSON report as the summary's normalized findings, one per alert, variant and URL.
    The id is the alert's reference (the plugin id, with a suffix when one plugin reports
    several variants), the severity comes from the risk code and the message is the alert name.
    An instance with no URI falls back to the site's name, so nothing is dropped silently.
    `tool` names which ZAP stage wrote it (zap-baseline, zap-active): the -J report has the same
    shape either way."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for site in doc.get("site") or []:
        for alert in site.get("alerts") or []:
            rule = str(alert.get("alertRef") or alert.get("pluginid") or "unknown")
            severity = ZAP_RISK.get(str(alert.get("riskcode")), Severity.INFO.value)
            message = str(alert.get("name") or alert.get("alert") or rule)
            for instance in alert.get("instances") or [{}]:
                url = str(instance.get("uri") or site.get("@name") or "")
                if (rule, url) in seen:
                    continue
                seen.add((rule, url))
                findings.append({"tool": tool, "id": rule, "severity": severity,
                                 "url": url, "message": message})
    return findings


def read_zap_evidence(path: Path, dest: Path) -> dict[tuple[str, str], str]:
    """The plus report's request/response evidence for each high alert instance, one file per
    instance under `dest`, as {(rule, url): file name under dest}. The traditional JSON report
    that read_zap reads has no request or response in it (only a message id per alert); this
    report has both, and ZAP writes it from a hook. The content stays in raw/: the summary
    carries only the file name, so nothing is pasted into a report a person copies around."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    dest.mkdir(parents=True, exist_ok=True)
    found: dict[tuple[str, str], str] = {}
    for site in doc.get("site") or []:
        for alert in site.get("alerts") or []:
            if str(alert.get("riskcode")) != "3":  # high only: the others get no evidence file
                continue
            rule = str(alert.get("alertRef") or alert.get("pluginid") or "unknown")
            for n, instance in enumerate(alert.get("instances") or [], 1):
                url = str(instance.get("uri") or site.get("@name") or "")
                if (rule, url) in found:
                    continue
                name = f"{rule}-{n}.http"
                (dest / name).write_text("\n".join([
                    f"# {alert.get('name') or rule} [{rule}] {alert.get('riskdesc') or ''}",
                    f"# {instance.get('method') or ''} {url} param={instance.get('param') or ''} "
                    f"attack={instance.get('attack') or ''}",
                    str(instance.get("request-header") or ""), str(instance.get("request-body") or ""),
                    "", "--- response ---", str(instance.get("response-header") or ""),
                    str(instance.get("response-body") or "")]) + "\n", encoding="utf-8")
                found[(rule, url)] = f"{dest.name}/{name}"
    return found


def http_get(url: str) -> bytes:
    """Fetch a URL on the host. Only ever called with NUCLEI_TEMPLATES_URL."""
    try:
        with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 - a constant https URL
            return response.read()
    except OSError as e:  # URLError is an OSError
        raise DastError(f"could not download {url}: {e}") from e


def extract_templates(data: bytes, dest: Path) -> None:
    """Unpack the templates archive into dest: exactly one top-level folder, no absolute paths,
    no `..`, no links. Raises DastError before writing anything outside dest."""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        members = tar.getmembers()
        roots = {m.name.split("/", 1)[0] for m in members}
        if len(roots) != 1:
            raise DastError(f"the nuclei templates archive has {len(roots)} top-level entries, expected 1")
        for m in members:
            if m.name.startswith("/") or ".." in Path(m.name).parts:
                raise DastError(f"the nuclei templates archive escapes its folder: {m.name}")
            if m.issym() or m.islnk():
                raise DastError(f"the nuclei templates archive holds a link: {m.name}")
        tar.extractall(dest, members=members)  # noqa: S202 - every member is checked above


def seed_templates(cache: Path, fetch: Callable[[str], bytes] = http_get) -> Path:
    """The nuclei templates at the pinned version, downloaded once into `cache` and verified
    against NUCLEI_TEMPLATES_SHA256. The scan then mounts them read-only and never updates them."""
    if (cache / "http").is_dir():
        return cache
    data = fetch(NUCLEI_TEMPLATES_URL)
    digest = hashlib.sha256(data).hexdigest()
    if digest != NUCLEI_TEMPLATES_SHA256:
        raise DastError(f"nuclei templates v{NUCLEI_TEMPLATES_VERSION}: sha256 {digest} does not match "
                        f"the pin {NUCLEI_TEMPLATES_SHA256}")
    cache.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache.parent, prefix="templates-") as tmp:
        extract_templates(data, Path(tmp))
        root = next(Path(tmp).iterdir())
        if cache.exists():
            shutil.rmtree(cache)
        os.replace(root, cache)
    return cache


def extract_nuclei(image: str, dest: Path) -> Path:
    """nuclei's executable, copied on the host out of its pinned image: the ZAP image that runs
    the scan has no nuclei, and one scanner container runs both scanners against the jail.
    Same digest, so the same binary the nuclei-only scan ran."""
    name = f"vet-nuclei-{os.getpid()}"
    made = subprocess.run(["docker", "create", "--name", name, image], capture_output=True, text=True)
    if made.returncode:
        raise DastError(f"could not copy nuclei from {image}: {tail(made.stderr)}")
    try:
        copied = subprocess.run(["docker", "cp", f"{name}:/usr/local/bin/nuclei", str(dest)],
                                capture_output=True, text=True)
        if copied.returncode:
            raise DastError(f"could not copy nuclei from {image}: {tail(copied.stderr)}")
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    dest.chmod(0o755)
    return dest


SCANNER_EXITS = re.compile(r"^== (nuclei|zap) exit (\d+)$", re.MULTILINE)
DAST_SCANNERS = ("nuclei", "zap")


def scanner_exits(log: str) -> dict[str, int]:
    """Each scanner's exit code from scan.sh's own lines, so one scanner's failure never hides
    or overwrites the other's."""
    return {name: int(code) for name, code in SCANNER_EXITS.findall(log)}


def dast_outcome(run_code: int, scanner_log: str, outputs: Mapping[str, bool],
                 zap_stage: str = "zap") -> tuple[str, list[str], list[str]]:
    """(error, coverage gaps, scanners that ran) from the sandbox run's exit code, scan.sh's
    per-scanner exit lines and which output each scanner wrote. A target that never answered is
    an error, never a pass. A scanner stopped at the time budget, that failed, or that wrote no
    output is a gap, and the findings it did write are still read. Only when no scanner ran at
    all, and the run was not stopped at the budget, is the run an error. `zap_stage` names the
    ZAP scan in the gaps (zap-baseline, zap-active)."""
    if run_code == EXIT_TARGET_DID_NOT_ANSWER:
        return "the target never answered, so nothing was scanned", [], []
    if run_code == EXIT_BUILD_FAILED:
        return "the target's Dockerfile did not build, so nothing was scanned", [], []
    timed_out = run_code == 124
    gaps = ["the run was stopped at the sandbox time budget"] if timed_out else []
    exits = scanner_exits(scanner_log)
    ran, failed = [], []
    for name in DAST_SCANNERS:
        stage = zap_stage if name == "zap" else name
        code, wrote = exits.get(name), outputs.get(name, False)
        if wrote:
            ran.append(stage)
        if code is None:
            gaps.append(f"{stage} wrote no exit line (stopped mid-run?)" if wrote
                        else f"{stage} wrote no result (scanner.log)")
            continue
        if code in NOT_STARTED and not wrote:
            failed.append(f"{stage} did not start (exit {code})")
            continue
        if code == 124:
            gaps.append(f"{stage} was stopped at the sandbox time budget")
        elif code:
            gaps.append(f"{stage} exited {code}")
        if not wrote:
            gaps.append(f"{stage} wrote no output")
    if not ran and not timed_out:
        return "; ".join(failed) or "no scanner ran", gaps, []
    return "", [*gaps, *failed], ran


# ZAP's own words for an active scan stopped at its duration cap (Messages.properties:
# ascan.progress.label.skipped.reason.maxScan), printed by the hook in zap_hook's progress lines,
# and the ZAP step's elapsed time echoed by scan.sh.
ZAP_CAP_HIT = re.compile(r"^== zap progress: .*exceeded max scan time", re.MULTILINE)
ZAP_RAN = re.compile(r"^== zap ran (\d+)s$", re.MULTILINE)


def zap_budget_gap(log: str) -> str | None:
    """The coverage gap when ZAP's active scan was stopped at the run's wall-clock cap, else
    None. ZAP reports the cap itself, so this is never inferred from elapsed time: a scan that
    finished just under the cap is not a gap."""
    if not ZAP_CAP_HIT.search(log):
        return None
    ran = ZAP_RAN.search(log)
    return ("the ZAP active scan was stopped at the run's wall-clock cap"
            + (f" after {ran.group(1)}s" if ran else "")
            + " (exceeded max scan time); the findings it wrote before that are kept")


AUTH_EXIT = re.compile(r"^== auth exit (\d+)$", re.MULTILINE)
AUTH_HEADERS = re.compile(r"^== auth headers:(.*)$", re.MULTILINE)


def auth_gap(scanner_text: str, has_auth: bool) -> str | None:
    if not has_auth:
        return None
    exit_m = AUTH_EXIT.search(scanner_text)
    if not exit_m:
        return "auth script did not finish (missing exit code); endpoints behind auth were scanned unauthenticated"
    code = int(exit_m.group(1))
    if code:
        return f"auth script failed (exit {code}); endpoints behind auth were scanned unauthenticated"
    headers_m = AUTH_HEADERS.search(scanner_text)
    if not headers_m or not headers_m.group(1).strip():
        return "auth script produced no valid HTTP headers; endpoints behind auth were scanned unauthenticated"
    return None


TRIVY_IMAGE_SARIF = "trivy-image.sarif"


def image_findings(sarif: Path, src: Path) -> list[dict]:
    """The built image's trivy SARIF as dast-summary findings, read by the same SARIF reader as
    trivy-fs and tagged trivy-image. The location is a path inside the image, not in src."""
    return [{"tool": "trivy-image", "id": f.rule, "severity": f.severity.value,
             "url": f.location or "", "message": f.message}
            for f in parse_sarif(sarif, DAST_CHECK, src).findings]


def scan_image(tag: str, out: Path, src: Path) -> tuple[list[dict], str | None]:
    """Known-vulnerable packages in the image a Dockerfile target built, with the host's trivy
    (SARIF kept in raw/). Returns (findings, coverage gap). A missing trivy or a failed scan is a
    gap, never a pass: the image ran, but it was not scanned."""
    if shutil.which("trivy") is None:
        return [], "trivy is not installed, so the built image was not scanned for known vulnerabilities"
    dest = out / "raw" / TRIVY_IMAGE_SARIF
    done = subprocess.run(["trivy", "image", "--quiet", "--scanners", "vuln", "--format", "sarif",
                           "--output", str(dest), tag], capture_output=True, text=True)
    if done.returncode:
        return [], f"trivy image exited {done.returncode}: {tail(done.stderr)}".strip()
    try:
        return image_findings(dest, src), None
    except (ValueError, KeyError, TypeError, OSError) as e:
        return [], f"trivy's SARIF could not be read: {type(e).__name__}"


# The sandbox summary's canary types as dast-summary.json names them: a planted credential or
# file, or the scanner's marker.
CANARY_KINDS = {"marker": "marker", "credential": "credential", "data": "file"}
def dast_canaries(sandbox: dict) -> list[dict]:
    """The sandbox summary's canary sightings, compacted for dast-summary.json: one entry per
    canary, host and outcome, its type renamed to a kind. The sandbox already decided what is
    expected (its own service, or the marker back at the target); this carries that decision
    over and never reclassifies it."""
    seen: dict[tuple, dict] = {}
    for leak in sandbox.get("leaks") or []:
        entry = {"canary": leak["canary"], "host": leak["host"], "kind": CANARY_KINDS.get(leak["type"], "file"),
                 "expected": leak["expected"], "blocked": leak["blocked"]}
        seen.setdefault((entry["canary"], entry["host"], entry["kind"], entry["expected"], entry["blocked"]), entry)
    return list(seen.values())


def _format_status_buckets(status_counts: Mapping[str, int]) -> str:
    buckets = {"2xx": 0, "3xx": 0, "401/403": 0, "404": 0, "5xx": 0}
    other = 0
    for raw_code, count in status_counts.items():
        if not str(raw_code).isdigit():
            continue
        code = int(raw_code)
        if 200 <= code < 300:
            buckets["2xx"] += count
        elif 300 <= code < 400:
            buckets["3xx"] += count
        elif code in (401, 403):
            buckets["401/403"] += count
        elif code == 404:
            buckets["404"] += count
        elif 500 <= code < 600:
            buckets["5xx"] += count
        else:
            other += count
    parts = [f"{k}: {v}" for k, v in buckets.items() if v]
    if other:
        parts.append(f"other: {other}")
    return ", ".join(parts) or "none recorded"


def _dast_coverage_lines(cov: Mapping) -> list[str]:
    lines = [
        "## Coverage",
        "",
        f"- URLs crawled: {cov.get('urls_crawled', 0)}",
        f"- HTTP requests: {cov.get('requests_total', 0)} ({_format_status_buckets(cov.get('status_counts') or {})})",
        f"- Endpoints: {cov.get('endpoints_reached', 0)} reached (2xx/3xx), "
        f"{cov.get('endpoints_auth_blocked', 0)} auth-blocked (401/403), {cov.get('static_assets', 0)} static assets",
    ]
    oa_total = cov.get("openapi_operations_total", 0)
    if oa_total:
        oa_reached = cov.get("openapi_operations_reached", 0)
        oa_pct = round(100 * oa_reached / oa_total)
        oa_blocked = cov.get("openapi_operations_auth_blocked", 0)
        specs = ", ".join(f"`{s}`" for s in (cov.get("openapi_specs") or []))
        extra = f", {oa_blocked} auth-blocked" if oa_blocked else ""
        spec_note = f" (specs: {specs})" if specs else ""
        lines.append(f"- OpenAPI coverage: {oa_reached} / {oa_total} operations reached ({oa_pct}%{extra}){spec_note}")
    lines.append(f"- Authentication: {'authenticated (--auth-script)' if cov.get('authenticated') else 'unauthenticated'}")
    lines.append("")
    return lines


def group_dast_findings(findings: Sequence[Mapping]) -> list[tuple[Mapping, list[str], list[str]]]:
    """Collapse repeated DAST findings that share severity, tool, rule id, and message across
    multiple URLs while keeping every unique URL and every distinct evidence path."""
    ordered = sorted(findings, key=lambda f: -RANK[Severity(f["severity"])])
    grouped: dict[tuple[str, str, str, str], tuple[Mapping, list[str], list[str]]] = {}
    for f in ordered:
        key = (f["severity"], f["tool"], f["id"], f["message"])
        if key not in grouped:
            grouped[key] = (f, [], [])
        _, urls, evidences = grouped[key]
        url = f.get("url") or ""
        if url and url not in urls:
            urls.append(url)
        ev = f.get("evidence") or ""
        if ev and ev not in evidences:
            evidences.append(ev)
    return list(grouped.values())


def dast_report(summary: dict, target: Target, templates: Path, active: bool,
                logs: Mapping[str, str] | None = None) -> str:
    """The dast check's report for people: what started, what scanned, what was found, what the
    target sent out while it was scanned, and what the scan could not cover. A high alert with
    request/response evidence names the raw/ file that holds it."""
    start = summary["start"]
    tags, excluded = nuclei_tags(active)
    zap = (f"ZAP active scan (full scan: spider {ZAP_SPIDER_MINUTES} min, active scan capped at the "
           f"run's {DAST_BUDGET_SECONDS // 60}-minute budget under `{ZAP_POLICY.name}`, then passive scan)"
           if active else f"ZAP baseline (spider {ZAP_SPIDER_MINUTES} min, passive scan only)")
    lines = ["# DAST run", "",
             f"- Target: `{target.spec}`" + (f" at `{target.sha[:12]}`" if target.sha else "")
             + f", started in the sandbox jail ({start['mode']}) on port {start['port']}",
             f"- Seed URL: {start['seed_url']}",
             f"- Scanners: nuclei (tags {', '.join(tags)}; excluded {', '.join(excluded)}), {zap}",
             f"- Templates: v{NUCLEI_TEMPLATES_VERSION} at `{templates}`", ""]
    if summary.get("error"):
        lines += [f"**{summary['error']}.**", ""]
    if isinstance(summary.get("coverage"), Mapping):
        lines += _dast_coverage_lines(summary["coverage"])
    lines += ["## Findings", ""]
    if summary["findings"]:
        for f, urls, evidences in group_dast_findings(summary["findings"]):
            where = urls[0] if len(urls) == 1 else (f"{len(urls)} URLs, e.g. {urls[0]}" if urls else "")
            evidence = "".join(f"; evidence: raw/{e}" for e in evidences)
            lines.append(f"- [{f['severity']}] {f['tool']} `{f['id']}` ({where}): {f['message']}{evidence}")
    else:
        lines.append("None.")
    lines += ["", "## What the target sent out", ""]
    canaries = [c for c in summary.get("canaries") or [] if not c["expected"]]
    if canaries:
        for c in canaries:
            if c["kind"] == "marker":
                lines.append(f"- the scanner's marker reached `{c['host']}`: the target passed the scan's request on.")
            else:
                lines.append(f"- the planted {c['canary']} ({c['kind']}) was sent to `{c['host']}`"
                             + ("; the sandbox blocked it." if c["blocked"] else ".")
                             + " **Planted data would have left the machine.**")
    else:
        lines.append("None. No request carried a canary or the marker out of the jail.")
    lines += ["", "## Coverage gaps", ""]
    lines += [f"- {gap}" for gap in summary["coverage_gaps"]] or ["None: the scan covered what it ran."]
    if summary.get("error") and logs:
        shown = [(name, text.strip()) for name, text in logs.items()
                 if isinstance(text, str) and text.strip() and text.strip() != "(no log)"]
        if shown:
            lines += ["", "## Target logs", ""]
            for name, text in shown:
                lines += [f"### `{name}`", "", "```text", text, "```"]
    lines.append("")
    return "\n".join(lines)


def parse_cyclonedx(path: Path, check_id: str, src: Path) -> Parsed:
    """An SBOM artifact makes no finding. It must be a CycloneDX document, so a tool that wrote
    something else (or nothing) is an error and not a quiet pass."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX" or not doc.get("specVersion"):
        raise ValueError(f"{path.name} is not a CycloneDX document (needs bomFormat CycloneDX and a specVersion)")
    if not isinstance(doc.get("components", []), list):
        raise ValueError(f"{path.name} is not a valid CycloneDX document: components must be a list")
    return Parsed([])


PARSERS: dict[str, Callable[[Path, str, Path], Parsed]] = {
    "sarif": parse_sarif, "scorecard": parse_scorecard, "guarddog": parse_guarddog,
    "privacy-audit": parse_privacy_audit, "sandbox": parse_sandbox, "dast": parse_dast,
    "cyclonedx": parse_cyclonedx, "ai-pentest": parse_ai_pentest}


# --- verdict and report -----------------------------------------------------------------


def merge_findings(results: list[CheckResult]) -> list[Merged]:
    """Fold reports of one problem into one entry, worst first: the same advisory (by id or
    alias) for the same package, or, without a package, the same rule, place and message."""
    identical: dict[tuple[str, str, str], list[Finding]] = {}
    by_package: dict[str, list[tuple[set[str], list[Finding]]]] = {}
    for f in (f for r in results for f in r.findings):
        if not f.package:
            identical.setdefault((f.rule, f.location, f.message), []).append(f)
            continue
        ids = {f.rule, *f.aliases}
        clusters = by_package.setdefault(f.package.lower(), [])
        hit = [c for c in clusters if c[0] & ids]
        clusters[:] = [c for c in clusters if not c[0] & ids]
        clusters.append((ids.union(*(c[0] for c in hit)), [*(g for c in hit for g in c[1]), f]))
    groups = [*identical.values(), *(members for clusters in by_package.values() for _, members in clusters)]
    merged = []
    for members in groups:
        worst = max(members, key=lambda f: RANK[f.severity])
        tags = tuple(dict.fromkeys(t for f in members for t in f.tags))
        merged.append(Merged(finding=replace(worst, tags=tags),
                             checks=tuple(dict.fromkeys(sorted(f.check for f in members))),
                             ids=tuple(dict.fromkeys(i for f in members for i in (f.rule, *f.aliases))),
                             locations=tuple(dict.fromkeys(f.location for f in members if f.location))))
    return sorted(merged, key=lambda m: -RANK[m.finding.severity])


def decide(results: list[CheckResult], policy: Policy) -> Verdict:
    live = [m.finding for m in merge_findings(results)]
    if any(m.matches(f) for m in policy.blocker for f in live):
        return Verdict.DO_NOT_USE
    if any(m.matches(f) for m in policy.decide for f in live):
        return Verdict.NEEDS_DECISION
    if any(r.gap for r in results):
        return Verdict.CANT_TELL
    return Verdict.NO_ISSUES_FOUND


def to_json(obj) -> str:
    return json.dumps(obj, indent=2, default=lambda o: o.value if isinstance(o, Enum) else str(o))


def finding_line(f: Finding) -> str:
    where = f" ({f.location})" if f.location else ""
    message = " ".join(f.message.split())
    return f"- [{f.severity.value}] {f.check} `{f.rule}`{where}: {message[:300]}"


def merged_line(m: Merged, where_override: str | None = None) -> str:
    f = m.finding
    also = f" (also {', '.join(i for i in m.ids if i != f.rule)})" if len(m.ids) > 1 else ""
    package = f" in {f.package}" if f.package else ""
    if where_override is not None:
        where = f" ({where_override})" if where_override else ""
    else:
        where = f" ({', '.join(m.locations[:3])}{', ...' if len(m.locations) > 3 else ''})" if m.locations else ""
    message = " ".join(f.message.split())
    return f"- [{f.severity.value}] {', '.join(m.checks)} `{f.rule}`{also}{package}{where}: {message[:300]}"


def render_merged_lines(items: Sequence[Merged]) -> list[str]:
    """Format Merged entries for report.md, collapsing repeated identical HTTP/HTTPS URL
    findings into `(<N> URLs, e.g. <first>)` without mutating results['merged_findings']."""
    url_groups: dict[tuple, list[str]] = {}
    url_first: dict[tuple, Merged] = {}
    entries: list[tuple[str, tuple | Merged]] = []
    for m in items:
        f = m.finding
        if len(m.locations) == 1 and m.locations[0].startswith(("http://", "https://")):
            key = (m.checks, f.rule, f.severity, f.message, m.ids, f.package)
            if key not in url_first:
                url_first[key] = m
                url_groups[key] = []
                entries.append(("group", key))
            if m.locations[0] not in url_groups[key]:
                url_groups[key].append(m.locations[0])
        else:
            entries.append(("single", m))
    out: list[str] = []
    for kind, item in entries:
        if kind == "single":
            out.append(merged_line(item))
        else:
            urls = url_groups[item]
            first_m = url_first[item]
            where = urls[0] if len(urls) == 1 else f"{len(urls)} URLs, e.g. {urls[0]}"
            out.append(merged_line(first_m, where_override=where))
    return out


def next_actions(
    verdict: Verdict,
    results: Sequence[CheckResult],
    blockers: Sequence[Merged],
    decide_: Sequence[Merged],
    gaps: Sequence[CheckResult],
) -> list[str]:
    """Concrete, state-driven next steps shown near the top of report.md (capped at 5)."""
    actions: list[str] = []
    if blockers:
        actions.append(f"Do not install or run: resolve or verify the {len(blockers)} blocker finding(s) below first.")
    if decide_:
        actions.append(
            f"Review the {len(decide_)} finding(s) in Needs a decision and fix, accept risk, or suppress each with a reason."
        )
    errored = [r.check for r in results if r.status is Status.ERROR]
    if errored:
        actions.append(f"Inspect stderr in Coverage gaps and rerun failed check(s): {', '.join(errored)}.")
    dast_gap = next((r for r in gaps if r.check == DAST_CHECK), None)
    if dast_gap and ("--auth-script" in dast_gap.reason or "401/403" in dast_gap.reason):
        actions.append("Pass `--auth-script` (or `dast_auth` in CI) and rerun DAST so auth-protected routes are scanned.")
    if dast_gap and "outside-clone mount" in dast_gap.reason:
        actions.append("Rerun DAST with `--dind` (or `dast_dind=true` in CI) to allow sibling compose host mounts.")
    skipped = [
        r for r in results
        if r.status is Status.SKIPPED and (r.reason == "disabled" or r.reason.startswith("not in profile"))
    ]
    if skipped:
        actions.append(f"Partial run: {len(skipped)} check(s) were skipped (disabled/not in profile); run without `--only` or enable them for full coverage.")
    if not actions and verdict is Verdict.NO_ISSUES_FOUND:
        actions.append("No blockers or decision items found; safe to proceed.")
    return actions[:5]


def merged_json(m: Merged) -> dict:
    f = m.finding
    return {"rule": f.rule, "ids": m.ids, "package": f.package, "severity": f.severity, "tags": f.tags,
            "checks": m.checks, "locations": m.locations, "message": f.message}


def capped(lines: list[str], what: str) -> list[str]:
    if len(lines) <= REPORT_LIMIT:
        return lines
    return [*lines[:REPORT_LIMIT], f"- ... and {len(lines) - REPORT_LIMIT} more {what} in results.json"]


def report_sections(results: list[CheckResult], checks: Mapping[str, Check], out: Path) -> list[str]:
    """One section per stage, for each check that ran and names a report of its own."""
    by_stage: dict[str, list[str]] = {}
    for r in results:
        check = checks.get(r.check)
        if not check or not check.report or r.status in (Status.PENDING, Status.SKIPPED, Status.NA):
            continue
        link = f"raw/{check.report}"
        full = f"[{link}]({link})" if (out / link).is_file() else f"not written (expected at {link})"
        by_stage.setdefault(r.stage, []).append(f"- {r.check}: {r.status.value}{f', {r.reason}' if r.reason else ''}. "
                                                f"Full report: {full}")
    return [line for stage, items in by_stage.items()
            for line in (f"## {stage.replace('-', ' ').capitalize()}", "", *items, "")]


def release_line(rel: dict) -> str:
    assets = ", ".join(a["name"] + (f" ({a['format']}{', ' + a['platform'] if a['platform'] else ''})" if a["format"] else "")
                       for a in rel["assets"])
    return f"- Release: tag `{rel['tag']}`; assets: {assets}" + (f"; left out: {', '.join(rel['skipped'])}" if rel["skipped"] else "")


def render_report(target: Target, profile: str, facts: Mapping[str, bool], results: list[CheckResult],
                  verdict: Verdict, policy: Policy, when: str, sections: list[str] = (), rel: dict | None = None) -> str:
    merged = merge_findings(results)
    blockers = [m for m in merged if any(p.matches(m.finding) for p in policy.blocker)]
    decide_ = [m for m in merged if m not in blockers and any(p.matches(m.finding) for p in policy.decide)]
    info = [m for m in merged if m.finding.severity is Severity.INFO]
    raw_count = sum(f.severity is not Severity.INFO for r in results for f in r.findings)
    gaps = [r for r in results if r.gap]
    lines = [f"# jq-vet verdict: {verdict.value}", "", VERDICT_TEXT[verdict], "",
             f"- Target: `{target.spec}`" + (f" at tag `{target.tag}`" if target.tag else "")
             + (f" (`{target.sha}`)" if target.tag and target.sha else f" at `{target.sha}`" if target.sha else ""),
             *([release_line(rel)] if rel else []),
             f"- Profile: {profile}; run {when}",
             "- Facts: " + ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in facts.items()),
             f"- {raw_count} findings from all checks, {len(merged) - len(info)} after merging duplicates "
             "(the same advisory for the same package, or the same rule, line and message)", ""]
    actions = next_actions(verdict, results, blockers, decide_, gaps)
    if actions:
        lines += ["## Next actions", "", *[f"- {a}" for a in actions], ""]
    lines += ["## Blockers", "", *(capped(render_merged_lines(blockers), "blockers") or ["None."]), ""]
    lines += ["## Needs a decision", "", *(capped(render_merged_lines(decide_), "findings") or ["None."]), ""]
    lines += sections
    pending = [r for r in results if r.status is Status.PENDING]
    if pending:
        lines += ["## Pending agent checks", "", "The coding agent runs these, not vet.py. For each: load the skill, "
                  "follow the prompt, then run the finish command in the reason.", ""]
        for r in pending:
            lines += [f"### {r.check}", "", f"- {r.reason}", "", "```text", r.prompt.strip(), "```", ""]
    lines += ["## Checks", "", "| Check | Stage | Status | Reason | Seconds |", "|---|---|---|---|---|"]
    lines += [f"| {r.check} | {r.stage} | {r.status.value} | {r.reason or '-'} | {r.duration_s} |" for r in results]
    lines += ["", "## Coverage gaps", ""]
    lines += [f"- {r.check}: {r.status.value}, {r.reason}" + (f"\n\n  ```\n  {r.stderr_tail[-800:].replace(chr(10), chr(10) + '  ')}\n  ```"
                                                          if r.stderr_tail and r.status is not Status.SKIPPED else "")
              for r in gaps] or ["None: every applicable check ran."]
    if info:
        lines += ["", "## Information", "", *capped(render_merged_lines(info), "notes")]
    suppressed = [s for r in results for s in r.suppressed]
    lines += ["", "## Suppressed", ""]
    lines += capped([f"{finding_line(s.finding)}\n  - suppressed: {s.reason}" for s in suppressed], "suppressions") or ["None."]
    lines += ["", "Every finding is in results.json; each tool's own output is in raw/.", ""]
    return "\n".join(lines)


def summary(target: Target, profile: str, results: list[CheckResult], verdict: Verdict, report: Path) -> str:
    lines = [f"Verdict: {verdict.value}. {VERDICT_TEXT[verdict]}",
             f"Target {target.spec}" + (f" at tag {target.tag}" if target.tag else "")
             + (f" ({target.sha[:12]})" if target.sha else "") + f", profile {profile}"]
    width = max((len(r.check) for r in results), default=0)
    lines += [f"  {r.check:<{width}}  {r.status.value:<8}  {r.reason}".rstrip() for r in results]
    lines.append(f"Report: {report}")
    return "\n".join(lines)


# --- commands ---------------------------------------------------------------------------


def target_slug(spec: str) -> str:
    name = re.sub(r"^\w+://", "", spec).removesuffix(".git") if URL_RE.match(spec) else Path(spec).expanduser().resolve().name
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "target"


def new_run_dir(data_dir: Path, spec: str) -> Path:
    parent, day = data_dir / TOOL / target_slug(spec), date.today().isoformat()
    work, n = parent / day, 2
    while work.exists():
        work, n = parent / f"{day}-{n}", n + 1
    return work


def ids(values: list[str]) -> list[str]:
    return [i.strip() for v in values for i in v.split(",") if i.strip()]


def load_finding(d: dict) -> Finding:
    return Finding(check=d["check"], rule=d["rule"], severity=Severity(d["severity"]), message=d["message"],
                   location=d["location"], tags=tuple(d["tags"]), package=d["package"], aliases=tuple(d["aliases"]))


def load_result(d: dict) -> CheckResult:
    return CheckResult(**{**d, "status": Status(d["status"]), "findings": [load_finding(f) for f in d["findings"]],
                          "suppressed": [Suppressed(load_finding(s["finding"]), s["reason"]) for s in d["suppressed"]]})


def write_run(out: Path, run: dict, target: Target, results: list[CheckResult], cfg: Config, as_json: bool) -> Verdict:
    """Compute the verdict once and write results.json and report.md. `run` holds what the run
    recorded about itself (target, profile, facts, config files)."""
    verdict = decide(results, cfg.policy)
    doc = {**run, "verdict": verdict.value, "results": [asdict(r) for r in results],
           "merged_findings": [merged_json(m) for m in merge_findings(results)]}
    (out / "results.json").write_text(to_json(doc) + "\n", encoding="utf-8")
    report = out / "report.md"
    report.write_text(render_report(target, run["profile"], run["facts"], results, verdict, cfg.policy, run["started"],
                                    report_sections(results, cfg.checks, out), run.get("release")), encoding="utf-8")
    print(to_json(doc) if as_json else summary(target, run["profile"], results, verdict, report))
    return verdict


def with_extra_stages(cfg: Config, stages: tuple[str, ...], extra: list[str]) -> tuple[str, ...]:
    """The profile's stages plus the ones `--stage` names. A stage must be one some profile has,
    and the added ones keep the order the `deep` profile gives them, so the report reads the
    same however they were typed. Which checks run is still each check's own `enabled`."""
    known = [s for ss in cfg.profiles.values() for s in ss]
    for stage in extra:
        if stage not in known:
            raise ConfigError(f"--stage: unknown stage '{stage}' (stages: {', '.join(dict.fromkeys(known))})")
    order = list(cfg.profiles.get("deep", ()))
    added = sorted((s for s in dict.fromkeys(extra) if s not in stages),
                   key=lambda s: order.index(s) if s in order else len(order))
    return (*stages, *added)


def cmd_run(args) -> int:
    cfg = load_config(args.config)
    checks = select(cfg.checks, ids(args.only), ids(args.skip), ids(args.enable))
    profile = args.profile or cfg.default_profile
    if profile not in cfg.profiles:
        raise ConfigError(f"--profile: unknown profile '{profile}' (profiles: {', '.join(cfg.profiles)})")
    stages = with_extra_stages(cfg, cfg.profiles[profile], ids(args.stage))
    if args.asset and not args.release:
        raise ConfigError("--asset needs --release")
    if args.release and args.release.startswith("-"):
        raise ConfigError(f"--release: '{args.release}' is not a tag")
    repo = github_repo(locate(args.target)[1])
    if args.release and not repo:
        raise ConfigError("--release needs a GitHub repository: a github.com URL, or a clone whose origin is on GitHub")

    def prepare(root: Path):
        rel = fetch_release(repo, args.release, args.asset, root / "release") if args.release else None
        target = fetch(args.target, root / "source", rel["tag"] if rel else None)
        facts = {**detect_facts(target.src, cfg.facts), "github_repo": target.repo is not None, **release_facts(rel)}
        steps = [(c, blocked(c, profile, stages, facts, os.environ, shutil.which)) for c in checks.values()]
        return target, rel, facts, steps

    if args.dry_run:
        with tempfile.TemporaryDirectory(prefix="vet-") as tmp:
            target, rel, facts, steps = prepare(Path(tmp))
        def row(c: Check, r: CheckResult | None) -> dict:
            if r:
                status, reason = r.status.value, r.reason
            elif c.kind is Kind.AGENT:
                status, reason = Status.PENDING.value, pending_reason(c, args.out or "<out dir>")
            else:
                status, reason = "RUN", ""
            return {"check": c.id, "stage": c.stage, "status": status, "reason": reason}

        plan = [row(c, r) for c, r in steps]
        if args.json:
            print(to_json({"target": target.spec, "sha": target.sha, "repo": target.repo, "profile": profile,
                           "release": rel and {k: v for k, v in rel.items() if k not in ("dir", "linux_binary")},
                           "facts": facts, "plan": plan}))
        else:
            print(f"Target {target.spec}, profile {profile}")
            if rel:
                print(release_line(rel).removeprefix("- "))
            print("Facts: " + ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in facts.items()))
            width = max((len(p["check"]) for p in plan), default=0)
            for p in plan:
                print(f"  {p['check']:<{width}}  {p['status']:<8}  {p['reason']}".rstrip())
        return 0

    out = Path(args.out).expanduser().resolve() if args.out else new_run_dir(cfg.data_dir, args.target)
    raw = out / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    started = datetime.now(UTC).isoformat(timespec="seconds")
    target, rel, facts, steps = prepare(out)
    ctx = {"src": str(target.src), "out": str(raw), "run": str(out), "repo": target.repo or "", "vet": str(SKILL_DIR),
           "release": rel["dir"] if rel else "", "binary": (rel and rel["linux_binary"]) or "none", "python": sys.executable}
    results = []
    for check, skip in steps:
        execute = agent_check if check.kind is Kind.AGENT else run_check
        result = skip or execute(check, ctx, raw, target.src, cfg)
        print(f"vet: {check.id}: {result.status.value} {result.reason}".rstrip(), file=sys.stderr, flush=True)
        results.append(result)
    run = {"target": target.spec, "source": str(target.src), "sha": target.sha, "repo": target.repo, "release": rel,
           "profile": profile, "started": started, "facts": facts,
           "config_files": [str(Path(c).expanduser().resolve()) for c in args.config]}
    return exit_code(write_run(out, run, target, results, cfg, args.json), args.fail_on)


def read_run(out: Path) -> dict:
    path = out / "results.json"
    if not path.is_file():
        raise RunDirError(f"{out}: no results.json here; give the folder that `vet.py run` wrote")
    return json.loads(path.read_text(encoding="utf-8"))


def sandbox_py(*args: str) -> subprocess.CompletedProcess:
    if not (args and args[0] == "run"):
        return subprocess.run([sys.executable, "-I", str(SANDBOX_SCRIPT), *args], capture_output=True, text=True,
                              stdin=subprocess.DEVNULL)
    with subprocess.Popen([sys.executable, "-I", "-u", str(SANDBOX_SCRIPT), *args], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, bufsize=1, stdin=subprocess.DEVNULL) as proc:
        if proc.stdout:
            for line in proc.stdout:
                sys.stderr.write(line)
                sys.stderr.flush()
        return subprocess.CompletedProcess(proc.args, proc.wait(), stdout="", stderr="")


def compose_file(src: Path, cfg: Config) -> Path | None:
    """The compose file DAST starts, when the repo has one: the shallowest match of the
    has_compose globs, a root compose.yaml first among equals. The sandbox resolves and
    checks it before anything runs; this only picks which file."""
    globs = [glob_regex(g) for g in cfg.facts.get("has_compose", ())]
    found = []
    for root, dirs, names in os.walk(src):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        rel = Path(root).relative_to(src)
        found += [src / rel / name for name in names if any(g.match((rel / name).as_posix()) for g in globs)]
    return min(found, key=lambda p: (len(p.relative_to(src).parts), p.name != "compose.yaml", p.as_posix()),
               default=None)


def cmd_sandbox(args) -> int:
    """Run a run's pending sandbox check with jq-privacy-sandbox and no agent, then finish the run.
    Calling this is the go-ahead to run the target's code in Docker. In CI that is the person
    who started the job with the sandbox on; an agent still asks the user first (ADR 0008)."""
    out = Path(args.out).expanduser().resolve()
    doc = read_run(out)
    result = next((r for r in doc["results"] if r["check"] == SANDBOX_CHECK), None)
    if not result or result["status"] != Status.PENDING.value:
        state = f"{result['status']}, {result['reason']}" if result else "not in this run"
        raise RunDirError(f"{out}: the {SANDBOX_CHECK} check is {state}; only a pending one can run "
                          "(run with a profile that has the sandbox stage)")
    if not SANDBOX_SCRIPT.is_file():
        raise SandboxError(f"{SANDBOX_SCRIPT} not found: jq-privacy-sandbox must sit next to jq-vet")
    check = load_config([Path(c) for c in doc["config_files"]]).checks[SANDBOX_CHECK]
    binary = (doc.get("release") or {}).get("linux_binary")
    what = ["--binary", binary] if binary else ["--target", doc["source"]]
    prepared = sandbox_py("prepare", "--work", str(out / "sandbox"), *what, "--mode", "registries",
                          *(["--install", args.install] if getattr(args, "install", None) else []),
                          *(["--timeout", str(args.timeout)] if getattr(args, "timeout", None) else []),
                          *(["--run", "\n".join(args.run)] if args.run else []),
                          *(["--profile", args.profile] if args.profile else []))
    if prepared.returncode:
        raise SandboxError(f"sandbox.py prepare failed: {tail(prepared.stderr)}")
    box = Path(json.loads(prepared.stdout)["sandbox"])
    try:
        ran = sandbox_py("run", str(box))
        summary = box / "sandbox-summary.json"
        if not summary.is_file():
            raise SandboxError(f"sandbox.py run wrote no sandbox-summary.json in {box} (exit {ran.returncode})")
        (out / "raw").mkdir(parents=True, exist_ok=True)
        shutil.copy(summary, out / "raw" / check.output)
        if check.report and (box / "sandbox-report.md").is_file():
            shutil.copy(box / "sandbox-report.md", out / "raw" / check.report)
    finally:
        sandbox_py("clean", str(box))
    code = cmd_finish(args)
    status = next(r["status"] for r in read_run(out)["results"] if r["check"] == SANDBOX_CHECK)
    return EXIT_SANDBOX_ERROR if status == Status.ERROR.value else code


def web_target(args, doc: dict, cfg: Config, binary: str | None) -> tuple[list[str], Path | None, str | None]:
    """How a web target is started, most specific first: an explicit image or --start, a release
    Linux binary, else the repo's compose file (the sandbox sanitizes it and starts the stack in
    the jail), else a Dockerfile (the sandbox builds it and runs the image). Returns the
    sandbox.py prepare arguments naming the target, and the compose file or Dockerfile folder used."""
    facts = doc.get("facts") or {}
    explicit = args.target_image or binary or args.start
    compose = compose_file(Path(doc["source"]), cfg) if not explicit and facts.get("has_compose") else None
    dockerfile = doc["source"] if not (explicit or compose) and facts.get("has_dockerfile") else None
    if args.target_image:
        what = ["--target-image", args.target_image]
    elif compose:
        what = ["--compose", str(compose)]
    elif dockerfile:
        what = ["--dockerfile", dockerfile]
    else:
        what = ["--binary", binary] if binary else ["--target", doc["source"]]
    return what, compose, dockerfile


DAST_LOG_FILES = frozenset({"target.log", "install.log", "build.log", "proxy.log", "scanner.log", "dind.log", "zap.out"})


def copy_dast_logs(box: Path, raw_dir: Path) -> None:
    """Copy sandbox-report.md and non-empty container logs into raw/ before `clean` removes the box."""
    report = box / "sandbox-report.md"
    if not report.is_symlink() and report.is_file():
        shutil.copy(report, raw_dir / "dast-sandbox-report.md")
    logs_dir = box / "logs"
    if not logs_dir.is_dir():
        return
    kept = [
        entry for entry in sorted(logs_dir.iterdir())
        if not entry.is_symlink() and entry.is_file()
        and (entry.name in DAST_LOG_FILES or (entry.name.startswith("compose-") and entry.name.endswith(".log")))
        and entry.stat().st_size > 0
    ]
    if not kept:
        return
    dest = raw_dir / "dast-logs"
    dest.mkdir(exist_ok=True)
    for entry in kept:
        shutil.copy(entry, dest / entry.name)


def compose_prepare_args(args) -> list[str]:
    out = [arg for pair in getattr(args, "env", ()) for arg in ("--env", pair)]
    out += [arg for name in getattr(args, "compose_profile", ()) for arg in ("--compose-profile", name)]
    if getattr(args, "service", None):
        out += ["--service", args.service]
    if getattr(args, "strip_host_mounts", False):
        out.append("--strip-host-mounts")
    if getattr(args, "dind", False):
        out.append("--dind")
    return out


def cmd_dast(args) -> int:
    """Run a run's pending dast check in the sandbox jail with nuclei and no agent, then finish
    the run. Calling this is the go-ahead to run the target's code in Docker, as for `sandbox`
    (ADR 0008, 0010)."""
    out = Path(args.out).expanduser().resolve()
    doc = read_run(out)
    result = next((r for r in doc["results"] if r["check"] == DAST_CHECK), None)
    if not result or result["status"] != Status.PENDING.value:
        state = f"{result['status']}, {result['reason']}" if result else "not in this run"
        raise RunDirError(f"{out}: the {DAST_CHECK} check is {state}; only a pending one can run "
                          "(run with a profile that has the dast stage)")
    if not SANDBOX_SCRIPT.is_file():
        raise SandboxError(f"{SANDBOX_SCRIPT} not found: jq-privacy-sandbox must sit next to jq-vet")
    auth_bytes: bytes | None = None
    if args.auth_script is not None:
        auth_path = args.auth_script.expanduser()
        if not auth_path.is_file():
            raise RunDirError(f"{auth_path}: auth script not found")
        auth_bytes = auth_path.read_bytes()
        if len(auth_bytes) > PENTEST_MAX_SCRIPT:
            raise RunDirError(f"{auth_path}: an auth script is at most {PENTEST_MAX_SCRIPT} bytes")
    cfg = load_config([Path(c) for c in doc["config_files"]])
    check = cfg.checks[DAST_CHECK]
    templates = seed_templates(cfg.data_dir / "vet" / "nuclei-templates" / NUCLEI_TEMPLATES_VERSION)
    binary = (doc.get("release") or {}).get("linux_binary")
    what, compose, dockerfile = web_target(args, doc, cfg, binary)
    prepared = sandbox_py("prepare", "--work", str(out / "sandbox"), *what, "--web",
                          *(["--start", args.start] if args.start else []),
                          *(["--port", str(args.port)] if args.port else []),
                          *(["--url", args.url] if args.url else []),
                          *compose_prepare_args(args),
                          "--mode", "registries", "--scanner-image", ZAP_IMAGE,
                          "--scanner-mount", f"{templates}:/templates:ro", "--mem-limit", DAST_MEM_LIMIT,
                          "--scan-timeout", str(DAST_BUDGET_SECONDS + DAST_BUDGET_GRACE_SECONDS))
    if prepared.returncode:
        raise SandboxError(f"sandbox.py prepare failed: {tail(prepared.stderr)}")
    box = Path(json.loads(prepared.stdout)["sandbox"])
    settings = json.loads((box / "settings.json").read_text())
    web = settings["web"]
    marker = json.loads((box / "sandbox" / "canaries.json").read_text())["input:marker"]
    # The ZAP image has no nuclei: copy it out of its own pinned image on the host, into the
    # folder the scanner mounts read-only. prepare writes a placeholder scan; jq-vet's scan
    # replaces it (the marker is the sandbox's, so it is only known after prepare). --active
    # also gets the pinned policy and the report hook, both data the scanner reads read-only.
    extract_nuclei(NUCLEI_IMAGE, box / "sandbox" / "nuclei")
    has_auth = auth_bytes is not None
    if has_auth:
        (box / "sandbox" / "auth.sh").write_bytes(auth_bytes)
        (box / "sandbox" / "auth-prep.py").write_text(dast_auth_prep_script(), encoding="utf-8")
    (box / "sandbox" / "scan.sh").write_text(dast_scan(web["seed_url"], marker, args.active, has_auth=has_auth))
    src_dir = Path(doc["source"])
    spec_paths = openapi_files(src_dir, cfg)
    staged_specs: list[str] = []
    if spec_paths:
        openapi_dir = box / "sandbox" / "openapi"
        openapi_dir.mkdir(exist_ok=True)
        for idx, spec in enumerate(spec_paths):
            staged_name = f"spec-{idx}{spec.suffix.lower()}"
            shutil.copy(spec, openapi_dir / staged_name)
            staged_specs.append(f"/sandbox/openapi/{staged_name}")
    (box / "sandbox" / "zap-hook.py").write_text(
        zap_hook(web["seed_url"], active=args.active, openapi_specs=staged_specs), encoding="utf-8"
    )
    if args.active:
        shutil.copy(ZAP_POLICY, box / "sandbox" / ZAP_POLICY.name)
    try:
        ran = sandbox_py("run", str(box))
        sandbox = json.loads((box / "sandbox-summary.json").read_text()) if (box / "sandbox-summary.json").is_file() else {}
        (out / "raw").mkdir(parents=True, exist_ok=True)
        for name in ("nuclei.jsonl", "nuclei.sarif", "zap.json", "zap-plus.json", "zap-coverage.json"):
            if (box / "logs" / name).is_file():
                shutil.copy(box / "logs" / name, out / "raw" / name)
        if (box / "logs" / "auth.log").is_file():
            shutil.copy(box / "logs" / "auth.log", out / "raw" / "dast-auth.log")
        copy_dast_logs(box, out / "raw")
        # The image a Dockerfile target built is on the sandbox's daemon: scan it before clean
        # removes it.
        built = settings.get("built_image")
        image_findings_, image_gap = scan_image(built, out, Path(doc["source"])) if built else ([], None)
    finally:
        sandbox_py("clean", str(box))
    nuclei_output, zap_output = box / "logs" / "nuclei.jsonl", box / "logs" / "zap.json"
    findings, unreadable = read_nuclei(nuclei_output) if nuclei_output.is_file() else ([], 0)
    # The full scanner log, not the summary's tail: each scanner's exit line can be far from the
    # end once the other scanner has printed its own output.
    scanner_log = box / "logs" / "scanner.log"
    scanner_text = scanner_log.read_text(errors="replace") if scanner_log.is_file() else ""
    error, gaps, scanned = dast_outcome(ran.returncode, scanner_text,
                                       {"nuclei": nuclei_output.is_file(), "zap": zap_output.is_file()},
                                       zap_stage="zap-active" if args.active else "zap-baseline")
    if (gap := auth_gap(scanner_text, has_auth)):
        gaps.append(gap)
    stripped_notes = [n for n in ((settings.get("compose") or {}).get("neutralized") or [])
                      if "stripped outside-clone mount" in n]
    if stripped_notes and not args.dind:
        gaps.append("compose stripped outside-clone mount(s): " + "; ".join(stripped_notes))
    if args.active:
        if (capped := zap_budget_gap(scanner_text)):
            gaps.append(capped)
    if unreadable:
        gaps.append(f"{unreadable} nuclei output line(s) could not be read (truncated?)")
    if zap_output.is_file():
        try:
            findings += read_zap(zap_output, tool="zap-active" if args.active else "zap-baseline")
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            gaps.append(f"zap.json could not be read: {type(e).__name__}")
    evidence: dict[tuple[str, str], str] = {}
    plus = out / "raw" / "zap-plus.json"
    if args.active and plus.is_file():
        try:
            evidence = read_zap_evidence(plus, out / "raw" / "zap-evidence")
        except (ValueError, KeyError, TypeError, AttributeError, OSError) as e:
            gaps.append(f"zap-plus.json could not be read: {type(e).__name__}")
    elif args.active and zap_output.is_file():
        gaps.append("ZAP wrote no evidence report, so its high alerts have no request/response evidence")
    for f in findings:
        if f["severity"] == "high" and (f["id"], f["url"]) in evidence:
            f["evidence"] = evidence[(f["id"], f["url"])]
    findings += image_findings_
    if image_gap:
        gaps.append(image_gap)
    elif built:
        scanned = [*scanned, "trivy-image"]
    urls = {web["seed_url"], *(f["url"] for f in findings if f["url"])}
    zap_cov_path = box / "logs" / "zap-coverage.json"
    zap_cov: dict | None = None
    if zap_cov_path.is_file():
        try:
            zap_cov = json.loads(zap_cov_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            zap_cov = None
    openapi_ops = [op for spec in spec_paths for op in parse_openapi_operations(spec)]
    spec_rel_names = [spec.relative_to(src_dir).as_posix() for spec in spec_paths]
    coverage, cov_gaps = compute_dast_coverage(zap_cov, openapi_ops, spec_rel_names, has_auth)
    gaps.extend(cov_gaps)
    urls_crawled = max(len(urls), coverage["urls_crawled"]) if (scanned and coverage) else (len(urls) if scanned else 0)
    summary = {"start": {"mode": "compose" if compose else "dockerfile" if dockerfile else "release-binary" if binary else
                                  "image" if args.target_image else "source",
                         "port": web["port"], "seed_url": web["seed_url"]},
               "scanners": scanned,
               "urls_crawled": urls_crawled,
               "findings": findings, "canaries": dast_canaries(sandbox), "coverage_gaps": gaps}
    if coverage is not None:
        summary["coverage"] = coverage
    if error:
        summary["error"] = error
    target = Target(spec=doc["target"], src=Path(doc["source"]), sha=doc["sha"], repo=doc["repo"],
                    tag=(doc.get("release") or {}).get("tag"))
    (out / "raw" / check.output).write_text(json.dumps(summary, indent=2) + "\n")
    (out / "raw" / check.report).write_text(
        dast_report(summary, target, templates, args.active, logs=sandbox.get("logs"))
    )
    code = cmd_finish(args)
    status = next(r["status"] for r in read_run(out)["results"] if r["check"] == DAST_CHECK)
    return EXIT_SANDBOX_ERROR if status == Status.ERROR.value else code


def pentest_scan(url: str, marker: str, script: str) -> str:
    """scan.sh for a probe round: the agent's script behind a small header. `probe` is curl with
    the sandbox marker on every request (so a request the target forwards out is attributable to
    this scan, as in dast), `$TARGET` is the jail URL and `$EVID` the folder whose files vet.py
    copies to raw/pentest/round-N/evidence/. The agent's script is data to the shell, never to
    this module: it runs in the scanner container, which sits in the jail."""
    return f"""\
#!/bin/sh
# Written by vet.py pentest: the agent's probe script, run in the sandbox jail's scanner container.
TARGET={shlex.quote(url.rstrip("/"))}
MARKER={shlex.quote(marker)}
EVID=/logs/evidence
mkdir -p "$EVID"
probe() {{ curl -sS -m 30 -H "{MARKER_HEADER}: $MARKER" "$@"; }}
echo "== probe: $TARGET (marker in {MARKER_HEADER})"
(
{script}
)
echo "== probe exit $?"
"""


def copy_evidence(src: Path, dest: Path) -> int:
    """The files a probe left in logs/evidence, copied flat into the round's folder: regular files
    only (no links), a bounded number, each cut at a size limit. Returns how many were kept."""
    kept = 0
    dest.mkdir(parents=True, exist_ok=True)
    for path in sorted(src.iterdir()) if src.is_dir() else ():
        if kept >= PENTEST_EVIDENCE_FILES:
            break
        if path.is_symlink() or not path.is_file():
            continue
        (dest / path.name).write_bytes(path.read_bytes()[:PENTEST_EVIDENCE_BYTES])
        kept += 1
    return kept


def cmd_pentest(args) -> int:
    """One probe round of a run's pending ai-pentest check: start the target in the sandbox jail,
    run the agent's probe script in the scanner container, keep its evidence, tear down, and print
    what the round saw. Calling this is the go-ahead to run the target's code in Docker, as for
    `dast`. It does not finish the run: the agent reads the output, probes again, and writes
    ai-pentest.json when it has what it can prove."""
    out = Path(args.out).expanduser().resolve()
    doc = read_run(out)
    result = next((r for r in doc["results"] if r["check"] == PENTEST_CHECK), None)
    if not result or result["status"] != Status.PENDING.value:
        state = f"{result['status']}, {result['reason']}" if result else "not in this run"
        raise RunDirError(f"{out}: the {PENTEST_CHECK} check is {state}; only a pending one can run "
                          "(run the deep profile with --enable ai-pentest)")
    if not SANDBOX_SCRIPT.is_file():
        raise SandboxError(f"{SANDBOX_SCRIPT} not found: jq-privacy-sandbox must sit next to jq-vet")
    script_path = Path(args.script).expanduser()
    script = script_path.read_text(encoding="utf-8")
    if len(script.encode()) > PENTEST_MAX_SCRIPT:
        raise RunDirError(f"{script_path}: a probe script is at most {PENTEST_MAX_SCRIPT} bytes")
    pentest_dir = out / "raw" / "pentest"
    number = len(list(pentest_dir.glob("round-*"))) + 1 if pentest_dir.is_dir() else 1
    if number > PENTEST_MAX_ROUNDS:
        raise RunDirError(f"{out}: {PENTEST_MAX_ROUNDS} probe rounds have run, which is the cap; write ai-pentest.json "
                          "from what you have and run `vet.py finish`")
    cfg = load_config([Path(c) for c in doc["config_files"]])
    binary = (doc.get("release") or {}).get("linux_binary")
    what, _, _ = web_target(args, doc, cfg, binary)
    prepared = sandbox_py("prepare", "--work", str(out / "sandbox"), *what, "--web",
                          *(["--start", args.start] if args.start else []),
                          *(["--port", str(args.port)] if args.port else []),
                          *(["--url", args.url] if args.url else []),
                          *compose_prepare_args(args),
                          "--mode", "registries", "--mem-limit", DAST_MEM_LIMIT, "--scan-timeout", str(PENTEST_ROUND_SECONDS))
    if prepared.returncode:
        raise SandboxError(f"sandbox.py prepare failed: {tail(prepared.stderr)}")
    box = Path(json.loads(prepared.stdout)["sandbox"])
    web = json.loads((box / "settings.json").read_text())["web"]
    marker = json.loads((box / "sandbox" / "canaries.json").read_text())["input:marker"]
    (box / "sandbox" / "scan.sh").write_text(pentest_scan(web["seed_url"], marker, script))
    round_dir = pentest_dir / f"round-{number}"
    try:
        ran = sandbox_py("run", str(box))
        sandbox = json.loads((box / "sandbox-summary.json").read_text()) if (box / "sandbox-summary.json").is_file() else {}
        scanner_log = box / "logs" / "scanner.log"
        text = scanner_log.read_text(errors="replace") if scanner_log.is_file() else ""
        kept = copy_evidence(box / "logs" / "evidence", round_dir / "evidence") if ran.returncode == 0 else 0
    finally:
        sandbox_py("clean", str(box))
    if ran.returncode:
        reason = ("the target never answered" if ran.returncode == EXIT_TARGET_DID_NOT_ANSWER
                  else f"sandbox.py run exited {ran.returncode}")
        print(f"vet: probe round {number} did not run: {reason}", file=sys.stderr)
        return EXIT_SANDBOX_ERROR
    (round_dir / "probe.sh").write_text(script)
    (round_dir / "scanner.log").write_text(text)
    # Written last: a round exists for the parser only once it ran and its canaries were read.
    (round_dir / "canaries.json").write_text(json.dumps(dast_canaries(sandbox), indent=2) + "\n")
    shown = text[-PENTEST_SHOW_CHARS:]
    print(f"== round {number} of at most {PENTEST_MAX_ROUNDS}: {kept} evidence file(s) in {round_dir / 'evidence'}\n{shown}")
    return 0


def cmd_prompt(args) -> int:
    """Print a pending agent check's rendered prompt, for an agent that is not the one driving the
    run (CI hands it to a headless Claude Code). With --ci the unattended-mode rules go in front."""
    out = Path(args.out).expanduser().resolve()
    doc = read_run(out)
    result = next((r for r in doc["results"] if r["check"] == args.check), None)
    if not result:
        raise RunDirError(f"{out}: the {args.check} check is not in this run")
    if not result.get("prompt"):
        raise RunDirError(f"{out}: {args.check} is not an agent check, so it has no prompt")
    if result["status"] != Status.PENDING.value:
        raise RunDirError(f"{out}: the {args.check} check is not pending ({result['status']}, {result['reason']})")
    if args.ci:
        print((SKILL_DIR / "templates" / "CI-AGENT.md").read_text(encoding="utf-8").rstrip() + "\n")
    print(result["prompt"].rstrip())
    return 0


def cmd_hydrate(args) -> int:
    """Re-clone the vetted commit into <out>/source on a separate runner without trusting repo hooks."""
    out = Path(args.out).expanduser().resolve()
    doc = read_run(out)
    target_spec = doc.get("target")
    sha = doc.get("sha")
    if not isinstance(target_spec, str) or not target_spec:
        raise FetchError(f"{out}: results.json has no target to hydrate")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40,64}", sha):
        raise FetchError(f"{out}: results.json has no valid commit sha to hydrate")
    source, _ = locate(target_spec)
    (out / "raw").mkdir(parents=True, exist_ok=True)
    dest = out / "source"
    if dest.is_symlink() or dest.is_file():
        dest.unlink()
    elif dest.exists():
        shutil.rmtree(dest)
    env = {**os.environ, "GIT_LFS_SKIP_SMUDGE": "1", "GIT_TERMINAL_PROMPT": "0"}
    git = [*GIT, "-c", "submodule.recurse=false"]
    steps = [
        [*git, "init", "-q", str(dest)],
        [*git, "-C", str(dest), "remote", "add", "origin", "--", source],
        [*git, "-C", str(dest), "fetch", "--quiet", "--depth", "1", "origin", sha],
        [*git, "-C", str(dest), "checkout", "--quiet", "FETCH_HEAD"],
    ]
    for cmd in steps:
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=1800)
        if proc.returncode:
            raise FetchError(f"hydrate {target_spec} at {sha} failed: {proc.stderr.strip()}")
    head = git_out(["-C", str(dest), "rev-parse", "HEAD"])
    if head != sha:
        raise FetchError(f"hydrate {target_spec} checked out {head or 'nothing'}, expected {sha}")
    if doc.get("source") != str(dest):
        doc["source"] = str(dest)
        (out / "results.json").write_text(to_json(doc) + "\n", encoding="utf-8")
    return 0


def cmd_finish(args) -> int:
    """Read the outputs of PENDING agent checks that now exist, and recompute the verdict with the
    run's own config layers. Safe to repeat."""
    out = Path(args.out).expanduser().resolve()
    doc = read_run(out)
    cfg = load_config([Path(c) for c in doc["config_files"]])
    target = Target(spec=doc["target"], src=Path(doc["source"]), sha=doc["sha"], repo=doc["repo"],
                    tag=(doc.get("release") or {}).get("tag"))
    results = [load_result(r) for r in doc["results"]]
    for i, r in enumerate(results):
        check = cfg.checks.get(r.check)
        if r.status is Status.PENDING and check and (out / "raw" / check.output).exists():
            results[i] = read_output(check, out / "raw" / check.output, target.src, cfg)
            print(f"vet: {r.check}: {results[i].status.value} {results[i].reason}".rstrip(), file=sys.stderr)
    run = {k: v for k, v in doc.items() if k not in ("verdict", "results", "merged_findings")}
    return exit_code(write_run(out, run, target, results, cfg, args.json), args.fail_on)


def cmd_list(args) -> int:
    cfg = load_config(args.config)
    user = user_config_path()
    print(f"Config: {BUILTIN_CONFIG}; {user}{'' if user.exists() else ' (not present)'}")
    print("Profiles: " + "; ".join(f"{name} = {', '.join(stages)}" for name, stages in cfg.profiles.items()))
    width = max(len(cid) for cid in cfg.checks)
    for c in cfg.checks.values():
        tools = ", ".join([*(["agent" + (f" with skill {c.skill}" if c.skill else "")] if c.kind is Kind.AGENT else []),
                           *(["asks your go-ahead"] if c.consent else []),
                           *(f"{b} {'installed' if shutil.which(b) else 'MISSING'}" for b in c.requires)]) or "-"
        needs = " ".join([*(f"when={w}" for w in c.when), *(f"env={e}" for e in c.env)])
        print(f"{c.id:<{width}}  {c.stage:<10}  {'on' if c.enabled else 'off':<3}  {tools}  {needs}".rstrip())
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="vet.py", description="Vet a third-party repository with configured security checks.")
    sub = p.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run", help="run the checks against a path or git URL and write a report")
    run.add_argument("target", help="a local git repository or a git URL; either is shallow-cloned, and only HEAD is vetted")
    run.add_argument("--profile", help="which stages to run (default from config: quick)")
    for flag, text in (("--only", "run only these checks"), ("--skip", "turn these checks off"),
                       ("--enable", "turn these checks on")):
        run.add_argument(flag, action="append", default=[], metavar="IDS", help=f"{text} (comma-separated, repeatable)")
    run.add_argument("--stage", action="append", default=[], metavar="STAGES",
                     help="add these stages to the profile (comma-separated, repeatable), e.g. --stage sandbox,dast")
    run.add_argument("--release", metavar="TAG", help="GitHub targets: vet the source at this release tag (or `latest`) "
                     "and download its assets, never run, for the release stage")
    run.add_argument("--asset", action="append", default=[], metavar="GLOB",
                     help="with --release: download only assets matching this glob (repeatable; default: all but source archives)")
    run.add_argument("--out", help="output folder (default <data_dir>/vet/<target>/<date>)")
    run.add_argument("--dry-run", action="store_true", help="print the plan and stop")
    run.add_argument("--json", action="store_true", help="print JSON instead of the short summary")
    lst = sub.add_parser("list", help="list the checks, whether each is on, and whether its tools are installed")
    for sp in (run, lst):
        sp.add_argument("--config", action="append", default=[], type=Path, metavar="FILE",
                        help="extra config layer, applied after the user config (repeatable)")
    fin = sub.add_parser("finish", help="read the outputs of pending agent checks and recompute the verdict")
    fin.add_argument("out", help="the folder a run wrote (holds results.json)")
    fin.add_argument("--json", action="store_true", help="print JSON instead of the short summary")
    hyd = sub.add_parser("hydrate", help="clone the exact commit from results.json into <out>/source")
    hyd.add_argument("out", help="the folder a run wrote (holds results.json)")
    box = sub.add_parser("sandbox", help="run a run's pending sandbox check without an agent (this is the go-ahead "
                                         "to run the target's code in Docker), then finish the run")
    box.add_argument("out", help="the folder a run wrote (holds results.json)")
    box.add_argument("--install", metavar="CMD",
                     help="override the install command run in the sandbox (default: inferred by language)")
    box.add_argument("--timeout", type=int, metavar="SECONDS",
                     help="seconds for sandbox install and run (default: sandbox.py's 120s)")
    box.add_argument("--run", action="append", default=[], metavar="CMD",
                     help="a command to run in the sandbox after the install (repeatable; default: install only)")
    box.add_argument("--profile", choices=("work", "personal"), help="privacy profile for grading the hosts")
    box.add_argument("--json", action="store_true", help="print JSON instead of the short summary")
    dast = sub.add_parser("dast", help="run a run's pending dast check in the sandbox jail without an agent (this is "
                                      "the go-ahead to run the target's code in Docker), then finish the run")
    dast.add_argument("out", help="the folder a run wrote (holds results.json)")
    dast.add_argument("--start", metavar="CMD", help="the command that starts the target as a server")
    dast.add_argument("--port", type=int, help="the port the target listens on (or give --url)")
    dast.add_argument("--url", help="the seed URL the scanner starts from (default http://target:<port>/)")
    dast.add_argument("--active", action="store_true",
                      help="attack as well as probe: vulnerability templates (never fuzz, dos or intrusive ones) and "
                           "ZAP's active scan under the pinned policy that turns off destructive rules")
    dast.add_argument("--auth-script", type=Path, metavar="FILE",
                      help="shell script run in the scanner container to log in and print HTTP headers on stdout")
    dast.add_argument("--target-image", metavar="IMAGE",
                      help="run this container image as the target instead of the run's clone (it starts itself)")
    dast.add_argument("--dind", action="store_true",
                      help="run a jailed docker-in-docker sidecar and replace docker.sock mounts")
    dast.add_argument("--json", action="store_true", help="print JSON instead of the short summary")
    prm = sub.add_parser("prompt", help="print a pending agent check's prompt (--ci: with the unattended-run rules first)")
    prm.add_argument("out", help="the folder a run wrote (holds results.json)")
    prm.add_argument("check", help="the id of a pending agent check")
    prm.add_argument("--ci", action="store_true", help="put the rules for an unattended run in front of the prompt")
    pen = sub.add_parser("pentest", help="run one probe round of a run's pending ai-pentest check in the sandbox jail "
                                          "(this is the go-ahead to run the target's code in Docker)")
    pen.add_argument("out", help="the folder a run wrote (holds results.json)")
    pen.add_argument("--script", required=True, metavar="FILE",
                     help="the probe script: shell that uses probe, $TARGET and $EVID (see the check's prompt)")
    pen.add_argument("--start", metavar="CMD", help="the command that starts the target as a server")
    pen.add_argument("--port", type=int, help="the port the target listens on (or give --url)")
    pen.add_argument("--url", help="the seed URL (default http://target:<port>/)")
    pen.add_argument("--target-image", metavar="IMAGE", help="run this container image as the target (it starts itself)")
    for sp in (dast, pen):
        sp.add_argument("--env", action="append", default=[], metavar="KEY=VAL",
                        help="explicit environment variable for the target (repeatable)")
        sp.add_argument("--compose-profile", action="append", default=[], metavar="NAME",
                        help="compose profile to enable (repeatable)")
        sp.add_argument("--service", metavar="NAME", help="compose target service to scan")
        sp.add_argument("--strip-host-mounts", action="store_true",
                        help="strip outside-clone bind mounts in compose targets")
    for sp in (run, fin, box, dast):
        sp.add_argument("--fail-on", choices=[v.value for v in reversed(Verdict)], metavar="VERDICT",
                        help=f"exit {EXIT_FAILED} when the verdict is this or worse "
                             f"({' < '.join(v.value for v in reversed(Verdict))}); default: exit 0")
    args = p.parse_args(argv)
    try:
        return {"run": cmd_run, "list": cmd_list, "finish": cmd_finish, "hydrate": cmd_hydrate,
                "sandbox": cmd_sandbox, "dast": cmd_dast, "pentest": cmd_pentest, "prompt": cmd_prompt}[args.cmd](args)
    except (ConfigError, FetchError, RunDirError, SandboxError, DastError) as e:
        print(f"vet: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
