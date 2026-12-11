#!/usr/bin/env python3
"""Grade a dast-summary.json against a benchmark: `make dast-smoke` (scripts/dast-smoke.sh)
runs it against OWASP Juice Shop, baseline and active, and this module decides pass or fail.
Pure functions only; no Docker, no network. Standard library only.

    dast_smoke.py <baseline|active> <dast-summary.json> [--zap-plus FILE]

Prints a class found/expected table and exits non-zero outside the benchmark's budget: the
target never answered or a scanner timed out, a high alert has no evidence, too many
medium-or-worse findings are known noise (the false-positive budget), an expected alert class
was not found, or (active only, when a plus report is given) most responses were 5xx.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from pathlib import Path
from typing import NamedTuple

MIN_URLS_CRAWLED = 20
FALSE_POSITIVE_BUDGET = 0.20  # of medium-or-worse findings, at most this fraction may be known noise
MOSTLY_5XX_THRESHOLD = 0.5  # of responses seen in the plus report

# Expected alert classes, one glob per stage on "tool:id" (fnmatch; case-sensitive, as the ids
# are). A class counts as found when any finding matches any of its globs. Baseline's classes
# also apply to active (a fuller scan should not lose what the baseline already finds).
BASELINE_CLASSES: dict[str, list[str]] = {
    "missing-security-headers": ["zap-baseline:10021", "zap-baseline:10020", "zap-baseline:10038"],
    "cross-domain-misconfig": ["zap-baseline:10098"],
    "tech-detection": ["nuclei:*detect*", "nuclei:tech-detect"],
}
ACTIVE_CLASSES: dict[str, list[str]] = {
    "missing-security-headers": ["zap-active:10021", "zap-active:10020", "zap-active:10038"],
    "cross-domain-misconfig": ["zap-active:10098"],
    "tech-detection": ["nuclei:*detect*", "nuclei:tech-detect"],
    "sqli": ["zap-active:40018*", "nuclei:*sqli*"],
    "xss": ["zap-active:40012*", "zap-active:40026*", "nuclei:*xss*"],
}
# False positives seen on a real Juice Shop run and judged harness noise, not a real class miss.
KNOWN_FALSE_POSITIVES: list[str] = []


def finding_key(f: dict) -> str:
    return f"{f['tool']}:{f['id']}"


def urls_crawled_ok(summary: dict, minimum: int = MIN_URLS_CRAWLED) -> bool:
    return summary.get("urls_crawled", 0) >= minimum


def classes_found(summary: dict, classes: dict[str, list[str]]) -> dict[str, bool]:
    keys = [finding_key(f) for f in summary.get("findings", [])]
    return {name: any(fnmatch.fnmatch(k, pat) for k in keys for pat in patterns)
            for name, patterns in classes.items()}


def high_findings_without_evidence(summary: dict) -> list[dict]:
    return [f for f in summary.get("findings", []) if f.get("severity") == "high" and not f.get("evidence")]


def false_positive_rate(summary: dict, known_false: list[str] = KNOWN_FALSE_POSITIVES) -> float:
    """Of the findings at medium severity or worse, the fraction that match a known-noise glob.
    No medium-or-worse findings at all is not a failure (0.0), not an undefined rate."""
    bad = {"critical", "high", "medium"}
    scored = [f for f in summary.get("findings", []) if f.get("severity") in bad]
    if not scored:
        return 0.0
    noisy = sum(1 for f in scored if any(fnmatch.fnmatch(finding_key(f), pat) for pat in known_false))
    return noisy / len(scored)


def timed_out(summary: dict) -> list[str]:
    return [g for g in summary.get("coverage_gaps", []) if "time budget" in g or "stopped after" in g]


def response_statuses(zap_plus: dict) -> list[int]:
    """Every response status code across every alert instance in a ZAP plus report, whichever
    risk level: the response-header field starts with a status line (`HTTP/1.1 500 ...`)."""
    statuses = []
    for site in zap_plus.get("site") or []:
        for alert in site.get("alerts") or []:
            for instance in alert.get("instances") or []:
                header = str(instance.get("response-header") or "")
                first = header.split("\r\n", 1)[0].split("\n", 1)[0]
                parts = first.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    statuses.append(int(parts[1]))
    return statuses


def mostly_5xx(zap_plus: dict | None, threshold: float = MOSTLY_5XX_THRESHOLD) -> float | None:
    """The fraction of responses that were 5xx, or None when there is nothing to judge (no plus
    report, or it carries no instance at all) rather than a false 0.0."""
    if zap_plus is None:
        return None
    statuses = response_statuses(zap_plus)
    return (sum(1 for s in statuses if 500 <= s < 600) / len(statuses)) if statuses else None


class Grade(NamedTuple):
    ok: bool
    reasons: list[str]
    classes: dict[str, bool]
    false_positive_rate: float
    mostly_5xx: float | None


def grade(summary: dict, classes: dict[str, list[str]], zap_plus: dict | None = None,
          min_urls: int = MIN_URLS_CRAWLED, known_false: list[str] = KNOWN_FALSE_POSITIVES,
          check_evidence: bool = True) -> Grade:
    """check_evidence is false for a baseline run: ZAP's baseline never writes the plus report
    that gives a high alert its evidence (only --active runs the hook that writes it), so no
    baseline high alert ever has one. The unit 11 acceptance scopes the evidence requirement
    to the active scan; asking it of baseline would fail every baseline run on purpose."""
    reasons = []
    if summary.get("error"):
        reasons.append(f"the target did not answer: {summary['error']}")
    gaps = timed_out(summary)
    reasons += [f"timed out: {g}" for g in gaps]
    missing = [name for name, found in classes_found(summary, classes).items() if not found]
    reasons += [f"expected alert class not found: {name}" for name in missing]
    if check_evidence:
        unevidenced = high_findings_without_evidence(summary)
        reasons += [f"high alert without evidence: {finding_key(f)} ({f['url']})" for f in unevidenced]
    fp_rate = false_positive_rate(summary, known_false)
    if fp_rate > FALSE_POSITIVE_BUDGET:
        reasons.append(f"false-positive rate {fp_rate:.0%} over the {FALSE_POSITIVE_BUDGET:.0%} budget")
    if not urls_crawled_ok(summary, min_urls):
        reasons.append(f"the spider reached only {summary.get('urls_crawled', 0)} URL(s), wanted >= {min_urls}")
    m5xx = mostly_5xx(zap_plus)
    if m5xx is not None and m5xx > 0.5:
        reasons.append(f"{m5xx:.0%} of responses were 5xx: the target looked broken, not scanned")
    return Grade(ok=not reasons, reasons=reasons, classes=classes_found(summary, classes),
                 false_positive_rate=fp_rate, mostly_5xx=m5xx)


def render(stage: str, g: Grade) -> str:
    lines = [f"== dast-smoke {stage}: {'PASS' if g.ok else 'FAIL'}", "", "class                       found"]
    for name, found in sorted(g.classes.items()):
        lines.append(f"{name:<28} {'yes' if found else 'NO'}")
    lines.append("")
    lines.append(f"false-positive rate: {g.false_positive_rate:.0%} (budget {FALSE_POSITIVE_BUDGET:.0%})")
    if g.mostly_5xx is not None:
        lines.append(f"5xx responses: {g.mostly_5xx:.0%}")
    if g.reasons:
        lines.append("")
        lines += [f"- {r}" for r in g.reasons]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="dast_smoke.py", description=__doc__.split("\n\n")[0])
    p.add_argument("stage", choices=("baseline", "active"))
    p.add_argument("summary", type=Path)
    p.add_argument("--zap-plus", type=Path, help="raw/zap-plus.json, for the mostly-5xx check (active only)")
    p.add_argument("--min-urls", type=int, default=MIN_URLS_CRAWLED)
    args = p.parse_args(argv)
    summary = json.loads(args.summary.read_text(encoding="utf-8"))
    zap_plus = json.loads(args.zap_plus.read_text(encoding="utf-8")) if args.zap_plus and args.zap_plus.is_file() else None
    classes = BASELINE_CLASSES if args.stage == "baseline" else ACTIVE_CLASSES
    g = grade(summary, classes, zap_plus, args.min_urls, check_evidence=(args.stage == "active"))
    print(render(args.stage, g))
    return 0 if g.ok else 1


if __name__ == "__main__":
    sys.exit(main())
