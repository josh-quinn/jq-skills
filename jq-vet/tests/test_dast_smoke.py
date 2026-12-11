"""Unit 11: the pure grading logic behind `make dast-smoke` (scripts/dast-smoke.sh), which runs
vet.py dast against OWASP Juice Shop and this module decides pass or fail. No Docker, no network."""

import json
import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import dast_smoke  # noqa: E402

CLASSES = {"sqli": ["zap-active:40018*"], "xss": ["zap-active:40012*", "zap-active:40026*"]}


def finding(tool="zap-active", id="40018", severity="high", url="http://target/", message="m", evidence=None):
    f = {"tool": tool, "id": id, "severity": severity, "url": url, "message": message}
    if evidence is not None:
        f["evidence"] = evidence
    return f


def summary(findings=(), urls_crawled=25, gaps=(), error=None) -> dict:
    d = {"start": {"mode": "source", "port": 3000, "seed_url": "http://target:3000/"},
         "scanners": ["zap-active"], "urls_crawled": urls_crawled, "findings": list(findings),
         "canaries": [], "coverage_gaps": list(gaps)}
    if error:
        d["error"] = error
    return d


# --- classes_found -----------------------------------------------------------------------


def test_a_finding_matching_a_classs_glob_marks_it_found():
    s = summary([finding(id="40018-1")])
    assert dast_smoke.classes_found(s, CLASSES) == {"sqli": True, "xss": False}


def test_no_matching_finding_leaves_a_class_not_found():
    assert dast_smoke.classes_found(summary(), CLASSES) == {"sqli": False, "xss": False}


def test_any_of_a_classs_several_globs_is_enough():
    s = summary([finding(id="40026-1")])
    assert dast_smoke.classes_found(s, CLASSES)["xss"] is True


# --- evidence ------------------------------------------------------------------------------


def test_a_high_finding_with_evidence_is_not_flagged():
    assert dast_smoke.high_findings_without_evidence(summary([finding(evidence="raw/x.http")])) == []


def test_a_high_finding_with_no_evidence_is_flagged():
    [f] = dast_smoke.high_findings_without_evidence(summary([finding()]))
    assert f["id"] == "40018"


def test_a_medium_finding_needs_no_evidence():
    assert dast_smoke.high_findings_without_evidence(summary([finding(severity="medium")])) == []


# --- false positive rate ------------------------------------------------------------------


def test_no_medium_or_worse_findings_is_a_zero_rate_not_undefined():
    assert dast_smoke.false_positive_rate(summary()) == 0.0


def test_the_rate_is_over_medium_and_worse_findings_only():
    s = summary([finding(id="X", severity="medium"), finding(id="Y", severity="low")])
    assert dast_smoke.false_positive_rate(s, known_false=["zap-active:X"]) == 1.0  # the low finding doesn't count


def test_a_known_false_positive_glob_is_counted_as_noise():
    s = summary([finding(id="A", severity="medium"), finding(id="B", severity="medium")])
    assert dast_smoke.false_positive_rate(s, known_false=["zap-active:A"]) == 0.5


# --- timeouts, urls, 5xx ---------------------------------------------------------------------


def test_a_gap_mentioning_the_time_budget_is_a_timeout():
    assert dast_smoke.timed_out(summary(gaps=["zap stopped at the time budget"])) == ["zap stopped at the time budget"]


def test_an_unrelated_gap_is_not_a_timeout():
    assert dast_smoke.timed_out(summary(gaps=["trivy is not installed"])) == []


def test_urls_crawled_ok_uses_the_given_minimum():
    assert dast_smoke.urls_crawled_ok(summary(urls_crawled=19), minimum=20) is False
    assert dast_smoke.urls_crawled_ok(summary(urls_crawled=20), minimum=20) is True


def zap_plus(*statuses) -> dict:
    return {"site": [{"alerts": [{"instances": [{"response-header": f"HTTP/1.1 {s} X\r\nFoo: bar"} for s in statuses]}]}]}


def test_mostly_5xx_is_none_without_a_plus_report():
    assert dast_smoke.mostly_5xx(None) is None


def test_mostly_5xx_is_none_when_the_report_has_no_instance():
    assert dast_smoke.mostly_5xx(zap_plus()) is None


def test_mostly_5xx_computes_the_fraction():
    assert dast_smoke.mostly_5xx(zap_plus(200, 200, 500, 503)) == 0.5


# --- grade / render ---------------------------------------------------------------------------


def test_a_clean_active_run_passes():
    s = summary([finding(id="40018-1", evidence="raw/a.http"), finding(id="40026-1", evidence="raw/b.http")])
    g = dast_smoke.grade(s, CLASSES)
    assert g.ok and g.reasons == [] and g.classes == {"sqli": True, "xss": True}


def test_a_target_that_never_answered_fails():
    g = dast_smoke.grade(summary(error="the target never answered"), CLASSES)
    assert not g.ok and any("did not answer" in r for r in g.reasons)


def test_a_timeout_fails():
    g = dast_smoke.grade(summary(gaps=["zap stopped at the time budget"]), CLASSES)
    assert not g.ok and any("timed out" in r for r in g.reasons)


def test_a_missing_class_fails():
    g = dast_smoke.grade(summary(), CLASSES)
    assert not g.ok and any("sqli" in r for r in g.reasons) and any("xss" in r for r in g.reasons)


def test_an_unevidenced_high_fails():
    g = dast_smoke.grade(summary([finding(id="40018-1"), finding(id="40026-1", evidence="raw/b.http")]), CLASSES)
    assert not g.ok and any("without evidence" in r for r in g.reasons)


def test_an_unevidenced_high_is_not_checked_when_check_evidence_is_false():
    # ZAP's baseline never writes the plus report, so no baseline high alert ever has evidence.
    g = dast_smoke.grade(summary([finding(id="40018-1"), finding(id="40026-1", evidence="raw/b.http")]), CLASSES,
                        check_evidence=False)
    assert g.ok and not any("without evidence" in r for r in g.reasons)


def test_main_does_not_require_evidence_for_the_baseline_stage(tmp_path):
    path = tmp_path / "dast-summary.json"
    path.write_text(json.dumps(summary([
        finding(tool="zap-baseline", id="10021", severity="high"),  # no evidence: as a real baseline run gives
        finding(tool="zap-baseline", id="10020", severity="medium"),
        finding(tool="zap-baseline", id="10098", severity="medium"),
        finding(tool="zap-baseline", id="10038", severity="medium"),
        finding(tool="nuclei", id="tech-detect", severity="info"),
    ])))
    assert dast_smoke.main(["baseline", str(path)]) == 0


def test_too_many_false_positives_fails():
    s = summary([finding(id="40018-1", evidence="raw/a.http"), finding(id="40026-1", evidence="raw/b.http"),
                 finding(id="noise-1", severity="medium"), finding(id="noise-2", severity="medium")])
    g = dast_smoke.grade(s, CLASSES, known_false=["zap-active:noise-*"])
    assert not g.ok and any("false-positive" in r for r in g.reasons)


def test_too_few_urls_fails():
    s = summary([finding(id="40018-1", evidence="raw/a.http"), finding(id="40026-1", evidence="raw/b.http")],
                 urls_crawled=3)
    g = dast_smoke.grade(s, CLASSES)
    assert not g.ok and any("spider reached only" in r for r in g.reasons)


def test_mostly_5xx_fails_when_a_plus_report_is_given():
    s = summary([finding(id="40018-1", evidence="raw/a.http"), finding(id="40026-1", evidence="raw/b.http")])
    g = dast_smoke.grade(s, CLASSES, zap_plus=zap_plus(500, 500, 503, 200))
    assert not g.ok and any("5xx" in r for r in g.reasons)


def test_render_shows_pass_fail_and_each_class():
    g = dast_smoke.grade(summary(), CLASSES)
    out = dast_smoke.render("active", g)
    assert "FAIL" in out and "sqli" in out and "NO" in out


def test_render_shows_pass_when_clean():
    s = summary([finding(id="40018-1", evidence="raw/a.http"), finding(id="40026-1", evidence="raw/b.http")])
    out = dast_smoke.render("active", dast_smoke.grade(s, CLASSES))
    assert out.startswith("== dast-smoke active: PASS")


# --- CLI -----------------------------------------------------------------------------------


def test_main_reads_a_summary_file_and_exits_by_the_verdict(tmp_path):
    path = tmp_path / "dast-summary.json"
    path.write_text(json.dumps(summary([finding(id="40018-1", evidence="a")])))  # xss still missing
    assert dast_smoke.main(["active", str(path)]) == 1
    path.write_text(json.dumps(summary()))
    assert dast_smoke.main(["active", str(path)]) == 1


def test_main_reads_a_plus_report_when_given(tmp_path, capsys):
    path = tmp_path / "dast-summary.json"
    plus = tmp_path / "zap-plus.json"
    path.write_text(json.dumps(summary([finding(id="40018-1", evidence="a"), finding(id="40026-1", evidence="b")])))
    plus.write_text(json.dumps(zap_plus(500, 500, 503)))
    assert dast_smoke.main(["active", str(path), "--zap-plus", str(plus)]) == 1
    assert "5xx" in capsys.readouterr().out


def test_main_without_a_plus_report_does_not_fail_on_5xx(tmp_path):
    path = tmp_path / "dast-summary.json"
    path.write_text(json.dumps(summary([
        finding(id="40018-1", evidence="a"), finding(id="40026-1", evidence="b"),
        finding(tool="zap-active", id="10021", severity="medium"),
        finding(tool="zap-active", id="10020", severity="medium"),
        finding(tool="zap-active", id="10098", severity="medium"),
        finding(tool="zap-active", id="10038", severity="medium"),
        finding(tool="nuclei", id="tech-detect", severity="info"),
    ])))
    assert dast_smoke.main(["active", str(path)]) == 0


def test_baseline_stage_does_not_require_sqli_or_xss(tmp_path):
    path = tmp_path / "dast-summary.json"
    path.write_text(json.dumps(summary([
        finding(tool="zap-baseline", id="10021", severity="medium"),
        finding(tool="zap-baseline", id="10020", severity="medium"),
        finding(tool="zap-baseline", id="10038", severity="medium"),
        finding(tool="zap-baseline", id="10098", severity="medium"),
        finding(tool="nuclei", id="tech-detect", severity="info"),
    ])))
    assert dast_smoke.main(["baseline", str(path)]) == 0
