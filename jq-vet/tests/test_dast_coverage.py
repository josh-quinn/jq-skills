import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import vet  # noqa: E402
from conftest import GIT  # noqa: E402

pytestmark = pytest.mark.usefixtures("isolated")


def _snapshot(repo: Path) -> None:
    subprocess.run([*GIT, "-C", str(repo), "add", "-A"], check=True)
    subprocess.run([*GIT, "-C", str(repo), "commit", "-q", "--allow-empty", "-m", "snapshot"], check=True)


def _write(base: Path, rel: str, text: str) -> Path:
    path = base / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_parse_openapi_operations_handles_openapi3_swagger2_json_and_non_spec(tmp_path: Path):
    oa3 = _write(
        tmp_path,
        "docs/openapi.yaml",
        """\
openapi: 3.0.3
servers:
  - url: https://api.example.com/v1
paths:
  /users/{id}:
    get: {}
    delete: {}
    parameters: []
  /items:
    post: {}
""",
    )
    sw2 = _write(
        tmp_path,
        "swagger.json",
        json.dumps({
            "swagger": "2.0",
            "basePath": "/api",
            "paths": {"/health": {"get": {}}, "/jobs": {"post": {}, "put": {}}},
        }),
    )
    not_spec = _write(tmp_path, "openapi-config.yaml", "host: localhost\nport: 8080\n")

    assert vet.parse_openapi_operations(oa3) == [
        ("DELETE", "/v1/users/{id}"),
        ("GET", "/v1/users/{id}"),
        ("POST", "/v1/items"),
    ]
    assert vet.parse_openapi_operations(sw2) == [
        ("GET", "/api/health"),
        ("POST", "/api/jobs"),
        ("PUT", "/api/jobs"),
    ]
    assert vet.parse_openapi_operations(not_spec) == []


def test_openapi_files_skips_vendor_dirs_filters_invalid_orders_shallowest_and_caps(tmp_path: Path):
    cfg = vet.load_config([])
    _write(tmp_path, "node_modules/pkg/openapi.yaml", "openapi: 3.0.0\npaths:\n  /x:\n    get: {}\n")
    _write(tmp_path, "openapi-notes.yaml", "title: not a spec\n")
    for idx in range(6):
        _write(
            tmp_path,
            f"services/s{idx}/openapi.yaml",
            f"openapi: 3.0.0\npaths:\n  /s{idx}:\n    get: {{}}\n",
        )
    root_spec = _write(tmp_path, "openapi.yaml", "openapi: 3.0.0\npaths:\n  /root:\n    get: {}\n")

    found = vet.openapi_files(tmp_path, cfg)
    assert len(found) == vet.MAX_OPENAPI_SPECS == 5
    assert found[0] == root_spec
    assert all("node_modules" not in p.parts for p in found)
    assert all(p.name != "openapi-notes.yaml" for p in found)


def _fake_zap():
    imported: list[tuple[str, str]] = []
    reports: list[dict] = []
    scans_read: list[str] = []
    messages = [
        {
            "requestHeader": "GET http://target:8000/api/auth/current HTTP/1.1\r\nHost: target:8000\r\n",
            "responseHeader": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
        },
        {
            "requestHeader": "GET http://target:8000/api/users/42 HTTP/1.1\r\nHost: target:8000\r\n",
            "responseHeader": "HTTP/1.1 401 Unauthorized\r\n",
        },
    ]

    class Core:
        def urls(self, baseurl=None):
            return ["http://target:8000/", "http://target:8000/api/auth/current"]

        def messages(self, baseurl=None, start=0, count=100):
            return messages[start : start + count]

    class Stats:
        def site_stats(self, site, keyprefix=""):
            return {site: {"stats.code.200": "5", "stats.code.401": "2"}}

    class OpenApi:
        def import_file(self, file, target=None):
            imported.append((file, target))
            return []

    class Ascan:
        @property
        def scans(self):
            scans_read.append("scans")
            return ["0"]

        def scan_progress(self, scan_id):
            scans_read.append(f"progress:{scan_id}")
            return "Skipped"

    class Reports:
        def generate(self, **kwargs):
            reports.append(kwargs)

    zap = SimpleNamespace(
        core=Core(),
        stats=Stats(),
        openapi=OpenApi(),
        ascan=Ascan(),
        reports=Reports(),
    )
    return zap, imported, reports, scans_read


def test_zap_hook_imports_openapi_specs_and_collects_coverage(tmp_path: Path):
    hook_src = vet.zap_hook("http://target:8000/", active=False, openapi_specs=["/sandbox/openapi/spec-0.yaml"])
    ns: dict = {}
    exec(hook_src, ns)  # noqa: S102 - executing the hook vet.py just generated in tests

    zap, imported, reports, scans_read = _fake_zap()
    ns["zap_started"](zap, "http://target:8000/")
    assert imported == [("/sandbox/openapi/spec-0.yaml", "http://target:8000/")]

    cov_path = tmp_path / "zap-coverage.json"
    ns["_collect_coverage"](zap, str(cov_path))
    cov = json.loads(cov_path.read_text())
    assert cov["urls"] == ["http://target:8000/", "http://target:8000/api/auth/current"]
    assert cov["status_counts"] == {"200": 5, "401": 2}
    assert cov["openapi_imported"] == ["/sandbox/openapi/spec-0.yaml"]
    assert cov["endpoints"] == [
        {"method": "GET", "path": "/api/auth/current", "statuses": [200]},
        {"method": "GET", "path": "/api/users/42", "statuses": [401]},
    ]
    # Baseline mode avoids active scan progress and zap-plus.json evidence generation.
    assert scans_read == []
    assert reports == []


def test_cmd_dast_stages_openapi_specs_and_copies_zap_coverage(
    tmp_path: Path, src: Path, isolated: Path, fake_sandbox, monkeypatch: pytest.MonkeyPatch
):
    bindir = isolated
    docker = bindir / "docker"
    docker.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    docker.chmod(0o755)
    tpl = tmp_path / "nuclei-templates"
    tpl.mkdir()
    monkeypatch.setattr(vet, "seed_templates", lambda cache, fetch=vet.http_get: tpl)
    monkeypatch.setattr(vet, "extract_nuclei", lambda image, dest: dest.write_text("x") and dest or dest)

    _write(src, "index.html", "<html></html>")
    _write(
        src,
        "docs/openapi.yaml",
        "openapi: 3.0.0\npaths:\n  /api/items:\n    get: {}\n  /api/users/{id}:\n    get: {}\n",
    )
    _snapshot(src)
    out = tmp_path / "out"
    assert vet.main(["run", str(src), "--out", str(out), "--only", "dast", "--profile", "deep"]) == 0

    zap_cov_payload = {
        "urls": ["http://target:8000/", "http://target:8000/api/items"],
        "status_counts": {"200": 4, "401": 3},
        "endpoints": [
            {"method": "GET", "path": "/api/items", "statuses": [200]},
            {"method": "GET", "path": "/api/users/7", "statuses": [401]},
        ],
        "openapi_imported": ["/sandbox/openapi/spec-0.yaml"],
    }
    fake_sandbox(
        summary={
            "settings": {"web": {"start": "true", "port": 8000, "seed_url": "http://target:8000/"}, "image": False},
            "hosts": [], "leaks": [], "bypass_lookups": [], "bypass_connections": [],
            "logs": {"install.log": "== exit 0", "run.log": "", "scanner.log": "== nuclei exit 0\n== zap exit 0"},
            "tools_listed": False,
        },
        nuclei="",
        zap=json.dumps({"site": [{"@name": "http://target:8000", "alerts": []}]}),
    )
    inject = (
        f'    (box / "logs" / "zap-coverage.json").write_text({json.dumps(json.dumps(zap_cov_payload))})\n'
    )
    vet.SANDBOX_SCRIPT.write_text(vet.SANDBOX_SCRIPT.read_text().replace("    sys.exit(", inject + "    sys.exit("))

    assert vet.main(["dast", str(out), "--start", "true", "--port", "8000"]) == 0
    staged_spec = out / "sandbox/sandbox-1/sandbox/openapi/spec-0.yaml"
    assert staged_spec.is_file()
    hook_text = (out / "sandbox/sandbox-1/sandbox/zap-hook.py").read_text()
    assert "/sandbox/openapi/spec-0.yaml" in hook_text
    assert (out / "raw/zap-coverage.json").is_file()
    summary = json.loads((out / "raw/dast-summary.json").read_text())
    assert summary["coverage"] == {
        "urls_crawled": 2,
        "requests_total": 7,
        "status_counts": {"200": 4, "401": 3},
        "endpoints_reached": 1,
        "endpoints_auth_blocked": 1,
        "static_assets": 0,
        "openapi_specs": ["docs/openapi.yaml"],
        "openapi_operations_total": 2,
        "openapi_operations_reached": 1,
        "openapi_operations_auth_blocked": 1,
        "authenticated": False,
    }
    assert summary["urls_crawled"] == 2
    assert any("1 of 2 OpenAPI operation(s) returned 401/403 without credentials" in g for g in summary["coverage_gaps"])
    dast_md = (out / "raw/dast-report.md").read_text()
    assert "## Coverage" in dast_md
    assert "OpenAPI coverage: 1 / 2 operations reached (50%, 1 auth-blocked)" in dast_md


def test_match_openapi_operation_matches_path_params_and_exact_segments():
    assert vet.match_openapi_operation("/api/users/{id}", "/api/users/42")
    assert vet.match_openapi_operation("/api/users/{id}/", "/api/users/42/")
    assert not vet.match_openapi_operation("/api/users/{id}", "/api/users/42/posts")
    assert not vet.match_openapi_operation("/api/users/{id}", "/api/users")
    assert vet.match_openapi_operation("/", "/")


def test_compute_dast_coverage_flags_low_openapi_coverage_and_suppresses_auth_gap_when_authenticated():
    zap_cov = {
        "urls": ["http://target:8000/", "http://target:8000/app.js", "http://target:8000/api/a"],
        "status_counts": {"200": 10, "401": 5, "404": 2},
        "endpoints": [
            {"method": "GET", "path": "/app.js", "statuses": [200]},
            {"method": "GET", "path": "/api/a", "statuses": [200]},
            {"method": "GET", "path": "/api/b", "statuses": [401]},
        ],
    }
    ops = [("GET", "/api/a"), ("GET", "/api/b"), ("GET", "/api/c"), ("GET", "/api/d"), ("POST", "/api/e")]
    cov_unauth, gaps_unauth = vet.compute_dast_coverage(zap_cov, ops, ["openapi.yaml"], has_auth=False)
    assert cov_unauth["static_assets"] == 1
    assert cov_unauth["endpoints_reached"] == 1
    assert cov_unauth["endpoints_auth_blocked"] == 1
    assert cov_unauth["openapi_operations_reached"] == 1
    assert cov_unauth["openapi_operations_auth_blocked"] == 1
    assert any("401/403 without credentials" in g for g in gaps_unauth)
    assert any("reached only 1 of 5 OpenAPI operation(s) (20%)" in g for g in gaps_unauth)

    cov_auth, gaps_auth = vet.compute_dast_coverage(zap_cov, ops, ["openapi.yaml"], has_auth=True)
    assert cov_auth["authenticated"] is True
    assert not any("without credentials" in g for g in gaps_auth)
    assert any("reached only 1 of 5 OpenAPI operation(s) (20%)" in g for g in gaps_auth)


def test_compute_dast_coverage_without_openapi_flags_auth_blocked_endpoints():
    zap_cov = {
        "urls": ["http://target:8000/", "http://target:8000/private"],
        "status_counts": {"200": 1, "403": 8},
        "endpoints": [
            {"method": "GET", "path": "/", "statuses": [200]},
            {"method": "GET", "path": "/private", "statuses": [403]},
        ],
    }
    cov, gaps = vet.compute_dast_coverage(zap_cov, [], [], has_auth=False)
    assert cov["openapi_operations_total"] == 0
    assert cov["endpoints_reached"] == 1
    assert cov["endpoints_auth_blocked"] == 1
    assert gaps == [
        "DAST hit 401/403 on 1 endpoint(s) without credentials — pass --auth-script (or dast_auth in CI) to scan authenticated routes"
    ]


def test_parse_dast_validates_optional_coverage_and_enriches_coverage_note(tmp_path: Path):
    summary = {
        "start": {"mode": "source", "port": 8000, "seed_url": "http://target:8000/"},
        "scanners": ["nuclei", "zap-active"],
        "urls_crawled": 12,
        "findings": [],
        "coverage_gaps": [],
        "coverage": {
            "urls_crawled": 12,
            "requests_total": 500,
            "status_counts": {"200": 450, "401": 50},
            "endpoints_reached": 8,
            "endpoints_auth_blocked": 2,
            "static_assets": 4,
            "openapi_specs": ["docs/openapi.yaml"],
            "openapi_operations_total": 20,
            "openapi_operations_reached": 8,
            "openapi_operations_auth_blocked": 2,
            "authenticated": False,
        },
    }
    path = tmp_path / "dast-summary.json"
    path.write_text(json.dumps(summary), encoding="utf-8")
    parsed = vet.parse_dast(path, "dast", tmp_path)
    note = next(f for f in parsed.findings if f.rule == "dast-coverage")
    assert "500 HTTP requests" in note.message
    assert "8 endpoints reached, 2 auth-blocked" in note.message
    assert "OpenAPI 8/20 (40%)" in note.message


def test_dast_report_deduplicates_repeated_urls_and_keeps_all_high_evidence_links(tmp_path: Path):
    summary = {
        "start": {"mode": "source", "port": 8000, "seed_url": "http://target:8000/"},
        "scanners": ["nuclei", "zap-active"],
        "urls_crawled": 6,
        "findings": [
            {"tool": "zap-active", "id": "10021", "severity": "medium", "url": "http://target:8000/a", "message": "X-Content-Type-Options Missing"},
            {"tool": "zap-active", "id": "10021", "severity": "medium", "url": "http://target:8000/b", "message": "X-Content-Type-Options Missing"},
            {"tool": "zap-active", "id": "10021", "severity": "medium", "url": "http://target:8000/c", "message": "X-Content-Type-Options Missing"},
            {"tool": "zap-active", "id": "10021", "severity": "medium", "url": "http://target:8000/d", "message": "X-Content-Type-Options Missing"},
            {"tool": "zap-active", "id": "10021", "severity": "medium", "url": "http://target:8000/e", "message": "X-Content-Type-Options Missing"},
            {"tool": "zap-active", "id": "40012", "severity": "high", "url": "http://target:8000/x", "message": "Reflected XSS", "evidence": "zap-evidence/x.txt"},
            {"tool": "zap-active", "id": "40012", "severity": "high", "url": "http://target:8000/y", "message": "Reflected XSS", "evidence": "zap-evidence/y.txt"},
            {"tool": "nuclei", "id": "solo", "severity": "low", "url": "http://target:8000/one", "message": "Single hit"},
        ],
        "coverage_gaps": [],
    }
    report = vet.dast_report(summary, vet.Target(spec="https://github.com/a/b", src=tmp_path, sha="abc1234567890", repo="a/b"), tmp_path / "tpl", active=True)
    assert "- [medium] zap-active `10021` (5 URLs, e.g. http://target:8000/a): X-Content-Type-Options Missing" in report
    assert "http://target:8000/b" not in report
    assert "- [high] zap-active `40012` (2 URLs, e.g. http://target:8000/x): Reflected XSS; evidence: raw/zap-evidence/x.txt; evidence: raw/zap-evidence/y.txt" in report
    assert "- [low] nuclei `solo` (http://target:8000/one): Single hit" in report


def test_render_report_deduplicates_http_urls_without_mutating_merge_findings(tmp_path: Path):
    cfg = vet.load_config([])
    url_findings = [
        vet.Finding("dast", "10021", vet.Severity.HIGH, "Missing header", f"http://target:8000/{p}", ("zap-active",))
        for p in ("a", "b", "c")
    ]
    file_findings = [
        vet.Finding("zizmor", "unpinned", vet.Severity.HIGH, "Unpinned action", f".github/workflows/{n}.yml", ())
        for n in ("a", "b")
    ]
    results = [
        vet.CheckResult(check="dast", stage="dast", status=vet.Status.FINDINGS, reason="3 findings", findings=url_findings),
        vet.CheckResult(check="zizmor", stage="static", status=vet.Status.FINDINGS, reason="2 findings", findings=file_findings),
    ]
    assert len(vet.merge_findings(results)) == 5
    report = vet.render_report(
        vet.Target(spec="https://github.com/a/b", src=tmp_path, sha="abc1234567890", repo="a/b"),
        "deep",
        {"is_web_app": True},
        results,
        vet.Verdict.NEEDS_DECISION,
        cfg.policy,
        "2026-12-13",
    )
    decide_section = report.split("## Needs a decision")[1].split("##")[0]
    assert "- [high] dast `10021` (3 URLs, e.g. http://target:8000/a): Missing header" in decide_section
    assert ".github/workflows/a.yml" in decide_section and ".github/workflows/b.yml" in decide_section


def test_render_report_next_actions_covers_blockers_decide_errors_dast_gaps_partial_and_clean(tmp_path: Path):
    cfg = vet.load_config([])
    target = vet.Target(spec="https://github.com/a/b", src=tmp_path, sha="abc1234567890", repo="a/b")

    blocker_results = [
        vet.CheckResult(
            check="guarddog-npm",
            stage="static",
            status=vet.Status.FINDINGS,
            reason="1 finding",
            findings=[vet.Finding("guarddog-npm", "MAL-1", vet.Severity.CRITICAL, "Steals env", "pkg.js", ("malware",), "evil@1.0")],
        ),
        vet.CheckResult(check="semgrep", stage="static", status=vet.Status.ERROR, reason="exit 2"),
        vet.CheckResult(
            check="dast",
            stage="dast",
            status=vet.Status.FINDINGS,
            reason="could not cover: DAST hit 401/403 without credentials — pass --auth-script",
            gap=True,
            findings=[vet.Finding("dast", "10021", vet.Severity.HIGH, "Missing header", "http://target:8000/", ("zap-active",))],
        ),
        vet.CheckResult(check="trivy-fs", stage="static", status=vet.Status.SKIPPED, reason="disabled"),
    ]
    blocker_report = vet.render_report(
        target, "ci", {}, blocker_results, vet.Verdict.DO_NOT_USE, cfg.policy, "2026-12-13"
    )
    actions = blocker_report.split("## Next actions")[1].split("##")[0]
    assert "Do not install or run" in actions
    assert "1 finding(s) in Needs a decision" in actions
    assert "semgrep" in actions
    assert "--auth-script" in actions
    assert "1 check(s) were skipped" in actions

    clean_report = vet.render_report(
        target,
        "ci",
        {},
        [vet.CheckResult(check="sbom", stage="static", status=vet.Status.PASS)],
        vet.Verdict.NO_ISSUES_FOUND,
        cfg.policy,
        "2026-12-13",
    )
    clean_actions = clean_report.split("## Next actions")[1].split("##")[0]
    assert "No blockers or decision items found; safe to proceed." in clean_actions

