"""`vet.py run --stage X` adds stages to the chosen profile. The CI workflow uses it to turn on the
sandbox, DAST and agent stages one by one, so any combination works: a config layer cannot do
that, because a layer replaces a profile's whole stage list."""

import json

import pytest

import vet
from test_vet import snapshot, stub, write

pytestmark = pytest.mark.usefixtures("isolated")


def plan(tmp_path, src, isolated, capsys, *extra, profile="quick") -> dict[str, str]:
    stub(isolated, "docker", "exit 0")
    write(src, "index.html", "<html></html>")
    write(src, "package.json", "{}")
    snapshot(src)
    capsys.readouterr()
    code = vet.main(["run", str(src), "--dry-run", "--json", "--profile", profile, *extra])
    assert code == 0
    return {p["check"]: p["status"] for p in json.loads(capsys.readouterr().out)["plan"]}


def test_without_the_flag_quick_has_no_dast_stage(tmp_path, src, isolated, capsys):
    assert plan(tmp_path, src, isolated, capsys)["dast"] != "PENDING"


def test_a_stage_is_added_to_the_profile(tmp_path, src, isolated, capsys):
    assert plan(tmp_path, src, isolated, capsys, "--stage", "dast")["dast"] == "PENDING"


def test_several_stages_combine_whichever_way_they_are_given(tmp_path, src, isolated, capsys):
    for flags in (("--stage", "dast", "--stage", "sandbox"), ("--stage", "dast,sandbox")):
        got = plan(tmp_path, src, isolated, capsys, *flags)
        assert (got["dast"], got["sandbox"]) == ("PENDING", "PENDING"), flags


def test_a_stage_the_profile_already_has_is_not_an_error(tmp_path, src, isolated, capsys):
    assert plan(tmp_path, src, isolated, capsys, "--stage", "static")["semgrep"] != "NA"


def test_an_unknown_stage_is_refused_and_the_known_ones_are_named(tmp_path, src, isolated, capsys):
    stub(isolated, "docker", "exit 0")
    snapshot(src)
    assert vet.main(["run", str(src), "--dry-run", "--stage", "dasst"]) == 2
    err = capsys.readouterr().err
    assert "dasst" in err and "dast" in err and "privacy" in err


def test_the_stage_flag_does_not_change_which_checks_are_on(tmp_path, src, isolated, capsys):
    got = plan(tmp_path, src, isolated, capsys, "--stage", "ai-audit")
    assert got["security-audit"] != "PENDING"  # that check is off until --enable names it
