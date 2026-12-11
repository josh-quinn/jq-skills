#!/usr/bin/env python3
"""A GitHub release's assets for jq-vet: fetch them, recognise executables, and check their
checksums and build provenance. Nothing here runs an asset.

vet.py imports this module to fetch a release. Two checks run it as a script, and each writes
SARIF whose rule ids say what was found. vet.yaml's `classify` gives each rule its severity
and tags, so the mapping stays data:

    release.py checksums <release dir> <out.sarif>
    release.py provenance <release dir> <owner/name> <source dir> <out.sarif>

Standard library only.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"]
# Source archives some projects upload beside their binaries; the clone at the tag is the source.
SOURCE_ARCHIVES = ("*source*.tar.gz", "*source*.tgz", "*source*.zip", "*src*.tar.gz", "*src*.tgz", "*src*.zip",
                   "*.src.rpm", "*-sources.jar")
CHECKSUM_FILES = ("*checksums*.txt", "*checksums", "*sha256sums*", "*sha512sums*", "*.sha256", "*.sha512")
DIGESTS = {64: "sha256", 128: "sha512"}
GNU_LINE = re.compile(r"^([0-9a-fA-F]{64}|[0-9a-fA-F]{128})\s+\*?(.+)$")
BSD_LINE = re.compile(r"^SHA(256|512) \((.+)\) = ([0-9a-fA-F]+)$")
BARE_LINE = re.compile(r"^([0-9a-fA-F]{64}|[0-9a-fA-F]{128})$")
ELF_PLATFORMS = {0x3E: "linux/amd64", 0xB7: "linux/arm64"}
MACHO = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
# What `gh attestation verify` printed when it did not verify, as the rule it means. Tested
# against gh 2.103.0. Anything else (auth, network, rate limit) is not an answer: the check errors.
GH_OUTCOMES = (
    (re.compile(r"HTTP 404|no attestations found"), "provenance-missing"),
    (re.compile(r"expected \w+ to be|verifying with issuer|failed to verify|signature"), "provenance-invalid"),
)


class ReleaseError(Exception):
    """The release could not be fetched or checked. The message says why."""


# --- recognise ------------------------------------------------------------------


def executable(path: Path) -> dict:
    """What an asset is, by its magic bytes, never its name: {format: elf|mach-o|pe|None,
    platform: linux/amd64|linux/arm64|None}. A fat Mach-O shares 0xcafebabe with Java class
    files; a fat header's architecture count is small, a class file's version is not."""
    with path.open("rb") as f:
        head = f.read(4096)
    fmt = platform = None
    if head[:4] == b"\x7fELF" and len(head) >= 20:
        fmt = "elf"
        platform = ELF_PLATFORMS.get(struct.unpack("<H" if head[5] == 1 else ">H", head[18:20])[0])
    elif head[:4] in MACHO or (head[:4] == b"\xca\xfe\xba\xbe" and 0 < struct.unpack(">I", head[4:8])[0] < 30):
        fmt = "mach-o"
    elif head[:2] == b"MZ" and len(head) >= 64:
        pe = struct.unpack("<I", head[60:64])[0]
        fmt = "pe" if head[pe:pe + 4] == b"PE\0\0" else None
    return {"format": fmt, "platform": platform}


def is_checksum_file(name: str) -> bool:
    return any(fnmatch.fnmatch(name.lower(), g) for g in CHECKSUM_FILES)


# --- fetch ----------------------------------------------------------------------


def gh(args: list[str], timeout: int = 1800) -> str:
    try:
        proc = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except FileNotFoundError as e:
        raise ReleaseError("gh is not installed; it fetches the release (brew install gh)") from e
    except subprocess.TimeoutExpired as e:
        raise ReleaseError(f"gh {' '.join(args[:2])} gave up after {timeout}s") from e
    if proc.returncode:
        raise ReleaseError(f"gh {' '.join(args[:2])} failed: {proc.stderr.strip()}")
    return proc.stdout


def view(repo: str, tag: str) -> tuple[str, list[str]]:
    """The release's tag and asset names. `latest` is the latest release."""
    which = [] if tag == "latest" else ["--", tag]  # `--` last: a tag is never read as a flag
    doc = json.loads(gh(["release", "view", "--repo", repo, "--json", "tagName,assets", *which], timeout=120))
    return doc["tagName"], [a["name"] for a in doc["assets"]]


def choose(names: list[str], globs: list[str]) -> tuple[list[str], list[str]]:
    """(chosen, skipped). With no globs, every asset but source archives."""
    if globs:
        keep = [n for n in names if any(fnmatch.fnmatchcase(n, g) for g in globs)]
    else:
        keep = [n for n in names if not any(fnmatch.fnmatch(n.lower(), g) for g in SOURCE_ARCHIVES)]
    return keep, [n for n in names if n not in keep]


def download(repo: str, tag: str, names: list[str], dest: Path) -> None:
    """Download the named assets into dest. Nothing is run or made executable."""
    dest.mkdir(parents=True, exist_ok=True)
    patterns = [arg for n in names for arg in ("--pattern", re.sub(r"([*?\[\\])", r"\\\1", n))]
    gh(["release", "download", "--repo", repo, "--dir", str(dest), "--clobber", *patterns, "--", tag])
    missing = [n for n in names if not (dest / n).is_file()]
    if missing:
        raise ReleaseError(f"gh release download left out {', '.join(missing)}")


# --- checks ---------------------------------------------------------------------


def result(rule: str, message: str, uri: str, level: str = "warning") -> dict:
    return {"ruleId": rule, "level": level, "message": {"text": message},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"release/{uri}"}}}]}


def read_sums(path: Path) -> dict[str, str]:
    """name -> lowercase hex digest from a GNU (`<hex>  <name>`), BSD (`SHA256 (name) = hex`) or
    single-digest (`<name>.sha256` holding only the hex) checksum file."""
    sums = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if m := GNU_LINE.match(line):
            sums[m[2].strip().removeprefix("./")] = m[1].lower()
        elif m := BSD_LINE.match(line):
            sums[m[2].removeprefix("./")] = m[3].lower()
        elif m := BARE_LINE.match(line):
            sums[path.stem] = m[1].lower()
    return sums


def digest(path: Path, algorithm: str) -> str:
    h = hashlib.new(algorithm)
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def check_sums(release: Path) -> list[dict]:
    files = sorted(p for p in release.iterdir() if p.is_file() and is_checksum_file(p.name))
    assets = sorted(p for p in release.iterdir() if p.is_file() and not is_checksum_file(p.name))
    if not files:
        return [result("checksum-file-missing", "The release publishes no checksum file (checksums.txt, SHA256SUMS, "
                       "*.sha256), so the downloads cannot be checked against what the project published", "")]
    listed = {name: (hexd, f.name) for f in files for name, hexd in read_sums(f).items()}
    out = []
    for asset in assets:
        if asset.name not in listed:
            out.append(result("checksum-unlisted", f"{asset.name} is not listed in {', '.join(f.name for f in files)}",
                              asset.name, "note"))
            continue
        want, source = listed[asset.name]
        got = digest(asset, DIGESTS.get(len(want), "sha256"))
        if got != want:
            out.append(result("checksum-mismatch", f"{asset.name} does not match {source}: published {want}, "
                              f"downloaded {got}", asset.name, "error"))
        else:
            out.append(result("checksum-match", f"{asset.name} matches {source}", asset.name, "none"))
    return out


def verify_attestation(asset: Path, repo: str, commit: str) -> dict:
    proc = subprocess.run(["gh", "attestation", "verify", str(asset), "--repo", repo, "--format", "json"],
                          capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
    if proc.returncode == 0:
        certs = [a["verificationResult"]["signature"]["certificate"] for a in json.loads(proc.stdout)]
        built = sorted({c.get("sourceRepositoryDigest", "") for c in certs})
        if built != [commit]:
            return result("provenance-commit-mismatch", f"{asset.name} has a verified attestation, but it was built from "
                          f"{', '.join(built) or 'no recorded commit'}, not the tag's commit {commit}", asset.name, "error")
        workflow = certs[0].get("buildConfigURI", "")
        return result("provenance-verified", f"{asset.name} was built by {workflow} from the tag's commit {commit}",
                      asset.name, "none")
    rule = next((r for pattern, r in GH_OUTCOMES if pattern.search(proc.stderr)), None)
    if rule is None:
        raise ReleaseError(f"gh attestation verify {asset.name} failed (exit {proc.returncode}): {proc.stderr.strip()}")
    if rule == "provenance-missing":
        return result(rule, f"{repo} publishes no build attestation for {asset.name}, so where it was built "
                      "cannot be proven (most projects publish none)", asset.name)
    return result(rule, f"{asset.name} has an attestation that does not verify for {repo}: {proc.stderr.strip()}",
                  asset.name, "error")


def check_provenance(release: Path, repo: str, src: Path) -> list[dict]:
    commit = subprocess.run([*GIT, "-C", str(src), "rev-parse", "HEAD"], capture_output=True, text=True,
                            check=True).stdout.strip()
    assets = sorted(p for p in release.iterdir() if p.is_file() and not is_checksum_file(p.name))
    return [verify_attestation(a, repo, commit) for a in assets]


def write_sarif(results: list[dict], out: Path) -> None:
    rules = sorted({r["ruleId"] for r in results})
    doc = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "jq-vet release", "rules": [{"id": r} for r in rules]}},
                                         "results": results}]}
    out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="release.py", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sums = sub.add_parser("checksums", help="check every asset against the release's checksum files")
    prov = sub.add_parser("provenance", help="check each asset's build attestation with gh attestation verify")
    for sp in (sums, prov):
        sp.add_argument("release", type=Path)
    prov.add_argument("repo", help="owner/name")
    prov.add_argument("src", type=Path, help="the clone at the release tag")
    for sp in (sums, prov):
        sp.add_argument("output", type=Path)
    args = p.parse_args(argv)
    try:
        results = (check_sums(args.release) if args.cmd == "checksums"
                   else check_provenance(args.release, repo_name(args.repo), args.src))
    except (ReleaseError, OSError, subprocess.SubprocessError, ValueError, KeyError) as e:
        print(f"release.py: {e}", file=sys.stderr)
        return 1
    write_sarif(results, args.output)
    return 0


def repo_name(repo: str) -> str:
    """owner/name from vet.py's {repo} (github.com/owner/name) or owner/name itself."""
    return repo.removeprefix("github.com/")


if __name__ == "__main__":
    sys.exit(main())
