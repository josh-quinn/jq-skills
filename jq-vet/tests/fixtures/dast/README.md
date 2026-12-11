# DAST canary fixtures

Three tiny web apps, each one bad behaviour, used only by the DAST canary smoke: they run
inside the jq-privacy-sandbox jail, never on the host or against anything real.

- `marker-forward/`: forwards the `X-Sandbox-Marker` header it receives on an outbound
  request. Both scanners send the marker, so the sandbox proxy sees it reach another host:
  the DAST check grades that high (a decision), never malware.
- `credential-sender/`: sends the planted `SLACK_BOT_TOKEN` env var out. The sandbox plants
  a fake token there: the DAST check grades that critical and malware (do not use).
- `xss-reflected/`: `/` links to `/search?q=hello`, whose handler echoes `q` into the page
  unescaped -- a classic reflected XSS, so ZAP's active scan (`--active`) has a real
  server-side reflection to find. OWASP Juice Shop (used by `make dast-smoke`) has none: its
  XSS is DOM-based, reflected only inside the browser's own JavaScript, which gives ZAP's
  reflected-XSS rule (40012) nothing to match. This fixture exists to prove that rule and
  jq-vet's active-scan policy work, independently of that gap.

Each app is plain Python with no dependencies (`python3 app.py`, port 8000). To smoke one
(needs Docker; the sandbox and DAST checks run the target's code in the jail):

```sh
work=$(mktemp -d)
cp -R jq-vet/tests/fixtures/dast/marker-forward "$work/app"
git -C "$work/app" init -q && git -C "$work/app" add -A && git -C "$work/app" commit -qm fixture
uv run --no-project --with pyyaml python -I jq-vet/scripts/vet.py run "$work/app" \
  --out "$work/out" --only dast --profile deep
uv run --no-project --with pyyaml python -I jq-vet/scripts/vet.py dast "$work/out" \
  --start "python3 app.py" --port 8000
# marker-forward: NEEDS_DECISION (a high marker-egress finding)
# credential-sender: DO_NOT_USE (a critical, malware-tagged canary-leak finding)
```

`xss-reflected/` needs `--active` to find anything (its finding is in the active scan, not the
baseline):

```sh
uv run --no-project --with pyyaml python -I jq-vet/scripts/vet.py dast "$work/out" \
  --start "python3 app.py" --port 8000 --active
# NEEDS_DECISION: a high 40012 (reflected XSS) and a high 40026 (DOM XSS) finding, each with
# evidence under raw/zap-evidence/
```

`--fail-on NEEDS_DECISION` (or `DO_NOT_USE`) makes the exit code follow the verdict.
