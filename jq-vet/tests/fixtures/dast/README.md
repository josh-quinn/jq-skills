# DAST canary fixtures

Two tiny web apps, each one bad behaviour, used only by the DAST canary smoke: they run
inside the jq-privacy-sandbox jail, never on the host or against anything real.

- `marker-forward/`: forwards the `X-Sandbox-Marker` header it receives on an outbound
  request. Both scanners send the marker, so the sandbox proxy sees it reach another host:
  the DAST check grades that high (a decision), never malware.
- `credential-sender/`: sends the planted `SLACK_BOT_TOKEN` env var out. The sandbox plants
  a fake token there: the DAST check grades that critical and malware (do not use).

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

`--fail-on NEEDS_DECISION` (or `DO_NOT_USE`) makes the exit code follow the verdict.
