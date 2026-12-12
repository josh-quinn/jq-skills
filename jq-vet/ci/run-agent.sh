#!/bin/bash
# Run one pending agent check of a jq-vet run with a headless Claude Code, held to what that check
# needs. The agent reads hostile text (the target's), so what it may do is fixed here, in
# permission rules, and not left to the model: it has no network tool, no general shell, and may
# write only the output file the check names. Anything else is denied, and every denial is counted
# in the job summary.
#
#   run-agent.sh <privacy-audit|ai-pentest>
#
# Environment: JQ_VET_RUN, the run folder `vet.py run --out` wrote (required); JQ_SKILLS, the
# jq-skills checkout (default: this script's repository); CLAUDE, the claude executable;
# CLAUDE_MODEL, a model to ask for; AGENT_TIMEOUT, the longest the agent may run (default 25m);
# CLAUDE_CODE_OAUTH_TOKEN or ANTHROPIC_API_KEY, the credential (required in CI).
set -euo pipefail

die() {
	printf 'run-agent: %s\n' "$*" >&2
	exit 1
}

[ $# -eq 1 ] || die "usage: run-agent.sh <privacy-audit|ai-pentest>"
check=$1
case $check in
privacy-audit | ai-pentest) ;;
*) die "unknown check '$check': this runs privacy-audit or ai-pentest" ;;
esac
: "${JQ_VET_RUN:?run-agent: JQ_VET_RUN is not set}"
if [ "${CI:-}" = "true" ] && [ -z "${CLAUDE_CODE_OAUTH_TOKEN:-}" ] && [ -z "${ANTHROPIC_API_KEY:-}" ]; then
	die "no credential for Claude Code: add a repository secret named CLAUDE_CODE_OAUTH_TOKEN (create the token on your machine with: claude setup-token)"
fi

here=$(cd "$(dirname "$0")" && pwd -P)
skills=$(cd "${JQ_SKILLS:-$here/../..}" && pwd -P)
run=$(cd "$JQ_VET_RUN" && pwd -P)
raw=$run/raw
src=$(cd "$run/source" && pwd -P)
claude=${CLAUDE:-claude}
vet=(uv run --no-project --python "${PY_VERSION:-3.12}" --with "${PYYAML:-pyyaml==6.0.3}" python -I "$skills/jq-vet/scripts/vet.py")
mkdir -p "$run/agent"

# A rule for an absolute path is "/" in front of it, so the path's own slash makes "//".
case $check in
privacy-audit)
	output=$raw/privacy-audit.json
	mkdir -p "$raw/privacy-audit"
	allow=("Read(/$src/**)" "Read(/$skills/jq-privacy-audit/**)" "Read(/$skills/jq-privacy-common/**)"
		"Read(/$skills/jq-vet/schemas/**)" "Read(/$raw/privacy-audit/**)"
		"Edit(/$output)" "Edit(/$raw/privacy-audit/**)"
		"Bash($skills/jq-vet/ci/privacy.sh:*)")
	runner_block="## On this runner

- The skills are not installed here. Read $skills/jq-privacy-audit/SKILL.md and follow it. Its
  references and the shared material it points to are under $skills/jq-privacy-audit/ and
  $skills/jq-privacy-common/.
- Start by listing $src.
  Do not list or search $run itself: it holds the CI job's own files, and only the paths named here are readable.
- Run the one allowed command with one plain command per call: a call that chains commands with
  \`&&\`, \`;\` or a pipe, or uses redirects or heredocs, is denied. Create files with the Write tool,
  never with the shell.
- Where the skill says to run \`\$P\`, run $skills/jq-vet/ci/privacy.sh with the same arguments.
  That script is the only command you may run.
- You may read the target at $src, the two skill folders above, the schema folder
  $skills/jq-vet/schemas/ and your work folder $raw/privacy-audit/. You may write only
  $output and files under $raw/privacy-audit/. The work folder already exists. Do not run
  \`vet.py finish\`: the CI job runs it after you."
	;;
ai-pentest)
	output=$raw/ai-pentest.json
	mkdir -p "$run/probes"
	allow=("Read(/$src/**)" "Read(/$raw/pentest/**)" "Read(/$run/probes/**)" "Read(/$skills/jq-vet/schemas/**)"
		"Edit(/$run/probes/**)" "Edit(/$output)"
		"Bash($skills/jq-vet/ci/pentest-round.sh:*)")
	runner_block="## On this runner

- The target is at $src (read it, never run it yourself). Start by listing $src.
  Do not list or search $run itself: it holds the CI job's own files, and only the paths named here are readable.
  Each probe round starts the target afresh inside the sandbox jail.
- Run the one allowed command with one plain command per call: a call that chains commands with
  \`&&\`, \`;\` or a pipe, or uses redirects or heredocs, is denied. Create files with the Write tool,
  never with the shell.
- Write each probe script to a file under $run/probes/ (for example $run/probes/round1.sh) with the
  Write tool, then run
  \`$skills/jq-vet/ci/pentest-round.sh <that file> [--start \"<command>\" --port <port> | --target-image <image>]\`.
  That script is the only command you may run. Run it once per round.
- After a round, read what it printed and the evidence files it names under $raw/pentest/.
- You may write only files under $run/probes/ and $output. Do not run \`vet.py finish\`: the CI job
  runs it after you.
- Step 1 of the instructions above is already done. The person who started this job gave the
  go-ahead by turning on the ai_pentest input, and the target runs only inside the sandbox jail.
  Do not ask for it again. Your last message must not be a question. Begin with the threat model."
	;;
esac

prompt=$run/agent/$check.prompt.md
{
	"${vet[@]}" prompt "$run" "$check" --ci
	printf '\n%s\n' "$runner_block"
} >"$prompt"

args=(-p "$(cat "$prompt")" --permission-mode dontAsk --no-session-persistence --disable-slash-commands
	--strict-mcp-config --setting-sources project --output-format json --tools "Read,Grep,Glob,Write,Bash")
[ -z "${CLAUDE_MODEL:-}" ] || args+=(--model "$CLAUDE_MODEL")
args+=(--allowedTools "${allow[@]}")

runner=()
if command -v timeout >/dev/null 2>&1; then runner=(timeout "${AGENT_TIMEOUT:-25m}"); fi

# A folder of our own is the working directory, so no project settings or CLAUDE.md can come from
# anywhere the target could write. Standard input is closed so the CLI never waits on it.
cd "$run/agent"
status=0
${runner[@]+"${runner[@]}"} "$claude" "${args[@]}" </dev/null >"$run/agent/$check.json" 2>"$run/agent/$check.err" || status=$?

summary=${GITHUB_STEP_SUMMARY:-/dev/stdout}
RESULT_FILE=$run/agent/$check.json CHECK=$check OUTPUT=$output EXIT_STATUS=$status python3 - >>"$summary" <<'PY'
import json, os
from collections import Counter

check, output, status = os.environ["CHECK"], os.environ["OUTPUT"], int(os.environ["EXIT_STATUS"])
try:
    doc = json.load(open(os.environ["RESULT_FILE"]))
except (OSError, ValueError):
    doc = {}
denied = Counter(d.get("tool_name", "?") for d in doc.get("permission_denials") or [])
lines = [f"### AI check: {check}", ""]
turns, cost, secs = doc.get("num_turns"), doc.get("total_cost_usd"), (doc.get("duration_ms") or 0) / 1000
if doc:
    lines.append(f"- {turns} turns, ${cost:.2f}, {secs:.0f}s" + (", the agent reported an error" if doc.get("is_error") else ""))
else:
    lines.append(f"- the agent produced no result (exit {status})")
if denied:
    n = sum(denied.values())
    # tool names and counts only: what was attempted is text the target may have written
    lines.append(f"- {n} tool call{'s' if n != 1 else ''} denied ({', '.join(f'{t} x{c}' for t, c in sorted(denied.items()))})")
lines.append("- output: " + ("written" if os.path.isfile(output) else "missing, so the check stays pending"))
print("\n".join(lines) + "\n")
PY

if [ "$status" -ne 0 ]; then
	echo "::warning::the $check agent exited with status $status; its check stays pending unless it wrote its output first"
fi
exit 0
