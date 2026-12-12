#!/bin/sh
# privacy.py for the CI agent: the helper jq-privacy-audit's SKILL.md calls `$P`, run at a pinned
# PyYAML and without the agent's own credentials in its environment (it reads the target's files,
# so nothing it runs needs them).
set -eu
unset CLAUDE_CODE_OAUTH_TOKEN ANTHROPIC_API_KEY
here=$(cd "$(dirname "$0")" && pwd -P)
exec uv run --no-project --python "${PY_VERSION:-3.12}" --with "${PYYAML:-pyyaml==6.0.3}" \
  python -I "$here/../../jq-privacy-common/scripts/privacy.py" "$@"
