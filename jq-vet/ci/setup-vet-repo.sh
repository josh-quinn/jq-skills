#!/bin/sh
# Make a PRIVATE GitHub repository that runs jq-vet on a throwaway runner, and push the workflow
# (ci/vet.yml) to it pinned to this jq-skills checkout's HEAD. Safe to run again: it never creates
# a public repository, refuses one that is not private, and pushes only when the workflow changed.
#
#   jq-vet/ci/setup-vet-repo.sh <owner>/<name>
#
# JQ_SKILLS_SHA and JQ_SKILLS_REPO override the commit and the repository (<owner>/<name>) to pin.
# Needs gh, logged in with the repo and workflow scopes.
set -eu

die() {
	printf 'setup-vet-repo: %s\n' "$*" >&2
	exit 1
}

[ $# -eq 1 ] || die "usage: setup-vet-repo.sh <owner>/<name>"
repo=$1
printf '%s' "$repo" | grep -Eqx '[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' || die "'$repo' is not <owner>/<name>"

here=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
sha=${JQ_SKILLS_SHA:-$(git -C "$root" rev-parse HEAD)}
skills=${JQ_SKILLS_REPO:-$(git -C "$root" remote get-url origin | sed -E 's#^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)##; s#\.git$##')}
printf '%s' "$sha" | grep -Eqx '[0-9a-f]{40}' || die "'$sha' is not a full commit SHA"
[ "$sha" != 0000000000000000000000000000000000000000 ] || die "the jq-skills SHA is the template's placeholder"
printf '%s' "$skills" | grep -Eqx '[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' || die "jq-skills repository '$skills' is not <owner>/<name>"
if ! git -C "$root" branch -r --contains "$sha" 2>/dev/null | grep -q .; then
	echo "setup-vet-repo: note: $sha is on no remote branch here; push it before you start a run" >&2
fi

# The repository: used only if it is private, created (private) only if it is missing.
visibility=$(gh repo view "$repo" --json visibility --jq .visibility 2>/dev/null) || visibility=""
if [ -z "$visibility" ]; then
	gh repo create "$repo" --private --description "jq-vet runs on throwaway runners" >/dev/null
	visibility=$(gh repo view "$repo" --json visibility --jq .visibility)
	echo "Created $repo"
fi
[ "$visibility" = PRIVATE ] || die "$repo is $visibility; jq-vet runs only from a private repository"

# Actions in this repository get a read-only token unless a workflow asks for more.
gh api -X PUT "repos/$repo/actions/permissions/workflow" -f default_workflow_permissions=read \
	-F can_approve_pull_request_reviews=false >/dev/null

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed -e "s#^  JQ_SKILLS_REPO: .*#  JQ_SKILLS_REPO: $skills#" \
	-e "s#^  JQ_SKILLS_SHA: .*#  JQ_SKILLS_SHA: \"$sha\"#" "$here/vet.yml" >"$tmp/vet.yml"
grep -q "^  JQ_SKILLS_SHA: \"$sha\"\$" "$tmp/vet.yml" || die "could not pin the SHA in vet.yml"

path=.github/workflows/vet.yml
remote=$(gh api "repos/$repo/contents/$path" --jq .sha 2>/dev/null) || remote=""
if [ "$remote" = "$(git hash-object "$tmp/vet.yml")" ]; then
	echo "$repo: $path is up to date (jq-skills $sha)"
else
	content=$(base64 <"$tmp/vet.yml" | tr -d '\n')
	set -- -X PUT "repos/$repo/contents/$path" -f message="ci: run jq-vet from $skills at $sha" -f content="$content"
	if [ -n "$remote" ]; then set -- "$@" -f sha="$remote"; fi
	if ! out=$(gh api "$@" 2>&1); then
		case $out in
		*workflow*scope* | *scope*workflow*) die "GitHub needs the workflow scope to push a workflow: run gh auth refresh -h github.com -s workflow, then run this again" ;;
		*) die "could not push $path: $out" ;;
		esac
	fi
	echo "$repo: pushed $path (jq-skills $sha)"
fi

cat <<EOF

Start a run (the sandbox runs the target's code on the runner; turning it on is your go-ahead):
  gh workflow run vet.yml -R $repo -f target=https://github.com/<owner>/<name>
  gh workflow run vet.yml -R $repo -f target=<url> -f profile=quick -f fail_on=NEEDS_DECISION
  gh workflow run vet.yml -R $repo -f target=<url> -f sandbox=true -f sandbox_run='<command>'
Watch it and download the report:
  gh run watch -R $repo "\$(gh run list -R $repo -w vet.yml -L 1 --json databaseId -q '.[0].databaseId')"
  gh run download -R $repo <run id> -n jq-vet-report -D <folder>
EOF
