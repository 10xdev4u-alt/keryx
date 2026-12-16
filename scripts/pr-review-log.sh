#!/usr/bin/env bash
# Upsert the independent-review comment on a PR from a markdown file.
#
# One comment per PR, edited in place as rounds land: a reviewer reading the PR
# sees the whole record, and the timeline does not fill with six near-identical
# comments. The marker line is how the comment is found again; the script
# refuses to write a file that does not carry it.
#
#   scripts/pr-review-log.sh <pr-number> <file> [repo]
#
# The file is committed under docs/audit/reviews/ before it is posted, so the
# record survives even if the comment is edited or deleted on GitHub.

set -euo pipefail

marker='<!-- keryx:review-log -->'
pr=${1:?usage: pr-review-log.sh <pr-number> <file> [repo]}
file=${2:?usage: pr-review-log.sh <pr-number> <file> [repo]}
repo=${3:-$(gh repo view --json nameWithOwner --jq .nameWithOwner)}

if ! grep -qF "$marker" "$file"; then
	echo "refusing: $file does not start with $marker" >&2
	echo "a comment without the marker cannot be found again, so it would be posted twice" >&2
	exit 1
fi

id=$(gh api --paginate "repos/$repo/issues/$pr/comments" \
	--jq ".[] | select(.body | startswith(\"$marker\")) | .id" | head -n1)

if [[ -n ${id:-} ]]; then
	gh api --method PATCH "repos/$repo/issues/comments/$id" -F body=@"$file" >/dev/null
	echo "updated comment $id on $repo#$pr"
else
	gh api --method POST "repos/$repo/issues/$pr/comments" -F body=@"$file" >/dev/null
	echo "created the review comment on $repo#$pr"
fi
