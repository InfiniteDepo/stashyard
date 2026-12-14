#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Fails if test/clients, test/live, test/ha or .github/workflows pull a container image by tag alone: every image
# reference there carries its digest, image:tag@sha256:<digest> (CONTRIBUTING.md says how to bump one). It looks at
#
#   - shell assignments of an image (NODE=node:22-bookworm-slim) and Go string constants named *Image;
#   - FROM lines (Dockerfiles, and Dockerfiles built from Go and shell strings): FROM at the start of a line, or of a
#     string ("FROM, `FROM, 'FROM) or a line within one (\nFROM), followed by the image, an optional AS name, and the
#     end of the line or string. Not SQL: FROM inside a line (SELECT ... FROM t), FROM followed by more than a table
#     (FROM artifacts a WHERE ...), nor, in Go files, an indented FROM line (SQL in a raw string). A Dockerfile in a
#     Go raw string whose FROM lines are indented is therefore not caught: keep its FROM lines at the start of the
#     line, or build it from interpreted strings ("FROM ...\n");
#   - images named literally on a docker run, pull or create line;
#   - image: and container: keys (compose files, GitHub services and job containers).
#
# Comment lines, images built locally (stashyard*) and FROM scratch are skipped. A line that names an image by tag on
# purpose, such as a reference a test pulls through Stashyard, carries the marker "image-pin: tag" in a comment.
#
# Usage: scripts/check-image-pins.sh [file...]; without files it checks the tracked files of the directories above.
# scripts/check-image-pins_test.sh tests it.
set -euo pipefail

export LC_ALL=C
# An image reference starting with a lowercase letter; REF_TAG also requires the :tag. END: the reference ends
# there, without @sha256.
REF='[a-z][a-z0-9._/-]*(:[A-Za-z0-9_][A-Za-z0-9._-]*)?'
REF_TAG='[a-z][a-z0-9._/-]*:[A-Za-z0-9_][A-Za-z0-9._-]*'
END='([^@A-Za-z0-9._:/-]|$)'
# FROM_TAIL is what may follow the image on a FROM line: a stage name, then the end of the line or of a string.
FROM='FROM[[:space:]]+(--platform=[^[:space:]]+[[:space:]]+)?'
FROM_TAIL='([[:space:]]+[Aa][Ss][[:space:]]+[A-Za-z0-9_.-]+)?[[:space:]]*($|["'"'"'`]|\\n)'
rules=(
	-e "(^|[[:space:];])[A-Z][A-Z0-9_]*=${REF_TAG}${END}"
	-e "[A-Za-z0-9_]*Image[[:space:]]*=[[:space:]]*\"${REF}\""
	-e "docker[ (\"t,]+(run|pull|create)[^A-Za-z].*[[:space:]\"]${REF_TAG}${END}"
	-e "^[[:space:]-]*(image|container):[[:space:]]*[\"']?${REF}${END}"
)
# A FROM line may be indented in a Dockerfile, not in Go, where an indented FROM line is SQL in a raw string.
from_rule="(^[[:space:]]*|[\"'\`]|\\\\n)${FROM}${REF}${FROM_TAIL}"
from_rule_go="(^|[\"'\`]|\\\\n)${FROM}${REF}${FROM_TAIL}"

if [ $# -gt 0 ]; then
	files() { printf '%s\0' "$@"; }
else
	files() { git ls-files -z -- test/clients test/live test/ha .github/workflows; }
fi

hits=$(files "$@" | while IFS= read -r -d '' file; do
	from=$from_rule
	case $file in *.go) from=$from_rule_go ;; esac
	# Blank out what is skipped, keeping the line numbers.
	sed -E -e '/image-pin: tag/s/.*//' -e 's/^[[:space:]]*(#|\/\/).*//' -e 's/FROM[[:space:]]+scratch//' \
		-e 's/(^|[[:space:]"=])stashyard[a-z0-9-]*:[A-Za-z0-9._-]+/\1/g' "$file" |
		{ grep -nE "${rules[@]}" -e "$from" || true; } | cut -d: -f1 | while IFS= read -r n; do
		printf '%s:%s:%s\n' "$file" "$n" "$(sed -n "${n}p" "$file")"
	done
done)

if [ -n "$hits" ]; then
	printf '%s\n' "$hits"
	echo
	echo "Each line above pulls an image by tag alone. Pin it by digest, image:tag@sha256:<digest> (the multi-arch"
	echo "index digest; CONTRIBUTING.md says how to get it), or mark a deliberate tag with a comment: image-pin: tag"
	exit 1
fi
echo "image pins: ok"
