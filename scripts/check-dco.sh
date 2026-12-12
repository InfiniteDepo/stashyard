#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Developer Certificate of Origin check (CONTRIBUTING.md): every commit in BASE..HEAD, merges aside, must carry a
# "Signed-off-by: Name <email>" line whose email is the commit author's. Usage:
#
#   scripts/check-dco.sh BASE HEAD        # e.g. scripts/check-dco.sh origin/main HEAD
set -euo pipefail

if [ $# -ne 2 ]; then
	echo "usage: $0 BASE HEAD" >&2
	exit 2
fi
base=$1 head=$2

bad=0 count=0
while IFS= read -r sha; do
	count=$((count + 1))
	author=$(git show -s --format='%ae' "$sha")
	subject=$(git show -s --format='%s' "$sha")
	# Trailers only, case-insensitive on the email (the part between < and >).
	signoffs=$(git show -s --format='%(trailers:key=Signed-off-by,valueonly)' "$sha")
	if ! grep -qiF "<${author}>" <<<"$signoffs"; then
		echo "::error::commit ${sha:0:12} (\"${subject}\") has no Signed-off-by for its author <${author}>"
		bad=$((bad + 1))
	fi
done < <(git rev-list --no-merges "${base}..${head}")

if [ "$bad" -ne 0 ]; then
	cat >&2 <<EOF

${bad} of ${count} commits are not signed off. Every commit needs a Developer Certificate of Origin sign-off
(https://developercertificate.org/): commit with "git commit -s". To sign off the commits already made:

  git rebase --signoff ${base}
  git push --force-with-lease
EOF
	exit 1
fi
echo "DCO: all ${count} commits signed off"
