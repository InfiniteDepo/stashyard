#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Fails if any tracked source file lacks an SPDX license identifier in its first five lines (ADR 0002).
set -euo pipefail

missing=0
while IFS= read -r -d '' file; do
	if ! head -n 5 "$file" | grep -q 'SPDX-License-Identifier: Apache-2.0'; then
		echo "missing SPDX header: $file"
		missing=1
	fi
done < <(git ls-files -z --cached --others --exclude-standard -- '*.go' '*.sh' '*.ts' '*.tsx' '*.js')

if [ "$missing" -ne 0 ]; then
	echo
	echo "Add this line at the top of each file listed above:"
	echo "  // SPDX-License-Identifier: Apache-2.0   (or # for shell scripts)"
	exit 1
fi
echo "license headers: ok"
