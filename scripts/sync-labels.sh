#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Creates or updates the repository's labels from .github/labels.yml with the GitHub CLI (needs yq and gh, and
# GH_TOKEN with issues: write). Labels that are not in the file are left alone.
set -euo pipefail

file=${1:-.github/labels.yml}
yq -r '.[] | [.name, .color, .description] | @tsv' "$file" |
	while IFS=$'\t' read -r name color description; do
		gh label create "$name" --color "$color" --description "$description" --force
	done
