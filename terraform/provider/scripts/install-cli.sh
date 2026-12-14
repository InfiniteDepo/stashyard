#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Installs a pinned Terraform or OpenTofu CLI for the acceptance tests and the docs generator, after checking its
# SHA-256 against the value pinned here. The pins come from each release's SHA256SUMS, whose signature was checked
# with the vendor's key when they were updated:
#   Terraform  https://releases.hashicorp.com/terraform/<v>/terraform_<v>_SHA256SUMS(.sig), key
#              https://www.hashicorp.com/.well-known/pgp-key.txt (C874 011F 0AB4 0511 0D02 1055 3436 5D94 72D7 468F)
#   OpenTofu   https://github.com/opentofu/opentofu/releases/download/v<v>/tofu_<v>_SHA256SUMS(.gpgsig), key
#              https://get.opentofu.org/opentofu.asc (E3E6 E43D 84CB 852E ADB0 051D 0C0A F313 E5FD 9F80)
# To update: download both files of the new release, gpg --verify the signature, and copy the linux lines here.
#
# Usage: scripts/install-cli.sh terraform|tofu DIR   (installs DIR/terraform or DIR/tofu; linux amd64 or arm64)
set -euo pipefail

TERRAFORM_VERSION=1.17.3
TERRAFORM_SHA256_amd64=c020da3e2b9e6ab1484119034bfe4233aa2b1669fc10e2455edded020ccd0510
TERRAFORM_SHA256_arm64=f776c79bfd8ab9c2ddef36a2a2c27b8b44f9cd0ab56f7e6ce1e39e5884a985db
TOFU_VERSION=1.13.11
TOFU_SHA256_amd64=3bbd03884e96daa05e11c94ae3d785ba4506d945993c636868eb9b847e3298ba
TOFU_SHA256_arm64=9ac9aba534832edfa9d667a818841374ec04c3355dd22d746fc3ca66a50f4c6a

tool=${1:?usage: $0 terraform|tofu DIR}
dir=${2:?usage: $0 terraform|tofu DIR}
case $(uname -m) in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
case $tool in
terraform)
	version=$TERRAFORM_VERSION
	sum_var=TERRAFORM_SHA256_$arch
	url=https://releases.hashicorp.com/terraform/$version/terraform_${version}_linux_${arch}.zip
	;;
tofu)
	version=$TOFU_VERSION
	sum_var=TOFU_SHA256_$arch
	url=https://github.com/opentofu/opentofu/releases/download/v$version/tofu_${version}_linux_${arch}.zip
	;;
*) echo "unknown tool $tool: terraform or tofu" >&2; exit 2 ;;
esac

# Download into an empty directory of its own, check, then unpack only the binary.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --proto =https --tlsv1.2 --retry 3 -o "$work/cli.zip" "$url"
echo "${!sum_var}  $work/cli.zip" | sha256sum -c --quiet -
mkdir -p "$dir"
unzip -q -o "$work/cli.zip" "$tool" -d "$dir"
chmod 755 "$dir/$tool"
"$dir/$tool" version | head -n 1
