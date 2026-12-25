# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=sh
#
# Sourced by the client tests (test/clients/*.sh, test/registry/run.sh) after they set API and TOKEN and define
# repo(). STASHYARD_CLIENT_UPSTREAM picks the upstream of their remote repositories (requirements §13: hermetic
# tests on every pull request, live upstreams nightly):
#
#   hermetic  (default) a local repository of the same stack stands in for the public registry: the test seeds it
#             with the packages the remote leg installs (same names and versions as the live packages, with small
#             contents of its own), and the remote fetches them over the format's own protocol, with credentials,
#             from the stack's public URL. Each node listens on the public URL's port (8080 in the compose stack),
#             so a node reaches it too. The remote repositories never reach a public registry, with one exception:
#             a Go remote always proxies the checksum database (sum.golang.org). What still leaves the stack is the
#             test's own setup, for its tools rather than the packages under test:
#               - the client container images (Docker Hub and the other registries they come from);
#               - distribution packages installed into those containers (apt-get, apk, dnf, from their mirrors);
#               - client tools installed from their public registries: build, twine and setuptools (pypi.sh,
#                 snippets.sh), conan, ansible-core and huggingface_hub from PyPI, cocoapods, puppet, r10k, berkshelf and
#                 knife from rubygems.org;
#               - Maven's own plugins from repo.maven.apache.org (maven.sh, snippets.sh);
#               - golang.org/x/mod, for go.sh's zip tool, from proxy.golang.org;
#               - the Vagrant package from releases.hashicorp.com (vagrant.sh, snippets.sh);
#               - Hex itself, which mix installs from builds.hex.pm (hex.sh, snippets.sh);
#               - the modules Bazel's built-in modules depend on (rules_cc, platforms and others), which Bazel
#                 resolves from bcr.bazel.build, the registry after the server's (bazel.sh, snippets.sh).
#   live      the real public registry, as before (nightly.yml).
UPSTREAM=${STASHYARD_CLIENT_UPSTREAM:-hermetic}
case $UPSTREAM in
hermetic | live) ;;
*)
	echo "STASHYARD_CLIENT_UPSTREAM must be hermetic or live, not $UPSTREAM" >&2
	exit 1
	;;
esac

# HOST_IDS is the container user (uid:gid) that owns files as the host user does, for containers that write into the
# test's temporary directory: the host user's own ids, or root under rootless Docker, where the container's root is
# the host user. Files a container's root writes there could not be removed by the test's cleanup otherwise.
if [ -z "${HOST_IDS-}" ]; then
	if docker info --format '{{.SecurityOptions}}' 2>/dev/null | grep -q 'name=rootless'; then
		HOST_IDS=0:0
	else
		HOST_IDS="$(id -u):$(id -g)"
	fi
fi

# live: true when the remote repositories use the real public registries.
live() { [ "$UPSTREAM" = live ]; }

# remote_of <format> <upstream repository> <live URL> [hermetic path]: the "remote" block of a remote repository.
# Live, the registry's URL. Hermetic, creates the local repository that stands in for it and returns its URL
# ($API/<format>/<repository>, or $API<hermetic path> for formats whose repositories live elsewhere) with
# credentials.
remote_of() {
	if live; then
		printf '{"url":"%s"}' "$3"
		return
	fi
	repo "{\"name\":\"$2\",\"format\":\"$1\",\"kind\":\"local\"}"
	printf '{"url":"%s%s","username":"admin","password":"%s"}' "$API" "${4-/$1/$2}" "$TOKEN"
}
