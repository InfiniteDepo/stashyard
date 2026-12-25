#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Runs the portal's Set me up snippets with the real clients against the compose stack (make compose-up), for every
# format: the snippets come from the API the portal reads them from (GET /api/v1/repositories/{name}/snippets) for
# repositories created here, and each one is used as the portal shows it, with a user's name and API key where it
# asks for them.
# A snippet's placeholder names (my-package, MyLib.1.0.0.nupkg, ...) are the names of the packages built here, or are
# replaced where the snippet names a public package. Terraform and SwiftPM reach registries over https only, so their
# snippets are made for https://registry.example.org:8443, an nginx container that terminates TLS with a throwaway
# certificate the clients trust. The npm, PyPI, Maven, Go and RubyGems remotes' upstreams are local repositories
# seeded here with the public packages the blocks install (is-number 7.0.0, six 1.16.0, commons-lang3 3.17.0,
# golang.org/x/text v0.21.0, rake 13.2.1: same names and versions, small contents of their own; for Maven, also the
# plugins Maven itself runs, taken from Maven Central), or the public registries with
# STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh).
#
#   test/clients/snippets.sh            every block
#   test/clients/snippets.sh apt conan  only these blocks (the names in the list below)
set -eu

BLOCKS="npm pip uv maven go gem helm docker curl nuget cargo composer conda apk apt rpm conan huggingface ansible
vagrant gitlfs cran swift pub hex puppet chef bazel cocoapods terraform"
for b in "$@"; do
	case " $(echo $BLOCKS) " in *" $b "*) ;; *) echo "unknown block $b; one of: $(echo $BLOCKS)" >&2; exit 2 ;; esac
done
want() { [ -z "$ONLY" ] || case " $ONLY " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
ONLY="$*"

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
NODE=node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
PYTHON=python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
UV=ghcr.io/astral-sh/uv:python3.13-bookworm-slim@sha256:531f855bda2c73cd6ef67d56b733b357cea384185b3022bd09f05e002cd144ca
MAVEN=maven:3-eclipse-temurin-21@sha256:cb4a3b073836d89b4d9d5589abac7d3d4bf1fc68fb748a8aae5c5b31ae877f9c # 3-eclipse-temurin-21
GO=golang:1@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb
RUBY=ruby:3.3@sha256:b4412f52b305201f13b9e4b7c6b3596b9cdc8c86de7c5ded37baa4af80ac2da9
HELM=alpine/helm:3@sha256:2dba0a1e8a094be67eeb5e816998dcf21d7ca3b717382f85a14263824bcc2cca
DOTNET=mcr.microsoft.com/dotnet/sdk:9.0@sha256:1dfdb27e9c2c345cb598925ccf6b13719ecfebea8467bd4745c23a3c108cdf84
RUST=rust:1-slim@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578
COMPOSER=composer:2@sha256:7300b1d7254fa3d1db0d6b30f006f7898fc768f28db6720607cb66e59566032f
MINIFORGE=condaforge/miniforge3:latest@sha256:006e761a6dcdb6e19e885c54616cad054c960a1191ce92fdf6fbbb9b34e9a279
ALPINE=alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
DEBIAN=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
ROCKY=rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4
R=r-base:4.6.2@sha256:5e9d21c92dc45630f439aa9931212387d0852227bcfbd1615b10286c4552d12d
DART=dart:3.14@sha256:31b42c0bb0560957418577584c6f4d58f18dd418732a44e44e37b87799e67222
ELIXIR=elixir:1.18@sha256:655f4e816c97653eba05f9f87b66c004ea55819854d4924c86bfc5236199cb5e
SWIFT=swift:6.4@sha256:10df901a5bd38aaffcf9e321bf7370b7cba12dc1d7c4e878bc79f3b074b79ca7
TERRAFORM=hashicorp/terraform:1.17@sha256:6d6999dfef9c3b8c2e2b34bd13cd8c5f856b17565933d505c62add4893891a0f
NGINX=nginx:1-alpine@sha256:15306c4d74667b1bc983f3683fd35331b2eceb1325c860df6905b568b3a0ebbb
GIT=alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
BUSYBOX=busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662
HUB=huggingface_hub==2.7.0
ANSIBLE=ansible-core==2.22.1
PUPPET=8.10.0
R10K=5.0.3
BERKSHELF=8.1.31
KNIFE=19.0.153
BAZEL=gcr.io/bazel-public/bazel:9.0.0@sha256:f8a62228137c2decd2a72d609d6e5fbb8074287ce9b6630dc665a94246abc51a
VAGRANT_VERSION=2.4.9
VAGRANT_SHA256=42d830d05e6e9e647f8a5c854d9f5295e319dac74edd37d54b97b4f29cbbd70d
TLS_HOST=registry.example.org
TLS_PORT=8443
TLS=https://$TLS_HOST:$TLS_PORT
PROXY=stashyard-snippets-tls
WORK=$(mktemp -d)
trap 'docker rm -f "$PROXY" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
mkdir "$WORK/s" "$WORK/p"
chmod 755 "$WORK" "$WORK/s" "$WORK/p"

fail() { echo "FAIL: $*" >&2; exit 1; }
api() { # api <method> <path> [body]: as the bootstrap admin; prints the body, fails on an error status
	curl -fsS -X "$1" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' ${3:+-d "$3"} "$API$2"
}
repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) fail "create repository: HTTP $code" ;; esac
}
fresh() { # fresh <format>: an empty local repository snip-<format>, so the snippets' fixed versions can be uploaded
	code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOKEN" "$API/api/v1/repositories/snip-$1")
	case $code in 200 | 204 | 404) ;; *) fail "delete snip-$1: HTTP $code" ;; esac
	repo '{"name":"snip-'"$1"'","format":"'"$1"'","kind":"local"}'
}
. "$(dirname "$0")/upstream.sh"
report='"vulnerabilities":{"mode":"report-only"}'
want npm && {
	repo '{"name":"snip-npm-local","format":"npm","kind":"local"}'
	REMOTE=$(remote_of npm snip-npm-upstream https://registry.npmjs.org) || exit 1
	repo "{\"name\":\"snip-npm-remote\",\"format\":\"npm\",\"kind\":\"remote\",\"remote\":$REMOTE}"
	repo '{"name":"snip-npm","format":"npm","kind":"virtual","virtual":{"members":["snip-npm-local","snip-npm-remote"],"defaultDeploy":"snip-npm-local"},'"$report"'}'
}
{ want pip || want uv; } && {
	repo '{"name":"snip-pypi-local","format":"pypi","kind":"local"}'
	REMOTE=$(remote_of pypi snip-pypi-upstream https://pypi.org) || exit 1
	repo "{\"name\":\"snip-pypi-remote\",\"format\":\"pypi\",\"kind\":\"remote\",\"remote\":$REMOTE}"
	repo '{"name":"snip-pypi","format":"pypi","kind":"virtual","virtual":{"members":["snip-pypi-local","snip-pypi-remote"],"defaultDeploy":"snip-pypi-local"},'"$report"'}'
}
want maven && {
	repo '{"name":"snip-maven-local","format":"maven","kind":"local","local":{"versionPolicy":"releases"}}'
	REMOTE=$(remote_of maven snip-maven-upstream https://repo.maven.apache.org/maven2) || exit 1
	repo "{\"name\":\"snip-maven-remote\",\"format\":\"maven\",\"kind\":\"remote\",\"remote\":$REMOTE}"
	repo '{"name":"snip-maven","format":"maven","kind":"virtual","virtual":{"members":["snip-maven-local","snip-maven-remote"],"defaultDeploy":"snip-maven-local"},'"$report"'}'
}
# The go command sends credentials over https only, and the stack serves plain http: anonymous reads.
want go && {
	REMOTE=$(remote_of go snip-go-upstream https://proxy.golang.org) || exit 1
	repo "{\"name\":\"snip-go-remote\",\"format\":\"go\",\"kind\":\"remote\",\"anonymousRead\":true,\"remote\":$REMOTE}"
	repo '{"name":"snip-go","format":"go","kind":"virtual","anonymousRead":true,"virtual":{"members":["snip-go-remote"]},'"$report"'}'
}
want gem && {
	repo '{"name":"snip-gems-local","format":"rubygems","kind":"local"}'
	REMOTE=$(remote_of rubygems snip-gems-upstream https://rubygems.org) || exit 1
	repo "{\"name\":\"snip-gems-remote\",\"format\":\"rubygems\",\"kind\":\"remote\",\"remote\":$REMOTE}"
	repo '{"name":"snip-gems","format":"rubygems","kind":"virtual","virtual":{"members":["snip-gems-local","snip-gems-remote"],"defaultDeploy":"snip-gems-local"},'"$report"'}'
}
want helm && repo '{"name":"snip-helm","format":"helm","kind":"local"}'
want docker && repo '{"name":"snip-docker","format":"docker","kind":"local"}'
want curl && fresh generic
LOCAL="nuget cargo composer conda apk apt rpm conan huggingface ansible vagrant gitlfs cran swift pub hex puppet chef bazel cocoapods terraform"
for f in $LOCAL; do want "$f" && fresh "$f"; done

# The upstreams' packages, uploaded as the bootstrap admin unless an earlier run did.
has() { curl -fs -o /dev/null -H "Authorization: Bearer $TOKEN" "$API$1"; }
upload() { # upload <path> <file>: a PUT; an unchanged file already there counts
	code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary "@$2" "$API$1")
	case $code in 200 | 201 | 204 | 409) ;; *) fail "upload $1: HTTP $code" ;; esac
}
if ! live; then
	mkdir "$WORK/seed"
	# A six wheel, a commons-lang3 jar and a golang.org/x/text module zip, the same bytes on every run.
	cat >"$WORK/fixtures.py" <<'EOF'
import base64, hashlib, sys, zipfile

def archive(path, files):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)), data)

def wheel(path, name, version, files):
    info = f"{name}-{version}.dist-info/"
    files = dict(files)
    files[info + "METADATA"] = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\nSummary: A stand-in for the client tests\n"
    files[info + "WHEEL"] = "Wheel-Version: 1.0\nGenerator: stashyard-tests\nRoot-Is-Purelib: true\nTag: py2-none-any\nTag: py3-none-any\n"
    record = ""
    for n, d in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(d.encode()).digest()).rstrip(b"=").decode()
        record += f"{n},sha256={digest},{len(d.encode())}\n"
    files[info + "RECORD"] = record + info + "RECORD,,\n"
    archive(path, files)

out = sys.argv[1]
wheel(out + "/six-1.16.0-py2.py3-none-any.whl", "six", "1.16.0", {"six.py": '__version__ = "1.16.0"\n'})
archive(out + "/commons-lang3-3.17.0.jar", {"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n"})
m = "golang.org/x/text@v0.21.0/"
archive(out + "/v0.21.0.zip", {m + "go.mod": "module golang.org/x/text\n\ngo 1.18\n",
                               m + "doc.go": "// Package text is a stand-in for the client tests.\npackage text\n"})
EOF
	docker run --rm --user "$HOST_IDS" -v "$WORK:/w" "$PYTHON" python -I /w/fixtures.py /w/seed || fail "make the upstreams' packages"
	cat >"$WORK/seed/commons-lang3-3.17.0.pom" <<'EOF'
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.17.0</version>
</project>
EOF
fi
! live && want npm && ! has /npm/snip-npm-upstream/is-number && {
	echo "== seed: is-number 7.0.0"
	docker run --rm --network host -e UP="$API/npm/snip-npm-upstream/" -e TOKEN="$TOKEN" "$NODE" sh -eu -c '
mkdir -p /tmp/seed && cd /tmp/seed
printf "//%s:_authToken=%s\n" "${UP#http*://}" "$TOKEN" > ~/.npmrc
echo "{\"name\":\"is-number\",\"version\":\"7.0.0\",\"main\":\"index.js\",\"license\":\"MIT\"}" > package.json
echo "module.exports = (n) => typeof n === \"number\";" > index.js
npm publish --registry "$UP" >/dev/null 2>&1' || fail "seed is-number"
}
! live && { want pip || want uv; } && ! has /pypi/snip-pypi-upstream/packages/six/six-1.16.0-py2.py3-none-any.whl && {
	echo "== seed: six 1.16.0"
	code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" -F :action=file_upload -F name=six \
		-F version=1.16.0 -F filetype=bdist_wheel -F pyversion=py2.py3 -F metadata_version=2.1 \
		-F "content=@$WORK/seed/six-1.16.0-py2.py3-none-any.whl" "$API/pypi/snip-pypi-upstream/")
	case $code in 200 | 201) ;; *) fail "seed six: HTTP $code" ;; esac
}
! live && want go && upload /go/snip-go-upstream/golang.org/x/text/@v/v0.21.0.zip "$WORK/seed/v0.21.0.zip"
! live && want gem && ! has /rubygems/snip-gems-upstream/gems/rake-13.2.1.gem && {
	echo "== seed: rake 13.2.1"
	docker run --rm --network host -e UP="$API/rubygems/snip-gems-upstream" -e GEM_HOST_API_KEY="$TOKEN" "$RUBY" sh -eu -c '
mkdir -p /tmp/rake/lib && cd /tmp/rake
cat > rake.gemspec <<EOF
Gem::Specification.new do |s|
  s.name = "rake"; s.version = "13.2.1"; s.summary = "A stand-in for the client tests"; s.authors = ["Example"]
  s.files = ["lib/rake.rb"]; s.license = "MIT"
end
EOF
echo "module Rake; end" > lib/rake.rb
gem build -q rake.gemspec >/dev/null
gem push rake-13.2.1.gem --host "$UP" >/dev/null' || fail "seed rake"
}
# Maven runs plugins (dependency:get, the build and deploy) that it fetches through the mirror the snippet sets: they
# are taken from Maven Central into an empty local repository here, then uploaded to the upstream with the
# plugin groups' metadata (their prefixes), so the mirror serves them. commons-lang3 goes last: it marks a seeded
# upstream. With STASHYARD_MAVEN_TOOLS set to a directory (CI caches it), that local repository is kept there across
# runs, so Maven Central serves the plugins once; the snippets still fetch them through Stashyard every run.
! live && want maven && ! has /maven/snip-maven-upstream/org/apache/commons/commons-lang3/3.17.0/commons-lang3-3.17.0.pom && {
	echo "== seed: Maven's plugins and commons-lang3 3.17.0"
	M2=$WORK/m2
	[ -z "${STASHYARD_MAVEN_TOOLS-}" ] || M2=$STASHYARD_MAVEN_TOOLS/snippets.sh
	mkdir -p "$M2"
	docker run --rm --user "$HOST_IDS" -e HOME=/tmp -v "$M2:/m2" "$MAVEN" sh -eu -c '
mvn="mvn -B -ntp -q -Dmaven.repo.local=/m2 -Daether.transport.http.retryHandler.count=5
-Daether.transport.http.retryHandler.serviceUnavailable=429,503"
$mvn dependency:help >/dev/null
mkdir -p /tmp/lib/src/main/java/org/example && cd /tmp/lib
cat > pom.xml <<EOF
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example-org.seed</groupId><artifactId>seed</artifactId><version>1.0.0</version>
  <properties><maven.compiler.release>17</maven.compiler.release></properties>
</project>
EOF
echo "package org.example; public class Lib {}" > src/main/java/org/example/Lib.java
$mvn deploy -DaltDeploymentRepository=seed::file:///tmp/deployed' || fail "fetch Maven's plugins"
	rm -rf "$M2/org/example-org"
	(cd "$M2" && find . -type f \( -name '*.jar' -o -name '*.pom' -o -name 'maven-metadata-central.xml' \)) >"$WORK/m2.list"
	while IFS= read -r f; do
		f=${f#./}
		case $f in
		*/maven-metadata-central.xml)
			grep -q '<plugins>' "$M2/$f" || continue
			upload "/maven/snip-maven-upstream/${f%-central.xml}.xml" "$M2/$f"
			;;
		*) upload "/maven/snip-maven-upstream/$f" "$M2/$f" ;;
		esac
	done <"$WORK/m2.list"
	d=/maven/snip-maven-upstream/org/apache/commons/commons-lang3/3.17.0
	upload "$d/commons-lang3-3.17.0.jar" "$WORK/seed/commons-lang3-3.17.0.jar"
	upload "$d/commons-lang3-3.17.0.pom" "$WORK/seed/commons-lang3-3.17.0.pom"
}

# A user with an API key, as the snippets expect: read and deploy on these repositories.
USER=snippets
PASSWORD=snippets-password-1
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
	-d '{"username":"'"$USER"'","password":"'"$PASSWORD"'"}' "$API/api/v1/users")
case $code in 201 | 409) ;; *) fail "create user: HTTP $code" ;; esac
target='{"name":"snippets","repositories":["snip-*"],"grants":[{"user":"'"$USER"'","actions":["read","annotate","deploy","delete"]}]}'
api PUT /api/v1/permissions/snippets "$target" >/dev/null 2>&1 || api POST /api/v1/permissions "$target" >/dev/null
# Every step checks its own result: sh has no pipefail, so a failure inside a pipe or $(...) would otherwise go
# unnoticed and leave an empty value behind.
key=$(curl -fsS -u "$USER:$PASSWORD" -H 'Content-Type: application/json' -d '{"name":"snippets-'"$(date +%s)"'","expiresIn":"1d"}' \
	"$API/api/v1/tokens") || fail "create an API key"
API_KEY=$(printf '%s' "$key" | jq -er .secret) && [ -n "$API_KEY" ] || fail "no API key in the response"
export USER API_KEY

# The snippets, as the portal shows them for these repositories: served at $API, and for Terraform and SwiftPM at
# the TLS proxy.
export_snippets() { # export_snippets <origin> <repository>...: the snippets as JSON ({"<name>": [...]}), on standard output
	origin=$(printf '%s' "$1" | jq -sRr @uri) || fail "encode $1"
	shift
	out=$WORK/export.json
	echo '{}' >"$out"
	for r in "$@"; do
		api GET "/api/v1/repositories/$r/snippets?origin=$origin" >"$WORK/export-one.json" || fail "get the snippets of $r"
		jq --arg r "$r" --slurpfile s "$WORK/export-one.json" '.[$r] = $s[0].snippets' "$out" >"$out.new" ||
			fail "export the snippets of $r"
		mv "$out.new" "$out"
	done
	cat "$out"
}
names=
for r in snip-npm snip-pypi snip-maven snip-go snip-gems snip-helm snip-docker snip-generic; do
	api GET "/api/v1/repositories/$r" >/dev/null 2>&1 && names="$names $r"
done
for f in $LOCAL; do
	case $f in swift | terraform) ;; *) want "$f" && names="$names snip-$f" ;; esac
done
tls=
for f in swift terraform; do want "$f" && tls="$tls snip-$f"; done
# shellcheck disable=SC2086 # word splitting intended
export_snippets "$API" $names >"$WORK/http.json" || exit 1
echo '{}' >"$WORK/https.json"
# shellcheck disable=SC2086
if [ -n "$tls" ]; then export_snippets "$TLS" $tls >"$WORK/https.json" || exit 1; fi
jq -s '.[0] * .[1]' "$WORK/http.json" "$WORK/https.json" >"$WORK/snippets.json" || fail "merge the snippets"
SNIPS=$WORK/snippets.json
snip() { # snip <repository> <title prefix>: one snippet's code; fails if the portal has no such snippet
	out=$(jq -er --arg r "$1" --arg t "$2" '[.[$r][] | select(.title | startswith($t)) | .code] | if length == 1 then .[0] else error("want one") end' "$SNIPS") ||
		fail "no snippet \"$2\" for $1"
	printf '%s\n' "$out"
}
fill() { # fill: a snippet that is file content, with the user's name and API key in place
	sed -e "s/\$USER/$USER/g" -e "s/\$API_KEY/$API_KEY/g" -e "s/<your API key>/$API_KEY/g"
}
put() { # put <file> <repository> <title prefix> [sed script]: a snippet in $WORK/s, mounted at /s in the clients
	text=$(snip "$2" "$3") || exit 1
	printf '%s\n' "$text" | sed -e "${4:-}" >"$WORK/s/$1"
	[ -s "$WORK/s/$1" ] || fail "the snippet $1 is empty"
}
putf() { # putf: put, with the user's name and API key in place
	put "$@"
	fill <"$WORK/s/$1" >"$WORK/s/$1.filled" && mv "$WORK/s/$1.filled" "$WORK/s/$1"
}
here() { # here <file>: runs a snippet on this machine, in $WORK/p
	[ -s "$WORK/s/$1" ] || fail "no snippet $1"
	(cd "$WORK/p" && sh -euc "$(cat "$WORK/s/$1")") >"$WORK/here.log" 2>&1 || { cat "$WORK/here.log"; fail "the snippet $1"; }
}
# PRE starts every client container: fail, snippet <file> (runs a snippet as shown) and a sudo that runs the command
# (the containers run as root).
PRE='fail() { echo "FAIL: $*" >&2; exit 1; }
snippet() { [ -s "/s/$1" ] || fail "no snippet $1"; sh -euc "$(cat "/s/$1")" || fail "the snippet $1"; }
command -v sudo >/dev/null || { printf "#!/bin/sh\nexec \"\$@\"\n" > /usr/local/bin/sudo && chmod 755 /usr/local/bin/sudo; }
'
client() { # client <image> [docker run options...] -- <script>
	image=$1
	shift
	opts=
	while [ "$1" != -- ]; do
		opts="$opts $(printf '%s' "$1" | sed "s/'/'\\\\''/g; s/^/'/; s/\$/'/")"
		shift
	done
	shift
	eval "docker run --rm --network host -e USER -e API_KEY -v \"\$WORK/s:/s:ro\" -v \"\$WORK/p:/p\" $opts --entrypoint sh \"\$image\" -eu -c \"\$PRE\$1\""
}

if [ -n "$tls" ]; then
	echo "== a TLS proxy for $TLS_HOST:$TLS_PORT"
	mkdir "$WORK/certs"
	openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$TLS_HOST" -addext "subjectAltName=DNS:$TLS_HOST" \
		-keyout "$WORK/certs/key.pem" -out "$WORK/certs/cert.pem" 2>/dev/null
	chmod 644 "$WORK/certs/key.pem" # read by nginx in its container; the key is throwaway
	cat >"$WORK/nginx.conf" <<EOF
events {}
http {
	client_max_body_size 0;
	server {
		listen $TLS_PORT ssl;
		server_name $TLS_HOST;
		ssl_certificate /certs/cert.pem;
		ssl_certificate_key /certs/key.pem;
		location / {
			proxy_pass http://$(echo "$API" | sed "s|^[a-z]*://||; s|/.*||");
			proxy_set_header Host \$http_host;
			proxy_set_header X-Forwarded-Proto https;
			proxy_buffering off;
			proxy_read_timeout 300s;
		}
	}
}
EOF
	docker run -d --name "$PROXY" --network host -v "$WORK/certs:/certs:ro" -v "$WORK/nginx.conf:/etc/nginx/nginx.conf:ro" "$NGINX" >/dev/null
	for _ in $(seq 30); do
		curl -sf -o /dev/null --cacert "$WORK/certs/cert.pem" --resolve "$TLS_HOST:$TLS_PORT:127.0.0.1" "$TLS/healthz" && break
		sleep 1
	done
fi
TLSOPTS="--add-host $TLS_HOST:127.0.0.1"

want npm && {
	echo "== npm: .npmrc, install, publish, then the scoped .npmrc"
	put npmrc snip-npm 'Use it for every package'
	put npm-scoped snip-npm 'Or only for one scope'
	put npm-install snip-npm 'Install packages'
	put npm-publish snip-npm 'Publish a package'
	client "$NODE" -e STASHYARD_API_KEY="$API_KEY" -e npm_config_update_notifier=false -e npm_config_fund=false \
		-e VERSION="1.0.$(date +%s)" -- '
cp /s/npmrc ~/.npmrc
mkdir -p /tmp/lib && cd /tmp/lib
printf "{\"name\":\"@example-org/snippet-lib\",\"version\":\"%s\",\"main\":\"index.js\",\"license\":\"Apache-2.0\"}" "$VERSION" > package.json
echo "module.exports = 42;" > index.js
snippet npm-publish
mkdir -p /tmp/app && cd /tmp/app
printf "{\"name\":\"app\",\"version\":\"1.0.0\",\"dependencies\":{\"is-number\":\"7.0.0\"}}" > package.json
snippet npm-install
node -e "require(\"is-number\")"
# Only the scope through the server: the public registry for everything else.
cp /s/npm-scoped ~/.npmrc
mkdir -p /tmp/scoped && cd /tmp/scoped
printf "{\"name\":\"scoped\",\"version\":\"1.0.0\",\"dependencies\":{\"@example-org/snippet-lib\":\"%s\"}}" "$VERSION" > package.json
snippet npm-install
[ "$(node -e "console.log(require(\"@example-org/snippet-lib\"))")" = 42 ]
'
}

want pip && {
	echo "== pip and twine: pip.conf, ~/.netrc"
	put pipconf snip-pypi 'pip: use it as the index'
	putf netrc-pypi snip-pypi 'Credentials for pip and uv'
	put twine snip-pypi 'Upload with twine'
	client "$PYTHON" -e VERSION="1.0.$(date +%s)" -e PIP_DISABLE_PIP_VERSION_CHECK=1 -e PIP_ROOT_USER_ACTION=ignore -e UPSTREAM="$UPSTREAM" -- '
# The upstream has six alone: build, twine and setuptools (the build backend) come from PyPI first.
isolation=
if [ "$UPSTREAM" = hermetic ]; then pip install -q build twine setuptools && isolation=--no-isolation; fi
cp /s/pipconf /etc/pip.conf
cp /s/netrc-pypi ~/.netrc && chmod 600 ~/.netrc
pip install -q six==1.16.0 build twine
mkdir -p /tmp/hello/src/snippet_hello && cd /tmp/hello
printf "%s\n" "[build-system]" "requires = [\"setuptools>=61\"]" "build-backend = \"setuptools.build_meta\"" \
	"[project]" "name = \"snippet-hello\"" "version = \"$VERSION\"" > pyproject.toml
echo "X = 1" > src/snippet_hello/__init__.py
python -m build -q $isolation
snippet twine
pip install -q "snippet-hello==$VERSION"
python -c "import snippet_hello"
'
}

want uv && {
	echo "== uv: the index in pyproject.toml, ~/.netrc, sync"
	put uvindex snip-pypi 'uv: use it as the default index'
	putf netrc-pypi snip-pypi 'Credentials for pip and uv'
	client "$UV" -e WANT="${API#*://}/pypi/snip-pypi" -- '
cp /s/netrc-pypi ~/.netrc && chmod 600 ~/.netrc
mkdir -p /tmp/app && cd /tmp/app
printf "%s\n" "[project]" "name = \"app\"" "version = \"0.1.0\"" "requires-python = \">=3.9\"" "dependencies = [\"six==1.16.0\"]" "" > pyproject.toml
cat /s/uvindex >> pyproject.toml
uv sync -q
uv run python -c "import six; assert six.__version__ == \"1.16.0\""
grep -q "$WANT" uv.lock || fail "uv.lock does not name the repository"
'
}

want maven && {
	echo "== Maven: settings.xml, a dependency, deploy"
	put settings snip-maven 'Maven: credentials and a mirror'
	put dist snip-maven 'Maven: deploy'
	client "$MAVEN" -e STASHYARD_USER="$USER" -e STASHYARD_API_KEY="$API_KEY" -e VERSION="1.0.$(date +%s)" -- '
mkdir -p ~/.m2 && cp /s/settings ~/.m2/settings.xml
mvn="mvn -B -ntp -q"
$mvn dependency:get -Dartifact=org.apache.commons:commons-lang3:3.17.0
mkdir -p /tmp/lib/src/main/java/org/example && cd /tmp/lib
cat > pom.xml <<EOF
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example-org</groupId><artifactId>snippet-lib</artifactId><version>$VERSION</version>
  <properties><maven.compiler.release>17</maven.compiler.release></properties>
$(cat /s/dist)
</project>
EOF
echo "package org.example; public class Lib {}" > src/main/java/org/example/Lib.java
$mvn deploy
$mvn dependency:get -Dartifact="org.example-org:snippet-lib:$VERSION"
'
}

want go && {
	echo "== go: GOPROXY"
	put goproxy snip-go 'Use it as the module proxy'
	# The checksum database cannot know the upstream's own x/text: hermetic, it is not consulted.
	client "$GO" -e WANT="$API/go/snip-go" -e UPSTREAM="$UPSTREAM" -- '
export GOTOOLCHAIN=local GOFLAGS=-mod=mod
if [ "$UPSTREAM" = hermetic ]; then export GOSUMDB=off; fi
. /s/goproxy
mkdir -p /tmp/app && cd /tmp/app && go mod init example.org/app >/dev/null 2>&1
go get golang.org/x/text@v0.21.0
grep -q "golang.org/x/text v0.21.0" go.mod
[ "$(go env GOPROXY)" = "$WANT" ]
'
}

want gem && {
	echo "== gem and Bundler: sources, install, push"
	put gem-sources snip-gems 'gem: use it as the only source'
	put gemfile snip-gems 'Bundler: the Gemfile'
	put bundle-config snip-gems 'Bundler: credentials'
	put gem-push snip-gems 'Push with gem'
	client "$RUBY" -e VERSION="1.0.$(date +%s)" -- '
snippet gem-sources >/dev/null # its output shows the key
gem install --no-document rake -v 13.2.1 >/dev/null
mkdir -p /tmp/gem/lib && cd /tmp/gem
cat > my_gem.gemspec <<EOF
Gem::Specification.new do |s|
  s.name = "my_gem"; s.version = "$VERSION"; s.summary = "snippet test"; s.authors = ["Example"]
  s.files = ["lib/my_gem.rb"]; s.license = "Apache-2.0"
end
EOF
echo "module MyGem; end" > lib/my_gem.rb
gem build -q my_gem.gemspec >/dev/null
mv "my_gem-$VERSION.gem" my_gem-1.0.0.gem # the name the snippet pushes
snippet gem-push
snippet bundle-config
mkdir -p /tmp/app && cd /tmp/app
{ cat /s/gemfile; printf "%s\n" "gem \"rake\", \"13.2.1\"" "gem \"my_gem\", \"$VERSION\""; } > Gemfile
bundle install --quiet
bundle exec ruby -e "require \"my_gem\"; MyGem"
'
}

want helm && {
	echo "== Helm: upload, add the repository"
	put helm-upload snip-helm 'Upload a packaged chart'
	put helm-add snip-helm 'Add the chart repository'
	client "$HELM" -e CHART="$API/helm/snip-helm/charts/my-chart-1.0.0.tgz" -- '
apk add -q --no-cache curl >/dev/null
cd /tmp && helm create my-chart >/dev/null && sed -i "s/^version: .*/version: 1.0.0/" my-chart/Chart.yaml
helm package my-chart >/dev/null
code=$(curl -s -o /dev/null -w "%{http_code}" -u "$USER:$API_KEY" "$CHART")
[ "$code" = 200 ] || snippet helm-upload # a rerun finds it uploaded
snippet helm-add
mkdir -p /tmp/pulled && helm pull stashyard/my-chart --version 1.0.0 -d /tmp/pulled
[ -f /tmp/pulled/my-chart-1.0.0.tgz ]
'
}

want docker && {
	echo "== docker: log in, push, pull"
	DOCKER_CONFIG=$WORK/docker
	export DOCKER_CONFIG
	mkdir -p "$DOCKER_CONFIG"
	docker pull -q "$BUSYBOX" >/dev/null
	docker tag "$BUSYBOX" app:1.0
	put docker-login snip-docker 'Log in with your username'
	put docker-push snip-docker 'Push an image'
	put docker-pull snip-docker 'Pull an image'
	# docker login prompts for the password; the same command with the password on stdin.
	printf '%s' "$API_KEY" | sh -euc "$(cat "$WORK/s/docker-login") -u \"\$USER\" --password-stdin" >/dev/null || fail "docker login"
	sh -euc "$(cat "$WORK/s/docker-push")" >/dev/null || fail "docker push"
	docker rmi -f "${API#http://}/snip-docker/team/app:1.0" >/dev/null
	sh -euc "$(cat "$WORK/s/docker-pull")" >/dev/null || fail "docker pull"
	docker rmi -f app:1.0 "${API#http://}/snip-docker/team/app:1.0" >/dev/null
	unset DOCKER_CONFIG
}

want curl && {
	echo "== curl: upload, upload with a checksum, download"
	put upload snip-generic 'Upload a file'
	put upload-sum snip-generic 'Upload with a checksum'
	put download snip-generic 'Download a file'
	echo "a file" >"$WORK/p/file.tgz"
	echo "a release" >"$WORK/p/app-1.2.0.tgz"
	here upload
	here upload-sum
	rm "$WORK/p/file.tgz"
	here download
	[ "$(cat "$WORK/p/file.tgz")" = "a file" ] || fail "the downloaded file differs"
}

want nuget && {
	echo "== NuGet: add the source, push, restore"
	put nuget-add snip-nuget 'Add it as a package source'
	put nuget-push snip-nuget 'Push a package'
	client "$DOTNET" -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 -- '
cd /tmp && dotnet new classlib -n MyLib -o MyLib >/dev/null && cd MyLib
dotnet pack -c Release -p:Version=1.0.0 -o /tmp/out >/tmp/pack.log 2>&1 || { cat /tmp/pack.log; fail "dotnet pack"; }
snippet nuget-add
cd /tmp/out && snippet nuget-push
cd /tmp && dotnet new console -n App -o App >/dev/null && cd App
dotnet add package MyLib --version 1.0.0 >/tmp/add.log 2>&1 || { cat /tmp/add.log; fail "dotnet add package"; }
grep -q "\"MyLib/1.0.0\"" obj/project.assets.json || fail "MyLib 1.0.0 is not restored"
'
}

want cargo && {
	echo "== Cargo: config.toml, log in, publish, build a dependent"
	put cargo-config snip-cargo '~/.cargo/config.toml'
	put cargo-login snip-cargo 'Log in'
	put cargo-publish snip-cargo 'Publish'
	client "$RUST" -- '
mkdir -p "$CARGO_HOME" && cat /s/cargo-config >> "$CARGO_HOME/config.toml" # ~/.cargo outside this image
snippet cargo-login
cd /tmp && cargo new -q --vcs none --lib mylib && cd mylib
sed -i "s/^edition = .*/&\ndescription = \"A test crate\"\nlicense = \"Apache-2.0\"\npublish = [\"stashyard\"]/" Cargo.toml
snippet cargo-publish
cd /tmp && cargo new -q --vcs none app && cd app
echo "mylib = { version = \"0.1.0\", registry = \"stashyard\" }" >> Cargo.toml
echo "fn main() { print!(\"{}\", mylib::add(1, 2)); }" > src/main.rs
[ "$(cargo run -q)" = 3 ] || fail "the crate does not work"
'
}

want composer && {
	echo "== Composer: upload, composer.json, log in, require, audit"
	put composer-json snip-composer 'Use the repository in composer.json'
	put composer-login snip-composer 'Log in'
	put composer-require snip-composer 'Install a package'
	put composer-audit snip-composer 'Check installed packages'
	put composer-upload snip-composer 'Upload a package'
	python3 - "$WORK/p/my-package-1.0.0.zip" <<'EOF'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("composer.json", '{"name": "vendor/my-package", "version": "1.0.0", "license": "Apache-2.0",'
               ' "autoload": {"psr-4": {"Vendor\\\\MyPackage\\\\": "src/"}}}')
    z.writestr("src/Hello.php", "<?php\nnamespace Vendor\\MyPackage;\nclass Hello {}\n")
EOF
	here composer-upload
	client "$COMPOSER" -- '
snippet composer-login
mkdir -p /tmp/app && cd /tmp/app && cp /s/composer-json composer.json
snippet composer-require
[ -f vendor/vendor/my-package/src/Hello.php ] || fail "vendor/my-package is not installed"
snippet composer-audit
'
}

want conda && {
	echo "== conda: upload, the channel, install"
	put conda-channel snip-conda 'Use the channel'
	put conda-install snip-conda 'Install a package'
	# A .tar.bz2 package (the older format; conda builds .conda by default).
	put conda-upload snip-conda 'Upload a package' 's/my-package-1.0-0\.conda/my-package-1.0-0.tar.bz2/g'
	python3 - "$WORK/p/my-package-1.0-0.tar.bz2" <<'EOF'
import io, json, sys, tarfile
script = b"#!/bin/sh\necho hello from stashyard\n"
index = {"name": "my-package", "version": "1.0", "build": "0", "build_number": 0, "depends": [], "subdir": "noarch",
         "noarch": "generic", "arch": None, "platform": None, "license": "Apache-2.0", "timestamp": 1700000000000}
paths = {"paths": [{"_path": "bin/my-package", "path_type": "hardlink", "size_in_bytes": len(script)}], "paths_version": 1}
files = {"info/index.json": json.dumps(index).encode(), "info/files": b"bin/my-package\n",
         "info/paths.json": json.dumps(paths).encode(), "bin/my-package": script}
with tarfile.open(sys.argv[1], "w:bz2") as tf:
    for name, data in files.items():
        ti = tarfile.TarInfo(name)
        ti.size, ti.mode, ti.mtime = len(data), 0o755 if name.startswith("bin/") else 0o644, 1700000000
        tf.addfile(ti, io.BytesIO(data))
EOF
	here conda-upload
	client "$MINIFORGE" -e CONDA_ALWAYS_YES=true -- '
snippet conda-channel
snippet conda-install >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "conda install"; }
[ "$(my-package)" = "hello from stashyard" ] || fail "my-package did not run"
'
}

want apk && {
	echo "== apk: upload, trust the key, add the repository, install"
	put apk-key snip-apk 'Trust the repository'
	put apk-repo snip-apk 'Add the repository'
	put apk-install snip-apk 'Install a package'
	put apk-upload snip-apk 'Upload a package'
	client "$ALPINE" -- '
apk add -q curl abuild >/dev/null
abuild-keygen -a -n >/dev/null 2>&1
mkdir -p /tmp/build/my-package && cd /tmp/build/my-package
cat > APKBUILD <<EOF
pkgname=my-package
pkgver=1.0
pkgrel=0
pkgdesc="says hello from Stashyard"
url="https://example.org"
arch="noarch"
license="Apache-2.0"
options="!check"
source=""
package() {
	mkdir -p "\$pkgdir/usr/bin"
	printf "#!/bin/sh\necho hello from stashyard\n" > "\$pkgdir/usr/bin/my-package"
	chmod 755 "\$pkgdir/usr/bin/my-package"
}
EOF
abuild -F -q -d rootpkg >/tmp/abuild.log 2>&1 || { cat /tmp/abuild.log; fail "abuild"; }
cp /root/packages/build/*/my-package-1.0-r0.apk /tmp/
cd /tmp && snippet apk-upload
snippet apk-key
snippet apk-repo >/dev/null
snippet apk-install
[ "$(my-package)" = "hello from stashyard" ] || fail "my-package did not run"
'
}

want apt && {
	echo "== apt: upload, trust the key, add the repository, install"
	put apt-key snip-apt 'Trust the repository'
	put apt-repo snip-apt 'Add the repository'
	put apt-install snip-apt 'Install a package'
	put apt-upload snip-apt 'Upload a package'
	client "$DEBIAN" -- '
echo "APT::Get::Assume-Yes \"true\";" > /etc/apt/apt.conf.d/90yes
apt-get update -qq && apt-get install -qq --no-install-recommends curl ca-certificates >/dev/null
ARCH=$(dpkg --print-architecture)
mkdir -p /tmp/pkg/DEBIAN /tmp/pkg/usr/bin
printf "Package: my-package\nVersion: 1.0\nArchitecture: %s\nMaintainer: Owner <owner@example.com>\nDescription: says hello\n" "$ARCH" > /tmp/pkg/DEBIAN/control
printf "#!/bin/sh\necho hello from stashyard\n" > /tmp/pkg/usr/bin/my-package
chmod 755 /tmp/pkg/usr/bin/my-package
dpkg-deb --build --root-owner-group /tmp/pkg "/tmp/my-package_1.0_$ARCH.deb" >/dev/null
cd /tmp && sh -euc "$(sed "s/_amd64/_$ARCH/g" /s/apt-upload)" || fail "the snippet apt-upload"
snippet apt-key
snippet apt-repo >/tmp/update.log 2>&1 || { cat /tmp/update.log; fail "the snippet apt-repo"; }
grep -q "^W:" /tmp/update.log && { cat /tmp/update.log; fail "apt-get update warned"; }
snippet apt-install >/dev/null
[ "$(my-package)" = "hello from stashyard" ] || fail "my-package did not run"
'
}

want rpm && {
	echo "== RPM: upload, trust the key, add the repository, install"
	put rpm-key snip-rpm 'Trust the repository'
	putf rpm-repo snip-rpm 'Add the repository'
	put rpm-install snip-rpm 'Install a package'
	put rpm-upload snip-rpm 'Upload a package' 's/\.x86_64\./.noarch./g'
	client "$ROCKY" -- '
echo assumeyes=True >> /etc/dnf/dnf.conf
dnf -q install rpm-build >/dev/null
mkdir -p /root/rpmbuild/SPECS
cat > /root/rpmbuild/SPECS/my-package.spec <<EOF
Name: my-package
Version: 1.0
Release: 1
Summary: says hello from Stashyard
License: Apache-2.0
BuildArch: noarch
%description
Says hello from Stashyard.
%install
mkdir -p %{buildroot}/usr/bin
printf "#!/bin/sh\necho hello from stashyard\n" > %{buildroot}/usr/bin/my-package
chmod 755 %{buildroot}/usr/bin/my-package
%files
/usr/bin/my-package
EOF
rpmbuild -bb /root/rpmbuild/SPECS/my-package.spec >/tmp/build.log 2>&1 || { cat /tmp/build.log; fail "rpmbuild"; }
cd /root/rpmbuild/RPMS/noarch && snippet rpm-upload
snippet rpm-key
snippet rpm-repo >/dev/null
snippet rpm-install >/dev/null
[ "$(my-package)" = "hello from stashyard" ] || fail "my-package did not run"
'
}

want conan && {
	echo "== Conan: the remote, log in, upload, install"
	put conan-remote snip-conan 'Add the repository as a Conan remote'
	put conan-login snip-conan 'Log in'
	put conan-upload snip-conan 'Upload a recipe'
	put conan-install snip-conan 'Install a package' 's|zlib/1.3.1|hello/1.0|'
	client "$PYTHON" -- '
pip install -q --disable-pip-version-check --root-user-action=ignore "conan>=2,<3" >/tmp/pip.log 2>&1 || { cat /tmp/pip.log; fail "install conan"; }
conan profile detect --force >/dev/null 2>&1
snippet conan-remote
snippet conan-login
mkdir -p /tmp/hello/include && cd /tmp/hello
echo "#define HELLO \"hello from stashyard\"" > include/hello.h
cat > conanfile.py <<EOF
from conan import ConanFile
from conan.tools.files import copy

class Hello(ConanFile):
    name = "hello"
    version = "1.0"
    package_type = "header-library"
    exports_sources = "include/*"
    no_copy_source = True

    def package(self):
        copy(self, "*.h", self.source_folder, self.package_folder)

    def package_id(self):
        self.info.clear()
EOF
conan create . >/tmp/create.log 2>&1 || { cat /tmp/create.log; fail "conan create"; }
snippet conan-upload >/tmp/upload.log 2>&1 || { cat /tmp/upload.log; fail "conan upload"; }
conan remove "hello/*" -c >/dev/null
mkdir -p /tmp/app && cd /tmp/app
snippet conan-install >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "conan install"; }
conan list "hello/1.0:*" | grep -q "hello/1.0" || fail "hello/1.0 is not installed"
'
}

want huggingface && {
	echo "== Hugging Face: the endpoint, upload, download"
	put hf-env snip-huggingface 'Point huggingface_hub'
	put hf-download snip-huggingface 'Download a model'
	put hf-upload snip-huggingface 'Upload a folder'
	client "$PYTHON" -e HUB="$HUB" -e HF_HUB_DISABLE_TELEMETRY=1 -e HF_HUB_DISABLE_PROGRESS_BARS=1 -e HF_HOME=/tmp/hf -- '
pip install -q --root-user-action=ignore "$HUB" >/tmp/pip.log 2>&1 || { cat /tmp/pip.log; fail "pip install"; }
. /s/hf-env
mkdir -p /tmp/up/my-model /tmp/up/my-dataset && cd /tmp/up
echo "{\"model_type\":\"bert\"}" > my-model/config.json
echo "text,label" > my-dataset/data.csv
snippet hf-upload >/tmp/upload.log 2>&1 || { cat /tmp/upload.log; fail "hf upload"; }
# The same for a dataset, which the download snippet also fetches.
HF_HUB_DISABLE_XET=1 hf upload my-org/my-dataset ./my-dataset . --repo-type dataset >/tmp/upload.log 2>&1 || { cat /tmp/upload.log; fail "hf upload a dataset"; }
cd /tmp && snippet hf-download >/tmp/download.log 2>&1 || { cat /tmp/download.log; fail "hf download"; }
grep -q bert /tmp/hf/hub/models--my-org--my-model/snapshots/*/config.json || fail "the model was not downloaded"
grep -q label /tmp/hf/hub/datasets--my-org--my-dataset/snapshots/*/data.csv || fail "the dataset was not downloaded"
'
}

want ansible && {
	echo "== Ansible Galaxy: ansible.cfg, build, publish, install"
	putf ansible-cfg snip-ansible 'Point ansible-galaxy'
	put ansible-install snip-ansible 'Install a collection' 's/community\.general/my_ns.my_collection/'
	put ansible-publish snip-ansible 'Build and publish'
	client "$PYTHON" -e ANSIBLE="$ANSIBLE" -e ANSIBLE_CONFIG=/tmp/ansible.cfg -- '
pip install -q --root-user-action=ignore "$ANSIBLE" >/tmp/pip.log 2>&1 || { cat /tmp/pip.log; fail "pip install"; }
cp /s/ansible-cfg /tmp/ansible.cfg
cd /tmp && ansible-galaxy collection init my_ns.my_collection >/dev/null && cd my_ns/my_collection
snippet ansible-publish >/tmp/publish.log 2>&1 || { cat /tmp/publish.log; fail "build and publish"; }
cd /tmp && snippet ansible-install >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "install"; }
[ -f ~/.ansible/collections/ansible_collections/my_ns/my_collection/MANIFEST.json ] || fail "my_ns.my_collection is not installed"
'
}

want vagrant && {
	echo "== Vagrant: the server, publish, add"
	putf vagrant-env snip-vagrant 'Point vagrant'
	put vagrant-add snip-vagrant 'Add a box' 's|generic/alpine318|my-org/my-box|'
	put vagrant-publish snip-vagrant 'Publish a box'
	client "$DEBIAN" -e V="$VAGRANT_VERSION" -e SHA="$VAGRANT_SHA256" -e VAGRANT_CHECKPOINT_DISABLE=1 -- '
apt-get update -qq >/tmp/apt.log 2>&1 && apt-get install -y -qq curl ca-certificates >>/tmp/apt.log 2>&1 || { cat /tmp/apt.log; fail "apt-get"; }
curl -fsSL -o /tmp/vagrant.deb "https://releases.hashicorp.com/vagrant/$V/vagrant_$V-1_amd64.deb"
echo "$SHA  /tmp/vagrant.deb" | sha256sum -c - >/dev/null || fail "the vagrant package checksum differs"
apt-get install -y -qq /tmp/vagrant.deb >>/tmp/apt.log 2>&1 || { cat /tmp/apt.log; fail "install vagrant"; }
unset HCP_CLIENT_ID HCP_CLIENT_SECRET
. /s/vagrant-env
mkdir -p /tmp/box && cd /tmp/box
echo "{\"provider\":\"virtualbox\"}" > metadata.json
tar -czf ../my-box.box metadata.json && cd /tmp
snippet vagrant-publish >/tmp/publish.log 2>&1 || { cat /tmp/publish.log; fail "publish"; }
snippet vagrant-add >/tmp/add.log 2>&1 || { cat /tmp/add.log; fail "box add"; }
vagrant box list | grep -q "^my-org/my-box *(virtualbox, 1.0.0" || { vagrant box list; fail "my-org/my-box 1.0.0 was not added"; }
'
}

want gitlfs && {
	echo "== Git LFS: .lfsconfig, credentials, track, push, lock"
	put lfs-config snip-gitlfs 'Point a Git repository'
	put lfs-cred snip-gitlfs 'Give git lfs your API key'
	put lfs-use snip-gitlfs 'Track, push and lock'
	client "$GIT" -- '
apk add -q git git-lfs curl >/dev/null
git config --global user.name tester
git config --global user.email owner@example.com
git config --global init.defaultBranch main
git config --global push.autoSetupRemote true
git lfs install >/dev/null
git init -q --bare /tmp/origin.git
git init -q /tmp/work && cd /tmp/work && git remote add origin /tmp/origin.git
snippet lfs-config
snippet lfs-cred
head -c 100000 /dev/urandom > model.bin
# The track, push and lock lines, with the commit a push needs between them.
sed -n 1p /s/lfs-use | sh -eu >/dev/null
git add .gitattributes model.bin && git commit -qm "a model"
sed -n 2p /s/lfs-use | sh -eu >/tmp/push.log 2>&1 || { cat /tmp/push.log; fail "git push"; }
sed -n 3p /s/lfs-use | sh -eu >/tmp/lock.log 2>&1 || { cat /tmp/lock.log; fail "git lfs lock"; }
git lfs locks | grep -q "^model.bin" || fail "model.bin is not locked"
GIT_LFS_SKIP_SMUDGE=1 git clone -q /tmp/origin.git /tmp/clone && cd /tmp/clone
git lfs pull >/tmp/pull.log 2>&1 || { cat /tmp/pull.log; fail "git lfs pull"; }
cmp model.bin /tmp/work/model.bin || fail "model.bin differs"
'
}

want cran && {
	echo "== CRAN: upload, ~/.Rprofile, install.packages"
	putf cran-profile snip-cran 'Use the repository'
	put cran-install snip-cran 'Install a package'
	put cran-upload snip-cran 'Upload a source package'
	client "$R" -- '
mkdir -p /tmp/mypackage/R && cd /tmp/mypackage
printf "%s\n" "Package: mypackage" "Type: Package" "Title: A Package for the Snippet Tests" "Version: 1.0.0" \
	"Author: Example Author" "Maintainer: Example Author <owner@example.com>" \
	"Description: Published to Stashyard by the snippet tests." "License: Apache License 2.0" "Encoding: UTF-8" > DESCRIPTION
echo "export(hello)" > NAMESPACE
echo "hello <- function() \"hello from stashyard\"" > R/hello.R
cd /tmp && R CMD build --no-manual --no-build-vignettes mypackage >/tmp/build.log 2>&1 || { cat /tmp/build.log; fail "R CMD build"; }
cp mypackage_1.0.0.tar.gz /p/ && chown "$(stat -c %u:%g /p)" /p/mypackage_1.0.0.tar.gz
'
	here cran-upload
	client "$R" -- '
cp /s/cran-profile ~/.Rprofile
Rscript -e "$(cat /s/cran-install)" >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "install.packages"; }
[ "$(Rscript -e "cat(mypackage::hello())")" = "hello from stashyard" ] || fail "mypackage does not work"
'
}

want pub && {
	echo "== Pub: the token, publish, resolve"
	put pub-token snip-pub 'Add an API key'
	put pub-get snip-pub 'Resolve every hosted package'
	put pub-publish snip-pub 'Publish a package'
	client "$DART" -e PUB_CACHE=/tmp/pub-cache -- '
snippet pub-token >/dev/null
mkdir -p /tmp/snippet_hello/lib && cd /tmp/snippet_hello
printf "%s\n" "name: snippet_hello" "version: 1.0.0" "description: A package published by the Stashyard snippet tests." \
	"repository: https://registry.example.org/snippet_hello" "environment:" "  sdk: ^3.0.0" > pubspec.yaml
sed -n 1p /s/pub-publish >> pubspec.yaml # publish_to
echo "const hello = \"hello from stashyard\";" > lib/snippet_hello.dart
echo "# snippet_hello" > README.md && echo "## 1.0.0" > CHANGELOG.md && echo "Apache-2.0" > LICENSE
# dart pub publish asks to confirm.
echo y | sh -euc "$(tail -n 1 /s/pub-publish)" >/tmp/publish.log 2>&1 || { cat /tmp/publish.log; fail "dart pub publish"; }
mkdir -p /tmp/app/bin && cd /tmp/app
printf "%s\n" "name: app" "publish_to: none" "environment:" "  sdk: ^3.0.0" "dependencies:" "  snippet_hello: 1.0.0" > pubspec.yaml
echo "import \"package:snippet_hello/snippet_hello.dart\"; void main() => print(hello);" > bin/app.dart
snippet pub-get >/tmp/get.log 2>&1 || { cat /tmp/get.log; fail "dart pub get"; }
[ "$(dart run bin/app.dart)" = "hello from stashyard" ] || fail "the app does not work"
'
}

want hex && {
	echo "== Hex: the key, the repository, publish, mix deps.get, rebar3"
	put hex-key snip-hex 'Fetch the repository'
	put hex-add snip-hex 'Add the repository to mix'
	put hex-dep snip-hex 'Depend on a package' 's/my_package/snippet_hello/; s/~> 1.0/1.0.0/'
	putf hex-rebar snip-hex 'Add the repository to rebar3'
	putf hex-publish snip-hex 'Publish a package with mix'
	# mix installs Hex itself from builds.hex.pm.
	client "$ELIXIR" -e MIX_HOME=/tmp/mix -e HEX_HOME=/tmp/hex -- '
mix local.hex --force >/dev/null
cd /tmp && snippet hex-key && snippet hex-add >/dev/null
# project <dir> <name> <deps>: a mix project.
project() {
	mkdir -p "$1/lib" && cd "$1"
	printf "%s\n" "defmodule :$2_mix_project do" "  use Mix.Project" \
		"  def project, do: [app: :$2, version: \"1.0.0\", deps: [$3]," \
		"    description: \"A package published by the Stashyard snippet tests.\"," \
		"    package: [licenses: [\"Apache-2.0\"], links: %{}]]" "end" > mix.exs
	echo "defmodule SnippetHello do def hello, do: \"hello from stashyard\" end" > "lib/$2.ex"
}
project /tmp/snippet_hello snippet_hello ""
snippet hex-publish >/tmp/publish.log 2>&1 || { cat /tmp/publish.log; fail "mix hex.publish"; }
project /tmp/app app "$(cat /s/hex-dep)"
mix deps.get >/tmp/get.log 2>&1 || { cat /tmp/get.log; fail "mix deps.get"; }
[ "$(mix run -e "IO.puts SnippetHello.hello()" 2>/dev/null | tail -1)" = "hello from stashyard" ] || fail "the app does not work"
mkdir -p ~/.config/rebar3 /tmp/rebar/src && cd /tmp/rebar
key=$(sed "s/\$/\\\\n/" /tmp/snip-hex.pem | tr -d "\n")
sed "s|-----BEGIN PUBLIC KEY-----\\\\n...\\\\n-----END PUBLIC KEY-----\\\\n|$key|" /s/hex-rebar > ~/.config/rebar3/rebar.config
grep -q "MII" ~/.config/rebar3/rebar.config || fail "the key is not in the rebar3 config"
echo "{deps, [{snippet_hello, \"1.0.0\"}]}." > rebar.config
echo "{application, rapp, [{vsn, \"0.1.0\"}, {applications, [kernel, stdlib]}]}." > src/rapp.app.src
rebar3 get-deps >/tmp/rebar.log 2>&1 || { cat /tmp/rebar.log; fail "rebar3 get-deps"; }
[ -f _build/default/lib/snippet_hello/mix.exs ] || fail "rebar3 did not fetch snippet_hello"
'
}

want puppet && {
	echo "== Puppet: publish, puppet module install, r10k"
	putf pup-publish snip-puppet 'Build and publish a module' '/^pdk build$/d; s|pkg/my_org-my_module-1.0.0.tar.gz|snippets-hello-1.0.0.tar.gz|'
	putf pup-config snip-puppet 'Point puppet module install'
	put pup-install snip-puppet 'Install a module' 's/puppetlabs-stdlib/snippets-hello/'
	putf pup-r10k snip-puppet 'Point r10k' "s/'puppetlabs-stdlib', '9.6.0'/'snippets-hello', '1.0.0'/"
	# The gems come from rubygems.org; a module as pdk build makes it.
	client "$RUBY" -e PUPPET="$PUPPET" -e R10K="$R10K" -- '
mkdir -p /tmp/snippets-hello-1.0.0/manifests && cd /tmp
printf "%s\n" "{\"name\":\"snippets-hello\",\"version\":\"1.0.0\",\"author\":\"snippets\",\"summary\":\"A module for the snippet tests\"," \
	"\"license\":\"Apache-2.0\",\"source\":\"https://git.example.org/hello\",\"dependencies\":[]}" > snippets-hello-1.0.0/metadata.json
echo "class hello { notify { \"hello from stashyard\": } }" > snippets-hello-1.0.0/manifests/init.pp
tar -czf /p/snippets-hello-1.0.0.tar.gz snippets-hello-1.0.0 && chown "$(stat -c %u:%g /p)" /p/snippets-hello-1.0.0.tar.gz
'
	here pup-publish
	api GET /puppet/snip-puppet/v3/releases/snippets-hello-1.0.0 >/dev/null || fail "the module was not published"
	client "$RUBY" -e PUPPET="$PUPPET" -e R10K="$R10K" -- '
gem install -N "puppet:$PUPPET" "r10k:$R10K" >/tmp/gem.log 2>&1 || { cat /tmp/gem.log; fail "gem install"; }
mkdir -p /etc/puppetlabs/puppet # made by the puppet-agent package; the gem leaves it to the user
snippet pup-config
cd /tmp && snippet pup-install >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "puppet module install"; }
puppet apply -e "include hello" 2>&1 | grep -q "hello from stashyard" || fail "the module does not apply"
mkdir -p /tmp/r10k && cd /tmp/r10k
sed -n "/^# r10k.yaml/,/^# Puppetfile/p" /s/pup-r10k | grep -v "^#" > r10k.yaml
sed -n "/^# Puppetfile/,\$p" /s/pup-r10k > Puppetfile
r10k puppetfile install --config r10k.yaml --moduledir /tmp/r10k/modules >/tmp/r10k.log 2>&1 || { cat /tmp/r10k.log; fail "r10k"; }
[ -f /tmp/r10k/modules/hello/metadata.json ] || fail "r10k did not install snippets-hello"
'
}

want chef && {
	echo "== Chef: share, Berkshelf, knife"
	putf chef-share snip-chef 'Share a cookbook' 's/my_cookbook/snippets_hello/g'
	put chef-berksfile snip-chef 'Point Berkshelf' 's/"apt"/"snippets_hello"/'
	putf chef-install snip-chef 'Install the Berksfile'
	putf chef-knife snip-chef 'Search and show' "s/ apt -m/ snippets_hello -m/; s/<user>/$USER/"
	# A cookbook as a chef generate makes it: metadata.rb names it.
	mkdir -p "$WORK/p/snippets_hello/recipes"
	printf '%s\n' "name 'snippets_hello'" "version '1.0.0'" "license 'Apache-2.0'" "description 'A cookbook for the snippet tests'" \
		>"$WORK/p/snippets_hello/metadata.rb"
	echo "log 'hello from stashyard'" >"$WORK/p/snippets_hello/recipes/default.rb"
	here chef-share
	api GET /chef/snip-chef/api/v1/cookbooks/snippets_hello >/dev/null || fail "the cookbook was not shared"
	client "$RUBY" -e BERKSHELF="$BERKSHELF" -e KNIFE="$KNIFE" -e CHEF_LICENSE=accept-no-persist -- '
gem install -N "berkshelf:$BERKSHELF" "knife:$KNIFE" >/tmp/gem.log 2>&1 || { cat /tmp/gem.log; fail "gem install"; }
mkdir -p /tmp/berks && cd /tmp/berks && cp /s/chef-berksfile Berksfile
snippet chef-install >/tmp/berks.log 2>&1 || { cat /tmp/berks.log; fail "berks install"; }
grep -q "snippets_hello (1.0.0)" Berksfile.lock || { cat /tmp/berks.log Berksfile.lock; fail "berks did not install snippets_hello"; }
snippet chef-knife >/tmp/knife.log 2>&1 || { cat /tmp/knife.log; fail "knife supermarket"; }
grep -q "versions/1.0.0" /tmp/knife.log || { cat /tmp/knife.log; fail "knife supermarket show did not show snippets_hello"; }
'
}

want bazel && {
	echo "== Bazel: publish, .bazelrc, ~/.netrc, bazel build"
	putf bazel-publish snip-bazel 'Publish a module' '/^git archive/d; s/my_module/snippets_hello/g'
	put bazel-rc snip-bazel 'Point Bazel'
	putf bazel-netrc snip-bazel 'Store your credentials' "s/<user>/$USER/"
	put bazel-dep snip-bazel 'Depend on a module' 's/rules_foo/snippets_hello/'
	# A module's source archive, as git archive --prefix makes it.
	mkdir -p "$WORK/p/snippets_hello-1.0.0"
	printf '%s\n' 'module(name = "snippets_hello", version = "1.0.0")' >"$WORK/p/snippets_hello-1.0.0/MODULE.bazel"
	printf '%s\n' 'genrule(name = "hello", outs = ["hello.txt"], cmd = "echo hello from stashyard > $@", visibility = ["//visibility:public"])' \
		>"$WORK/p/snippets_hello-1.0.0/BUILD.bazel"
	tar -C "$WORK/p" -czf "$WORK/p/snippets_hello-1.0.0.tar.gz" snippets_hello-1.0.0
	here bazel-publish
	api GET /bazel/snip-bazel/modules/snippets_hello/1.0.0/source.json >/dev/null || fail "the module was not published"
	client "$BAZEL" -u 0 -- '
cp /s/bazel-netrc "$HOME/.netrc" && chmod 600 "$HOME/.netrc"
mkdir -p /tmp/w && cd /tmp/w
cp /s/bazel-rc .bazelrc
printf "module(name = \"consumer\")\n%s\n" "$(cat /s/bazel-dep)" > MODULE.bazel
printf "genrule(name = \"out\", srcs = [\"@snippets_hello//:hello\"], outs = [\"out.txt\"], cmd = \"cat \$< > \$@\")\n" > BUILD.bazel
bazel build //:out >/tmp/bazel.log 2>&1 || { cat /tmp/bazel.log; fail "bazel build"; }
grep -q "hello from stashyard" bazel-bin/out.txt || fail "bazel did not build snippets_hello"
'
}

want cocoapods && {
	echo "== CocoaPods: upload, ~/.netrc, the Podfile, pod install"
	put pods-netrc snip-cocoapods 'Store your credentials'
	put podfile snip-cocoapods 'Use the repository as the Podfile' "s/pod 'Alamofire', '~> 5.9'/pod 'MyPod', '1.0.0'/"
	put pods-upload snip-cocoapods 'Upload a pod'
	mkdir -p "$WORK/MyPod/Sources"
	echo 'public let hello = "hello from stashyard"' >"$WORK/MyPod/Sources/Hello.swift"
	cat >"$WORK/MyPod/MyPod.podspec.json" <<'EOF'
{
  "name": "MyPod",
  "version": "1.0.0",
  "summary": "A pod for the Stashyard snippet tests.",
  "homepage": "https://registry.example.org/my-pod",
  "license": "Apache-2.0",
  "authors": {"Example": "owner@example.com"},
  "platforms": {"ios": "13.0"},
  "swift_versions": "5.0",
  "source": {"http": "https://registry.example.org/MyPod.tar.gz"},
  "source_files": "Sources/*.swift"
}
EOF
	tar -C "$WORK/MyPod" -czf "$WORK/p/MyPod-1.0.0.tar.gz" MyPod.podspec.json Sources
	here pods-upload
	client "$RUBY" -- '
(apt-get update -qq && apt-get install -y -qq rsync) >/tmp/apt.log 2>&1 || { cat /tmp/apt.log; fail "install rsync"; }
gem install --no-document cocoapods >/tmp/gem.log 2>&1 || { cat /tmp/gem.log; fail "install cocoapods"; }
snippet pods-netrc
mkdir -p /tmp/app && cd /tmp/app
ruby -e "require \"xcodeproj\"; p = Xcodeproj::Project.new(\"App.xcodeproj\"); p.new_target(:application, \"App\", :ios, \"13.0\"); p.save"
# The snippet, after what this test needs on Linux: a platform and no Xcode project integration.
{ printf "%s\n" "platform :ios, \"13.0\"" "install! \"cocoapods\", integrate_targets: false"; cat /s/podfile; } > Podfile
pod install --allow-root >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "pod install"; }
grep -q "hello from stashyard" Pods/MyPod/Sources/Hello.swift || fail "MyPod is not installed"
'
}

want swift && {
	echo "== SwiftPM: log in, publish, resolve"
	put swift-login snip-swift 'Log in'
	put swift-set snip-swift 'Use the repository as the registry'
	put swift-publish snip-swift 'Publish a release'
	client "$SWIFT" $TLSOPTS -v "$WORK/certs/cert.pem:/certs/cert.pem:ro" -e TOKEN="$TOKEN" -e REGISTRY="$TLS/swift/snip-swift" -- '
cp /certs/cert.pem /usr/local/share/ca-certificates/stashyard-test.crt && update-ca-certificates >/dev/null 2>&1
# swift package archive-source (run by publish) needs zip; curl checks a publish the CLI aborted after.
(apt-get update -qq && apt-get install -y -qq zip unzip curl) >/tmp/apt.log 2>&1 || { cat /tmp/apt.log; fail "install zip"; }
# Foundation on Linux can abort (a _MultiHandle retain count) as the CLI exits, after its work is done: login
# counts if ~/.netrc has the key (whatever its exit status), and publish if the registry has the release.
sh -euc "$(cat /s/swift-login)" >/tmp/login.log 2>&1 || true
grep -qs "$API_KEY" ~/.netrc || { cat /tmp/login.log; fail "login: the key is not in ~/.netrc"; }
mkdir -p /tmp/LinkedList/Sources/LinkedList && cd /tmp/LinkedList
cat > Package.swift <<EOF
// swift-tools-version:5.9
import PackageDescription
let package = Package(name: "LinkedList", products: [.library(name: "LinkedList", targets: ["LinkedList"])],
                      targets: [.target(name: "LinkedList")])
EOF
echo "public let hello = \"hello from stashyard\"" > Sources/LinkedList/LinkedList.swift
echo "{\"description\":\"A test package\"}" > package-metadata.json
for attempt in 1 2 3; do
	rc=0
	sh -euc "$(cat /s/swift-publish)" >/tmp/publish.log 2>&1 || rc=$?
	[ "$rc" = 0 ] && break
	curl -sf -o /dev/null -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.swift.registry.v1+json" \
		"$REGISTRY/mona/linkedlist/1.0.0" && break
	cat /tmp/publish.log
	{ [ "$rc" -ge 128 ] || grep -q "non-zero retain count" /tmp/publish.log; } && [ "$attempt" -lt 3 ] || fail "publish"
done
mkdir -p /tmp/app/Sources/App && cd /tmp/app
dep=$(tail -n 1 /s/swift-set | sed "s/apple.swift-collections/mona.LinkedList/; s/1.1.0/1.0.0/")
cat > Package.swift <<EOF
// swift-tools-version:5.9
import PackageDescription
let package = Package(name: "App", dependencies: [$dep],
    targets: [.executableTarget(name: "App", dependencies: [.product(name: "LinkedList", package: "mona.LinkedList")])])
EOF
echo "import LinkedList; print(hello)" > Sources/App/main.swift
sed -n 1p /s/swift-set | sh -eu # in the package directory: it sets the registry of the package
out=$(swift run App 2>/tmp/run.log) || { cat /tmp/run.log; fail "swift run"; }
[ "$out" = "hello from stashyard" ] || fail "the app printed: $out"
'
}

want terraform && {
	echo "== Terraform: credentials, upload, a module and a provider through the mirror"
	putf tf-cred snip-terraform 'Log in for registry'
	putf tf-netrc snip-terraform 'Module archives'
	put tf-module snip-terraform 'Use a module'
	put tf-mirror snip-terraform 'Install every provider'
	put tf-upload-module snip-terraform 'Upload a module'
	put tf-upload-provider snip-terraform 'Upload a provider'
	case $(uname -m) in aarch64 | arm64) ARCH=arm64 ;; *) ARCH=amd64 ;; esac
	client "$TERRAFORM" $TLSOPTS -v "$WORK/certs/cert.pem:/certs/cert.pem:ro" -e ARCH="$ARCH" -e SSL_CERT_FILE=/certs/cert.pem \
		-e TF_IN_AUTOMATION=1 -e HOST="$TLS_HOST" -- '
apk add -q --no-cache curl >/dev/null
export CURL_CA_BUNDLE=/certs/cert.pem
mkdir -p /tmp/up/module && cd /tmp/up
printf "output \"greeting\" {\n  value = \"hello from stashyard\"\n}\n" > module/main.tf
tar -C module -czf app.tar.gz main.tf
snippet tf-upload-module
apk add -q --no-cache zip >/dev/null
mkdir provider && printf "#!/bin/sh\nexit 1\n" > provider/terraform-provider-widget_v1.0.0
(cd provider && zip -q "../terraform-provider-widget_1.0.0_linux_$ARCH.zip" terraform-provider-widget_v1.0.0)
sh -euc "$(sed "s/_linux_amd64/_linux_$ARCH/g" /s/tf-upload-provider)" || fail "the snippet tf-upload-provider"
{ cat /s/tf-cred; echo; cat /s/tf-mirror; } > ~/.terraformrc
cp /s/tf-netrc ~/.netrc && chmod 600 ~/.netrc
mkdir -p /tmp/project && cd /tmp/project
{ cat /s/tf-module; printf "%s\n" "" "terraform {" "  required_providers {" "    widget = {" \
	"      source  = \"$HOST/example-org/widget\"" "      version = \"1.0.0\"" "    }" "  }" "}"; } > main.tf
terraform init -input=false >/tmp/init.log 2>&1 || { cat /tmp/init.log; fail "terraform init"; }
grep -q "hello from stashyard" .terraform/modules/app/main.tf || fail "the module was not installed"
grep -q "$HOST/example-org/widget" .terraform.lock.hcl || fail "the provider is not in the lock file"
'
}

echo "snippet tests passed"
