#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Terraform tests against the compose stack (make compose-up). Terraform reaches module registries and
# provider mirrors only over https, so an nginx container terminates TLS for registry.example.org:8443 with a
# throwaway self-signed certificate that the Terraform container trusts. Covered: a module uploaded through a
# virtual repository and a module of registry.terraform.io (whose archive the remote turns into a GitHub tarball),
# both installed by terraform init through the module registry protocol; hashicorp/random through the virtual
# repository's provider network mirror (fetched from releases.hashicorp.com and checked against its SHA-256) and
# used by terraform apply; an uploaded provider installed through the mirror and recorded in the lock file; the
# remote alone; and deletes.
#
# The upstream is registry.terraform.io with STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh). By default
# it is the compose stack's fake upstream (test/fakeupstream, the "test" profile; a Stashyard repository cannot stand
# in, as a remote reads the registry's service discovery at its root), seeded with the module registry protocol's
# answers for invicton-labs/deepmerge/null 0.2.0, an archive over http. A provider through a remote
# (hashicorp/random) is tested only live, by the nightly clients-live job: a remote serves the providers of its
# upstream's host alone, and Terraform cannot name a provider on a host with a port (as the fake's is). Hermetic
# runs still cover modules through the remote and an uploaded provider through the mirror. STASHYARD_FAKEUPSTREAM
# is the fake's URL from here, STASHYARD_FAKEUPSTREAM_INTERNAL from the nodes.
#
#   test/clients/terraform.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
# Terraform before 1.17 sends no credentials when it downloads a provider archive from a network mirror.
TERRAFORM=hashicorp/terraform:1.17@sha256:6d6999dfef9c3b8c2e2b34bd13cd8c5f856b17565933d505c62add4893891a0f
NGINX=nginx:1-alpine@sha256:15306c4d74667b1bc983f3683fd35331b2eceb1325c860df6905b568b3a0ebbb
HOST=registry.example.org
PORT=8443
PROXY=stashyard-terraform-tls
WORK=$(mktemp -d)
trap 'docker rm -f "$PROXY" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) fail "create repository: HTTP $code" ;; esac
}
. "$(dirname "$0")/upstream.sh"
FAKE=${STASHYARD_FAKEUPSTREAM:-http://127.0.0.1:8090}
FAKE_INTERNAL=${STASHYARD_FAKEUPSTREAM_INTERNAL:-http://fakeupstream:8080}
# hashicorp/random, in required_providers (live).
RANDOM_REQUIRED=
if live; then
	REGISTRY=https://registry.terraform.io
	RANDOM_REQUIRED='random = {
      source  = "hashicorp/random"
      version = "3.6.3"
    }'
else
	REGISTRY=$FAKE_INTERNAL/files/tf
	echo "== seed the fake upstream registry"
	seed() {
		code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT --data-binary @"$2" "$FAKE/_seed/tf/$1")
		[ "$code" = 204 ] || fail "seed $1: HTTP $code"
	}
	mkdir "$WORK/seed"
	echo '{"modules.v1":"/files/tf/v1/modules/"}' > "$WORK/seed/discovery.json"
	echo '{"modules":[{"versions":[{"version":"0.2.0"}]}]}' > "$WORK/seed/versions.json"
	: > "$WORK/seed/empty"
	mkdir "$WORK/seed/module"
	cat > "$WORK/seed/module/main.tf" <<'EOF'
variable "maps" {
  type = any
}
output "merged" {
  value = merge(var.maps...)
}
EOF
	tar -C "$WORK/seed/module" -czf "$WORK/seed/module.tar.gz" main.tf
	seed .well-known/terraform.json "$WORK/seed/discovery.json"
	seed v1/modules/invicton-labs/deepmerge/null/versions "$WORK/seed/versions.json"
	seed "v1/modules/invicton-labs/deepmerge/null/0.2.0/download?status=204&header=X-Terraform-Get:/files/tf/archives/deepmerge-0.2.0.tar.gz" "$WORK/seed/empty"
	seed archives/deepmerge-0.2.0.tar.gz "$WORK/seed/module.tar.gz"
fi
repo '{"name":"tf-local","format":"terraform","kind":"local"}'
repo "{\"name\":\"tf-remote\",\"format\":\"terraform\",\"kind\":\"remote\",\"remote\":{\"url\":\"$REGISTRY\"}}"
repo '{"name":"tf","format":"terraform","kind":"virtual","virtual":{"members":["tf-local","tf-remote"],"defaultDeploy":"tf-local"}}'

echo "== a TLS proxy for $HOST:$PORT"
BACKEND=$(echo "$API" | sed "s|^[a-z]*://||; s|/.*||")
mkdir "$WORK/certs"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST" \
	-keyout "$WORK/certs/key.pem" -out "$WORK/certs/cert.pem" 2>/dev/null
chmod 644 "$WORK/certs/key.pem" # read by nginx in its container; the key is throwaway
cat > "$WORK/nginx.conf" <<EOF
events {}
http {
	client_max_body_size 0;
	server {
		listen $PORT ssl;
		server_name $HOST;
		ssl_certificate /certs/cert.pem;
		ssl_certificate_key /certs/key.pem;
		location / {
			proxy_pass http://$BACKEND;
			proxy_set_header Host \$http_host;
			proxy_buffering off;
			proxy_read_timeout 300s;
		}
	}
}
EOF
docker run -d --name "$PROXY" --network host -v "$WORK/certs:/certs:ro" -v "$WORK/nginx.conf:/etc/nginx/nginx.conf:ro" "$NGINX" >/dev/null
for _ in $(seq 30); do
	curl -sk -o /dev/null --resolve "$HOST:$PORT:127.0.0.1" "https://$HOST:$PORT/.well-known/terraform.json" && break
	sleep 1
done
curl -fsS --cacert "$WORK/certs/cert.pem" --resolve "$HOST:$PORT:127.0.0.1" "https://$HOST:$PORT/.well-known/terraform.json" | grep -q modules.v1 ||
	fail "service discovery through the proxy"

echo "== upload a module and a provider"
VERSION=1.0.$(date +%s)
mkdir -p "$WORK/module"
cat > "$WORK/module/main.tf" <<'EOF'
variable "name" {
  type = string
}
output "greeting" {
  value = "hello ${var.name} from stashyard"
}
EOF
tar -C "$WORK/module" -czf "$WORK/module.tar.gz" main.tf
code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$WORK/module.tar.gz" \
	"$API/terraform/tf/modules/example-org/hello/null/$VERSION.tar.gz")
[ "$code" = 201 ] || fail "upload the module: HTTP $code"
case $(uname -m) in aarch64 | arm64) ARCH=arm64 ;; *) ARCH=amd64 ;; esac
PROVIDER=terraform-provider-hello_${VERSION}_linux_$ARCH.zip
python3 - "$WORK/$PROVIDER" "$VERSION" <<'EOF'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("terraform-provider-hello_v" + sys.argv[2], "#!/bin/sh\nexit 1\n")
EOF
code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" --data-binary @"$WORK/$PROVIDER" \
	"$API/terraform/tf/providers/$HOST/example-org/hello/$PROVIDER")
[ "$code" = 201 ] || fail "upload the provider: HTTP $code"

# Terraform in a container: the proxy's certificate, credentials for the host (registry and mirror requests send
# the token; module archives are fetched with .netrc) and every provider from the virtual repository's mirror.
SETUP='
fail() { echo "FAIL: $*" >&2; exit 1; }
cat > /tmp/terraformrc <<EOF
credentials "$HOST:$PORT" {
  token = "$TOKEN"
}
provider_installation {
  network_mirror {
    url = "https://$HOST:$PORT/terraform/$MIRROR/providers/"
  }
}
EOF
printf "machine %s login admin password %s\nmachine %s login admin password %s\n" "$HOST" "$TOKEN" "$HOST:$PORT" "$TOKEN" > ~/.netrc
chmod 600 ~/.netrc
export TF_CLI_CONFIG_FILE=/tmp/terraformrc TF_IN_AUTOMATION=1 SSL_CERT_FILE=/certs/cert.pem
mkdir -p /tmp/project && cd /tmp/project
'
tf() {
	docker run --rm --network host --add-host "$HOST:127.0.0.1" -v "$WORK/certs/cert.pem:/certs/cert.pem:ro" \
		-e HOST="$HOST" -e PORT="$PORT" -e TOKEN="$TOKEN" -e VERSION="$VERSION" -e MIRROR="$1" \
		-e RANDOM_REQUIRED="$RANDOM_REQUIRED" \
		--entrypoint sh "$TERRAFORM" -eu -c "$SETUP$2"
}

echo "== terraform init and apply through the virtual repository"
tf tf '
RANDOM_USED=
if [ -n "$RANDOM_REQUIRED" ]; then
	RANDOM_USED="resource \"random_pet\" \"p\" {}
output \"pet\" {
  value = random_pet.p.id
}"
fi
cat > main.tf <<EOF
terraform {
  required_providers {
    $RANDOM_REQUIRED
  }
}
module "hello" {
  source  = "$HOST:$PORT/tf__example-org/hello/null"
  version = "$VERSION"
  name    = "terraform"
}
module "merge" {
  source  = "$HOST:$PORT/tf__invicton-labs/deepmerge/null"
  version = "0.2.0"
  maps    = [{ a = "1" }, { b = "2" }]
}
$RANDOM_USED
output "greeting" {
  value = module.hello.greeting
}
output "merged" {
  value = jsonencode(module.merge.merged)
}
EOF
terraform init -no-color -input=false >/tmp/init.log 2>&1 || { cat /tmp/init.log; fail "terraform init"; }
[ -z "$RANDOM_USED" ] || grep -q "registry.terraform.io/hashicorp/random" .terraform.lock.hcl || fail "random is not in the lock file"
terraform apply -no-color -input=false -auto-approve >/tmp/apply.log 2>&1 || { cat /tmp/apply.log; fail "terraform apply"; }
[ "$(terraform output -raw greeting)" = "hello terraform from stashyard" ] || fail "the uploaded module did not run"
[ "$(terraform output -raw merged)" = "{\"a\":\"1\",\"b\":\"2\"}" ] || fail "the registry module did not run: $(terraform output -raw merged)"
[ -z "$RANDOM_USED" ] || [ -n "$(terraform output -raw pet)" ] || fail "random_pet has no id"
'

echo "== an uploaded provider through the mirror"
tf tf '
cat > main.tf <<EOF
terraform {
  required_providers {
    hello = {
      source  = "$HOST/example-org/hello"
      version = "$VERSION"
    }
  }
}
EOF
terraform init -no-color -input=false >/tmp/init.log 2>&1 || { cat /tmp/init.log; fail "terraform init"; }
grep -q "\"$HOST/example-org/hello\"" .terraform.lock.hcl || fail "the uploaded provider is not in the lock file"
ls .terraform/providers/$HOST/example-org/hello/$VERSION/*/terraform-provider-hello_v$VERSION >/dev/null || fail "the provider is not installed"
'

echo "== Terraform through the remote alone"
tf tf-remote '
cat > main.tf <<EOF
terraform {
  required_providers {
    $RANDOM_REQUIRED
  }
}
module "merge" {
  source  = "$HOST:$PORT/tf-remote__invicton-labs/deepmerge/null"
  version = "0.2.0"
  maps    = [{ a = "1" }]
}
EOF
terraform init -no-color -input=false >/tmp/init.log 2>&1 || { cat /tmp/init.log; fail "terraform init"; }
'

echo "== delete"
for p in "modules/example-org/hello/null/$VERSION.tar.gz" "providers/$HOST/example-org/hello/$PROVIDER"; do
	code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOKEN" "$API/terraform/tf/$p")
	[ "$code" = 204 ] || fail "delete $p: HTTP $code"
done
curl -s -H "Authorization: Bearer $TOKEN" "$API/terraform/v1/modules/tf-local__example-org/hello/null/versions" | grep -q "\"$VERSION\"" &&
	fail "the deleted module is still listed"
curl -s -H "Authorization: Bearer $TOKEN" "$API/terraform/tf/providers/$HOST/example-org/hello/index.json" | grep -q "\"$VERSION\"" &&
	fail "the deleted provider is still listed"
echo OK
