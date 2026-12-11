#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client NuGet tests against the compose stack (make compose-up): dotnet pack and dotnet nuget push through
# the virtual repository (a changed re-push refused, the same package again accepted), dotnet restore of an app
# using the pushed package, with a dependency from nuget.org through the remote, dotnet package search, and
# dotnet nuget delete.
#
#   test/clients/nuget.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
DOTNET=mcr.microsoft.com/dotnet/sdk:9.0

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
repo '{"name":"nuget-local","format":"nuget","kind":"local"}'
repo '{"name":"nuget-remote","format":"nuget","kind":"remote","remote":{"url":"https://api.nuget.org/v3/index.json"}}'
# Dependencies from nuget.org may have known vulnerabilities, so the repository the clients use reports them
# instead of blocking (the gate itself is covered by internal/app/nuget_test.go).
repo '{"name":"nuget","format":"nuget","kind":"virtual","virtual":{"members":["nuget-local","nuget-remote"],"defaultDeploy":"nuget-local"},"vulnerabilities":{"mode":"report-only"}}'

# Assembly version parts must stay below 65536.
VERSION=1.$(date +%y%j).$(($(date +%s) % 86400 / 2))

docker run --rm --network host -e API="$API" -e TOKEN="$TOKEN" -e VERSION="$VERSION" -e DOTNET_CLI_TELEMETRY_OPTOUT=1 \
	-e DOTNET_NOLOGO=1 "$DOTNET" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir -p /work && cd /work
cat > nuget.config <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="stash" value="$API/nuget/nuget/v3/index.json" allowInsecureConnections="true" />
  </packageSources>
  <packageSourceCredentials>
    <stash>
      <add key="Username" value="admin" />
      <add key="ClearTextPassword" value="$TOKEN" />
    </stash>
  </packageSourceCredentials>
</configuration>
EOF

echo "== dotnet pack and push"
dotnet new classlib -o Hello.Stash >/dev/null
cat > Hello.Stash/Class1.cs <<EOF
namespace Hello.Stash;
public static class Greeter { public static string Hello() => Newtonsoft.Json.JsonConvert.SerializeObject("hello"); }
EOF
cd Hello.Stash
dotnet add package Newtonsoft.Json --version 13.0.3 >/dev/null
dotnet pack -c Release -p:PackageVersion="$VERSION" -p:Authors="Example Author" -o /work/out >/dev/null
cp "/work/out/Hello.Stash.$VERSION.nupkg" /work/first.nupkg
dotnet nuget push "/work/out/Hello.Stash.$VERSION.nupkg" --source stash --api-key "$TOKEN"
echo "// rebuilt" >> Class1.cs
dotnet pack -c Release -p:PackageVersion="$VERSION" -p:Authors="Example Author" -o /work/out >/dev/null
if dotnet nuget push "/work/out/Hello.Stash.$VERSION.nupkg" --source stash --api-key "$TOKEN" >/dev/null 2>&1; then
	fail "re-pushing $VERSION with different content was accepted"
fi
dotnet nuget push /work/first.nupkg --source stash --api-key "$TOKEN" >/dev/null # a retried push succeeds
cd /work

echo "== dotnet restore and run"
dotnet new console -o App >/dev/null
cat > App/Program.cs <<EOF
System.Console.Write(Hello.Stash.Greeter.Hello());
EOF
dotnet add App package Hello.Stash --version "$VERSION" >/dev/null
[ "$(dotnet run --project App)" = "\"hello\"" ] || fail "the package does not work"
grep -q "\"Newtonsoft.Json\"" App/obj/project.assets.json || fail "Newtonsoft.Json was not restored"

echo "== dotnet package search"
dotnet package search hello.stash --source stash | grep -q "Hello.Stash" || fail "search"

echo "== dotnet nuget delete"
dotnet nuget delete Hello.Stash "$VERSION" --source stash --api-key "$TOKEN" --non-interactive
code=$(curl -s -o /dev/null -w "%{http_code}" -u "admin:$TOKEN" \
	"$API/nuget/nuget/v3-flatcontainer/hello.stash/$VERSION/hello.stash.$VERSION.nupkg")
[ "$code" = 404 ] || fail "a deleted version is still served (HTTP $code)"
echo "OK"
'
