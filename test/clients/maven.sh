#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Maven and Gradle tests against the compose stack (make compose-up): mvn deploying a release and
# snapshot builds, a redeploy refused, resolving them with a dependency (commons-lang3) through the Maven Central
# remote; Gradle publishing through the virtual repository and resolving a plugin (com.github.ben-manes.versions)
# through the Gradle Plugin Portal remote. The upstreams are local repositories seeded with commons-lang3 3.17.0 and
# the plugin 0.52.0, Maven's own plugins coming from Maven Central directly, or Maven Central (for Maven's plugins
# too) and the Gradle Plugin Portal with STASHYARD_CLIENT_UPSTREAM=live (test/clients/upstream.sh).
#
# Maven's local repository is split by the repository each file came from (cached/<repository ID>/...): the
# plugins Maven Central serves directly (maven-tools) apart from what Stashyard serves (cached/stashyard), which is
# deleted before the resolve leg. With STASHYARD_MAVEN_TOOLS set to a directory (CI caches it), cached/maven-tools
# is kept there across runs, so Maven Central serves the plugins once; what comes through Stashyard is fetched
# every run.
#
#   test/clients/maven.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
"$(dirname "$0")/wait-ready.sh" "$API" # the API answers through the load balancer before the first request
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
# Pinned by digest (multi-arch index): a newer image wants newer plugins from Maven Central.
MAVEN=maven:3-eclipse-temurin-21@sha256:cb4a3b073836d89b4d9d5589abac7d3d4bf1fc68fb748a8aae5c5b31ae877f9c # 3-eclipse-temurin-21
GRADLE=gradle:8-jdk21@sha256:adf6cd779c62cc08c75cf243a59a37db42a60640a78e6f87aa8e097d32441178 # 8-jdk21

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
repo '{"name":"maven-releases","format":"maven","kind":"local","local":{"versionPolicy":"releases"}}'
repo '{"name":"maven-snapshots","format":"maven","kind":"local","local":{"versionPolicy":"snapshots"}}'
. "$(dirname "$0")/upstream.sh"
REMOTE=$(remote_of maven maven-central-upstream https://repo.maven.apache.org/maven2)
repo "{\"name\":\"maven-central\",\"format\":\"maven\",\"kind\":\"remote\",\"remote\":$REMOTE}"
REMOTE=$(remote_of maven gradle-plugins-upstream https://plugins.gradle.org/m2)
repo "{\"name\":\"gradle-plugins\",\"format\":\"maven\",\"kind\":\"remote\",\"remote\":$REMOTE}"
# Maven's and Gradle's own plugins depend on libraries with known vulnerabilities, so the repository the builds use
# reports them instead of blocking (the gate itself is covered by internal/app/maven_test.go).
repo '{"name":"maven","format":"maven","kind":"virtual","virtual":{"members":["maven-releases","maven-snapshots","maven-central","gradle-plugins"],"defaultDeploy":"maven-releases"},"vulnerabilities":{"mode":"report-only"}}'

MOUNT=
if [ -n "${STASHYARD_MAVEN_TOOLS-}" ] && ! live; then
	mkdir -p "$STASHYARD_MAVEN_TOOLS/maven.sh"
	MOUNT="-v $STASHYARD_MAVEN_TOOLS/maven.sh:/root/.m2/repository/cached/maven-tools"
fi

echo "== Maven"
# shellcheck disable=SC2086 # MOUNT is empty or a -v option
docker run --rm --network host -e TOKEN="$TOKEN" -e API="$API" -e UPSTREAM="$UPSTREAM" $MOUNT "$MAVEN" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
# Hermetic, Maven'"'"'s own plugins (tools of the build) come from Maven Central directly, past the mirror.
MIRROROF="*" TOOLS=
if [ "$UPSTREAM" = hermetic ]; then
	MIRROROF="*,!maven-tools"
	TOOLS="<pluginRepositories><pluginRepository><id>maven-tools</id><url>https://repo.maven.apache.org/maven2</url></pluginRepository></pluginRepositories>"
	if ! curl -fs -o /dev/null -u "admin:$TOKEN" "$API/maven/maven-central-upstream/org/apache/commons/commons-lang3/3.17.0/commons-lang3-3.17.0.pom"; then
		echo "-- seed the upstream with commons-lang3 3.17.0"
		mkdir -p /tmp/lang3/org/apache/commons/lang3 && cd /tmp/lang3
		echo "package org.apache.commons.lang3; public class StringUtils { public static String repeat(String s, int n) { return s.repeat(n); } }" \
			> org/apache/commons/lang3/StringUtils.java
		javac --release 17 org/apache/commons/lang3/StringUtils.java && jar cf lang3.jar org/apache/commons/lang3/StringUtils.class
		echo "<project xmlns=\"http://maven.apache.org/POM/4.0.0\"><modelVersion>4.0.0</modelVersion><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.17.0</version></project>" > lang3.pom
		for f in pom jar; do
			curl -fsS -u "admin:$TOKEN" -T "lang3.$f" "$API/maven/maven-central-upstream/org/apache/commons/commons-lang3/3.17.0/commons-lang3-3.17.0.$f"
		done
	fi
fi
mkdir -p ~/.m2
cat > ~/.m2/settings.xml <<EOF
<settings>
  <servers>
    <server><id>stashyard</id><username>admin</username><password>$TOKEN</password></server>
  </servers>
  <mirrors>
    <mirror><id>stashyard</id><mirrorOf>$MIRROROF</mirrorOf><url>$API/maven/maven/</url></mirror>
  </mirrors>
  <profiles>
    <profile>
      <id>snapshots</id>
      <repositories>
        <repository><id>central</id><url>https://central</url><snapshots><enabled>true</enabled></snapshots></repository>
      </repositories>
      $TOOLS
    </profile>
  </profiles>
  <activeProfiles><activeProfile>snapshots</activeProfile></activeProfiles>
</settings>
EOF
# A local repository split by the repository files come from, under the repository IDs alone (cached/maven-tools,
# cached/stashyard); retries when Maven Central answers 429 Too Many Requests or 503.
mvn="mvn -B -ntp -Daether.enhancedLocalRepository.split=true -Daether.enhancedLocalRepository.splitRemoteRepository=true
-Daether.system.repositoryKeyFunction=nid -Daether.transport.http.retryHandler.count=5
-Daether.transport.http.retryHandler.serviceUnavailable=429,503"
lib() { # lib <version>: a library project
	rm -rf /tmp/hello && mkdir -p /tmp/hello/src/main/java/org/example && cd /tmp/hello
	cat > pom.xml <<EOF
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example-org</groupId><artifactId>hello</artifactId><version>$1</version>
  <properties><maven.compiler.release>17</maven.compiler.release><project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties>
  <distributionManagement>
    <repository><id>stashyard</id><url>$API/maven/maven-releases/</url></repository>
    <snapshotRepository><id>stashyard</id><url>$API/maven/maven-snapshots/</url></snapshotRepository>
  </distributionManagement>
</project>
EOF
	echo "package org.example; public class Hello { public static String hi() { return \"hello $1\"; } }" \
		> src/main/java/org/example/Hello.java
}

lib 1.0.0
$mvn deploy
# (maven-deploy-plugin skips what is already deployed, so the redeploy goes straight to the server.)
code=$(curl -s -o /dev/null -w "%{http_code}" -u "admin:$TOKEN" -T pom.xml \
	"$API/maven/maven-releases/com/example-org/hello/1.0.0/hello-1.0.0.jar")
[ "$code" = 409 ] || fail "redeploying release 1.0.0 with different content: HTTP $code"
lib 1.1.0-SNAPSHOT
$mvn deploy
$mvn deploy
curl -fs "$API/maven/maven/com/example-org/hello/1.1.0-SNAPSHOT/maven-metadata.xml" -u "admin:$TOKEN" |
	grep -Eq "<buildNumber>([2-9]|[1-9][0-9]+)</buildNumber>" || fail "snapshot metadata shows fewer than 2 builds"
curl -fs "$API/maven/maven/com/example-org/hello/maven-metadata.xml" -u "admin:$TOKEN" |
	grep -q "<release>1.0.0</release>" || fail "artifact metadata has no release 1.0.0"

echo "-- resolve the release, the newest snapshot and Maven Central dependencies"
# Everything but the plugins Maven Central served directly, so the rest comes through Stashyard again.
(cd ~/.m2/repository && for d in * cached/*; do case $d in cached | cached/maven-tools) ;; *) rm -rf "$d" ;; esac; done)
[ ! -e ~/.m2/repository/cached/stashyard ] || fail "files from Stashyard were kept for the resolve leg"
rm -rf /tmp/app && mkdir -p /tmp/app/src/main/java/org/example && cd /tmp/app
cat > pom.xml <<EOF
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example-org</groupId><artifactId>app</artifactId><version>1</version>
  <properties><maven.compiler.release>17</maven.compiler.release><project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties>
  <dependencies>
    <dependency><groupId>com.example-org</groupId><artifactId>hello</artifactId><version>\${hello.version}</version></dependency>
    <dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.17.0</version></dependency>
  </dependencies>
</project>
EOF
echo "package org.example; public class App { public static void main(String[] a) { System.out.println(Hello.hi() + org.apache.commons.lang3.StringUtils.repeat(\"!\", 1)); } }" \
	> src/main/java/org/example/App.java
for v in 1.0.0 1.1.0-SNAPSHOT; do
	$mvn -q -Dhello.version=$v package dependency:build-classpath -Dmdep.outputFile=cp.txt
	out=$(java -cp "target/classes:$(cat cp.txt)" org.example.App)
	[ "$out" = "hello $v!" ] || fail "app with hello $v printed: $out"
done
# commons-lang3 came through Stashyard (the same file it serves), whatever the plugins kept from an earlier run.
jar=org/apache/commons/commons-lang3/3.17.0/commons-lang3-3.17.0.jar
sum=$(sha1sum < ~/.m2/repository/cached/stashyard/$jar) || fail "commons-lang3 did not come through Stashyard"
[ "$sum" = "$(curl -fsS -u "admin:$TOKEN" "$API/maven/maven/$jar" | sha1sum)" ] || fail "commons-lang3 differs from what Stashyard serves"
[ ! -e ~/.m2/repository/cached/maven-tools/com/example-org ] || fail "the project'"'"'s artifacts were kept with the plugins"
'

echo "== Gradle"
docker run --rm --network host -e TOKEN="$TOKEN" -e API="$API" -e UPSTREAM="$UPSTREAM" -e GREET="2.0.$(date +%s)" "$GRADLE" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
repo="maven { url = uri(\"$API/maven/maven/\"); isAllowInsecureProtocol = true; credentials { username = \"admin\"; password = \"$TOKEN\" } }"
MARKER=com/github/ben-manes/versions/com.github.ben-manes.versions.gradle.plugin/0.52.0/com.github.ben-manes.versions.gradle.plugin-0.52.0.pom
if [ "$UPSTREAM" = hermetic ] && ! curl -fs -o /dev/null -u "admin:$TOKEN" "$API/maven/gradle-plugins-upstream/$MARKER"; then
	echo "-- seed the upstream with the com.github.ben-manes.versions plugin 0.52.0 (its marker and jar)"
	mkdir -p /tmp/versions/src/main/java/org/example && cd /tmp/versions
	echo "rootProject.name = \"gradle-versions-plugin\"" > settings.gradle.kts
	cat > build.gradle.kts <<EOF
plugins { \`java-gradle-plugin\`; \`maven-publish\` }
group = "com.github.ben-manes"
version = "0.52.0"
gradlePlugin { plugins { create("versions") { id = "com.github.ben-manes.versions"; implementationClass = "org.example.Versions" } } }
publishing { repositories { maven { url = uri("$API/maven/gradle-plugins-upstream/"); isAllowInsecureProtocol = true; credentials { username = "admin"; password = "$TOKEN" } } } }
EOF
	echo "package org.example; public class Versions implements org.gradle.api.Plugin<org.gradle.api.Project> { public void apply(org.gradle.api.Project p) {} }" \
		> src/main/java/org/example/Versions.java
	gradle -q --no-daemon publish
fi
mkdir -p /tmp/greet/src/main/java/org/example && cd /tmp/greet
cat > settings.gradle.kts <<EOF
pluginManagement { repositories { $repo } }
dependencyResolutionManagement { repositories { $repo } }
rootProject.name = "greet"
EOF
cat > build.gradle.kts <<EOF
plugins { \`java-library\`; \`maven-publish\` }
group = "com.example-org"
version = "$GREET" // a release: a new version on each run
java { toolchain { languageVersion = JavaLanguageVersion.of(21) } }
publishing {
    publications { create<MavenPublication>("lib") { from(components["java"]) } }
    repositories { $repo }
}
EOF
echo "package org.example; public class Greet { public static String greet() { return \"greetings\"; } }" \
	> src/main/java/org/example/Greet.java
gradle -q --no-daemon publish

echo "-- resolve it with a plugin from the Gradle Plugin Portal and the Maven release"
mkdir -p /tmp/use/src/main/java/org/example && cd /tmp/use
cat > settings.gradle.kts <<EOF
pluginManagement { repositories { $repo } }
dependencyResolutionManagement { repositories { $repo } }
rootProject.name = "use"
EOF
cat > build.gradle.kts <<EOF
plugins { application; id("com.github.ben-manes.versions") version "0.52.0" }
java { toolchain { languageVersion = JavaLanguageVersion.of(21) } }
dependencies {
    implementation("com.example-org:greet:$GREET")
    implementation("com.example-org:hello:1.0.0")
}
application { mainClass = "org.example.Use" }
EOF
echo "package org.example; public class Use { public static void main(String[] a) { System.out.println(Greet.greet() + \" \" + Hello.hi()); } }" \
	> src/main/java/org/example/Use.java
# Read timeout past the Stashyard rate-limit wait (remote.rateLimitWait, 2m); the Gradle default is 30s.
out=$(gradle -q --no-daemon -Dorg.gradle.internal.http.socketTimeout=300000 run)
[ "$out" = "greetings hello 1.0.0" ] || fail "gradle run printed: $out"
'
echo "Maven and Gradle client tests passed"
