#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Real-client Maven and Gradle tests against the compose stack (make compose-up): mvn deploying a release and
# snapshot builds, a redeploy refused, resolving them with dependencies and plugins from Maven Central through the
# remote; Gradle publishing through the virtual repository and resolving a plugin from the Gradle Plugin Portal.
#
#   test/clients/maven.sh
set -eu

API=${STASHYARD_URL:-http://localhost:8080}
TOKEN=${STASHYARD_BOOTSTRAP_TOKEN:-local-dev-token}
MAVEN=maven:3-eclipse-temurin-21
GRADLE=gradle:8-jdk21

repo() {
	code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
		-H 'Content-Type: application/json' -d "$1" "$API/api/v1/repositories")
	case $code in 201 | 409) ;; *) echo "create repository: HTTP $code" >&2; exit 1 ;; esac
}
repo '{"name":"maven-releases","format":"maven","kind":"local","local":{"versionPolicy":"releases"}}'
repo '{"name":"maven-snapshots","format":"maven","kind":"local","local":{"versionPolicy":"snapshots"}}'
repo '{"name":"maven-central","format":"maven","kind":"remote","remote":{"url":"https://repo.maven.apache.org/maven2"}}'
repo '{"name":"gradle-plugins","format":"maven","kind":"remote","remote":{"url":"https://plugins.gradle.org/m2"}}'
# Maven's and Gradle's own plugins depend on libraries with known vulnerabilities, so the repository the builds use
# reports them instead of blocking (the gate itself is covered by internal/app/maven_test.go).
repo '{"name":"maven","format":"maven","kind":"virtual","virtual":{"members":["maven-releases","maven-snapshots","maven-central","gradle-plugins"],"defaultDeploy":"maven-releases"},"vulnerabilities":{"mode":"report-only"}}'

echo "== Maven"
docker run --rm --network host -e TOKEN="$TOKEN" -e API="$API" "$MAVEN" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir -p ~/.m2
cat > ~/.m2/settings.xml <<EOF
<settings>
  <servers>
    <server><id>stashyard</id><username>admin</username><password>$TOKEN</password></server>
  </servers>
  <mirrors>
    <mirror><id>stashyard</id><mirrorOf>*</mirrorOf><url>$API/maven/maven/</url></mirror>
  </mirrors>
  <profiles>
    <profile>
      <id>snapshots</id>
      <repositories>
        <repository><id>central</id><url>https://central</url><snapshots><enabled>true</enabled></snapshots></repository>
      </repositories>
    </profile>
  </profiles>
  <activeProfiles><activeProfile>snapshots</activeProfile></activeProfiles>
</settings>
EOF
mvn="mvn -B -ntp"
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
rm -rf ~/.m2/repository /tmp/app && mkdir -p /tmp/app/src/main/java/org/example && cd /tmp/app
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
'

echo "== Gradle"
docker run --rm --network host -e TOKEN="$TOKEN" -e API="$API" "$GRADLE" sh -eu -c '
fail() { echo "FAIL: $*" >&2; exit 1; }
repo="maven { url = uri(\"$API/maven/maven/\"); isAllowInsecureProtocol = true; credentials { username = \"admin\"; password = \"$TOKEN\" } }"
mkdir -p /tmp/greet/src/main/java/org/example && cd /tmp/greet
cat > settings.gradle.kts <<EOF
pluginManagement { repositories { $repo } }
dependencyResolutionManagement { repositories { $repo } }
rootProject.name = "greet"
EOF
cat > build.gradle.kts <<EOF
plugins { \`java-library\`; \`maven-publish\` }
group = "com.example-org"
version = "2.0.0"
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
    implementation("com.example-org:greet:2.0.0")
    implementation("com.example-org:hello:1.0.0")
}
application { mainClass = "org.example.Use" }
EOF
echo "package org.example; public class Use { public static void main(String[] a) { System.out.println(Greet.greet() + \" \" + Hello.hi()); } }" \
	> src/main/java/org/example/Use.java
out=$(gradle -q --no-daemon run)
[ "$out" = "greetings hello 1.0.0" ] || fail "gradle run printed: $out"
'
echo "Maven and Gradle client tests passed"
