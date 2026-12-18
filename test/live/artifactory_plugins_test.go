// SPDX-License-Identifier: Apache-2.0

//go:build live

package live

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The JFrog Gradle and Maven Artifactory plugins against the Artifactory-compatible API (ADR 0020, Test plan and
// Decisions 6): each deploys a small library through /artifactory to a maven and a generic repository, with build
// info publishing off (api/build is not supported yet), and a plain build resolves it back from both. The plugins
// come from the Gradle Plugin Portal and Maven Central at exact versions, and their jars are checked against the
// SHA-256 pinned here (for the Gradle plugin, the jar the Plugin Portal serves for its implementation module).
//
// It needs the stack started with STASHYARD_ARTIFACTORY_ENABLED=true; STASHYARD_LIVE_ARTIFACTORY=off skips it.
//
// The plugins and what Gradle and Maven need to build (their own plugins, the JDK's tools) come from the Gradle Plugin
// Portal and Maven Central directly, not through Stashyard, so their rate limits on a CI runner's address are not
// what is tested. STASHYARD_LIVE_CLIENT_CACHE names a directory that keeps Gradle's and Maven's local repositories
// between runs (CI restores and saves it with actions/cache, keyed on this file, which pins the plugins), so a run
// asks them only when a pin changes; the jars are still checked against the pins. Maven's resolver retries a 429 or
// 503 after the Retry-After it gives, Gradle's with a growing backoff, more times than by default.
const (
	gradleArtifactoryPlugin = "6.0.6" // com.jfrog.artifactory, implemented by org.jfrog.buildinfo:build-info-extractor-gradle
	gradlePluginJarSHA256   = "56fc8764af400a3173a435323258a70e75e9a81d0be2721f85840c0a6c725650"
	mavenArtifactoryPlugin  = "3.7.1" // org.jfrog.buildinfo:artifactory-maven-plugin
	mavenPluginJarSHA256    = "b6d29b0d49dc1e02fd519838cd7e0b22ad8c2605ffbece946370ac6f575c06fd"
)

// Retries of the requests Gradle and Maven send the Plugin Portal and Maven Central: Maven's resolver retries a 429
// or 503 after the Retry-After it gives (or 5 s, growing), Gradle's retries with a backoff from 1 s, doubling.
const (
	mavenRetries  = "-Daether.connector.http.retryHandler.count=8"
	gradleRetries = "-Dorg.gradle.internal.repository.max.retries=8 -Dorg.gradle.internal.repository.initial.backoff=1000"
)

func TestArtifactoryPlugins(t *testing.T) {
	if env("STASHYARD_LIVE_ARTIFACTORY", "on") == "off" {
		t.Skip("STASHYARD_LIVE_ARTIFACTORY=off")
	}
	if code, _, b := stashyardDo(t, "GET", lb+"/artifactory/api/system/ping", nil, nil); code != 200 {
		t.Fatalf("api/system/ping: %d %.200s: start the stack with STASHYARD_ARTIFACTORY_ENABLED=true", code, b)
	}
	key := apiKey(t)
	mavenRepo, genericRepo := "af-maven-"+run, "af-generic-"+run
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"maven","kind":"local"}`, mavenRepo))
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local"}`, genericRepo))
	envs := []string{"SY=" + lb, "KEY=" + key, "MAVEN_REPO=" + mavenRepo, "GENERIC_REPO=" + genericRepo, "RUN=" + run}

	t.Run("gradle", func(t *testing.T) {
		watchdog(t, stepTimeout)
		out := runCachedClient(t, gradleImage, append(envs, "PLUGIN="+gradleArtifactoryPlugin, "GRADLE_RETRIES="+gradleRetries), gradlePluginScript,
			"gradle", "/cache/gradle", "GRADLE_USER_HOME=/cache/gradle")
		checkPluginRun(t, out, gradlePluginJarSHA256, "org/example/af/glib/1.0."+run+"/glib-1.0."+run+".jar",
			[]string{mavenRepo, genericRepo}, key)
	})
	t.Run("maven", func(t *testing.T) {
		watchdog(t, stepTimeout)
		out := runCachedClient(t, mavenImage, append(envs, "PLUGIN="+mavenArtifactoryPlugin, "MAVEN_ARGS="+mavenRetries), mavenPluginScript,
			"m2", "/root/.m2/repository", "")
		checkPluginRun(t, out, mavenPluginJarSHA256, "org/example/af/mlib/1.0."+run+"/mlib-1.0."+run+".jar",
			[]string{mavenRepo, genericRepo}, key)
	})
}

// runCachedClient is runClient with dir, a directory under STASHYARD_LIVE_CLIENT_CACHE (when set), mounted at target
// in the container, and cacheEnv ("NAME=value", if not "") set when it is.
func runCachedClient(t *testing.T, image string, envs []string, script, dir, target, cacheEnv string) string {
	t.Helper()
	root := os.Getenv("STASHYARD_LIVE_CLIENT_CACHE")
	if root == "" {
		return runClient(t, image, envs, script)
	}
	host := filepath.Join(root, dir)
	if err := os.MkdirAll(host, 0o755); err != nil {
		t.Fatal(err)
	}
	args := []string{"run", "--rm", "--network", "host", "--entrypoint", "sh", "-v", host + ":" + target}
	if cacheEnv != "" {
		envs = append(envs, cacheEnv)
	}
	for _, e := range envs {
		args = append(args, "-e", e)
	}
	return docker(t, append(args, image, "-euc", sums+script)...)
}

// apiKey mints an API key for the admin, which the plugins send as a password (Basic), as they send an
// Artifactory API key.
func apiKey(t *testing.T) string {
	t.Helper()
	pw := env("STASHYARD_ADMIN_PASSWORD", "local-dev-password")
	body := fmt.Sprintf(`{"name":"af-plugins-%s","expiresIn":"1d"}`, run)
	code, _, b := stashyardDo(t, "POST", lb+"/api/v1/tokens", strings.NewReader(body), map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:"+pw)),
		"Content-Type":  "application/json"})
	var k struct{ Secret string }
	if code != 201 || json.Unmarshal(b, &k) != nil || !strings.HasPrefix(k.Secret, "sy_") {
		t.Fatalf("create an API key: %d %.200s", code, b)
	}
	return k.Secret
}

// checkPluginRun checks a plugin script's output: the plugin jar it ran is the pinned one ("PLUGIN <sha256>"), the
// file it built ("BUILT <sha256>") is stored at path in each repository, as the storage API reports it, and the
// builds that resolved it back got the same content ("RESOLVED <repo> <sha256>").
func checkPluginRun(t *testing.T, out, pin, path string, repos []string, key string) {
	t.Helper()
	fields := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		if f := strings.Fields(line); len(f) >= 2 {
			switch f[0] {
			case "PLUGIN", "BUILT":
				fields[f[0]] = f[1]
			case "RESOLVED":
				if len(f) == 3 {
					fields["RESOLVED "+f[1]] = f[2]
				}
			}
		}
	}
	if fields["PLUGIN"] != pin {
		t.Errorf("the plugin jar's SHA-256 is %q, want the pinned %s", fields["PLUGIN"], pin)
	}
	built := fields["BUILT"]
	if len(built) != 64 {
		t.Fatalf("no BUILT line in the output:\n%s", out)
	}
	auth := map[string]string{"Authorization": "Bearer " + key}
	for _, repo := range repos {
		var info struct {
			Checksums struct{ Sha256 string }
		}
		stashyardJSON(t, lb+"/artifactory/api/storage/"+repo+"/"+path, auth, &info)
		if info.Checksums.Sha256 != built {
			t.Errorf("%s/%s: stored with SHA-256 %q, built %s", repo, path, info.Checksums.Sha256, built)
		}
		if got := fields["RESOLVED "+repo]; got != built {
			t.Errorf("resolved from %s: SHA-256 %q, built %s", repo, got, built)
		}
	}
}

// gradlePluginScript deploys glib with the Gradle plugin (artifactoryPublish) to each repository, then resolves it
// back with a plain maven repository at /artifactory/<repo>. The plugin comes from the Gradle Plugin Portal.
const gradlePluginScript = `
mkdir -p /tmp/lib/src/main/java/org/example/af /tmp/use && cd /tmp/lib
printf 'package org.example.af;\npublic class Hello { public static String hi() { return "hi %s"; } }\n' "$RUN" \
	> src/main/java/org/example/af/Hello.java
cat > settings.gradle.kts <<EOF
pluginManagement { repositories { gradlePluginPortal() } }
rootProject.name = "glib"
EOF
cat > build.gradle.kts <<EOF
plugins {
    id("java-library")
    id("maven-publish")
    id("com.jfrog.artifactory") version "$PLUGIN"
}
group = "org.example.af"
version = "1.0.$RUN"
publishing { publications { create<MavenPublication>("lib") { from(components["java"]) } } }
artifactory {
    publish {
        contextUrl = "$SY/artifactory"
        repository {
            repoKey = providers.gradleProperty("afRepo").get()
            username = "admin"
            password = "$KEY"
        }
        defaults { publications("lib") }
        setPublishBuildInfo(false)
    }
}
EOF
for repo in "$MAVEN_REPO" "$GENERIC_REPO"; do
	gradle -q --no-daemon $GRADLE_RETRIES -PafRepo="$repo" artifactoryPublish >&2
done
echo "BUILT $(sha256sum build/libs/glib-1.0.$RUN.jar | cut -d' ' -f1)"
echo "PLUGIN $(sha256sum "${GRADLE_USER_HOME:-$HOME/.gradle}"/caches/modules-2/files-2.1/org.jfrog.buildinfo/build-info-extractor-gradle/$PLUGIN/*/build-info-extractor-gradle-$PLUGIN.jar | cut -d' ' -f1)"
cd /tmp/use
for repo in "$MAVEN_REPO" "$GENERIC_REPO"; do
	cat > settings.gradle.kts <<EOF
dependencyResolutionManagement {
    repositories {
        maven {
            url = uri("$SY/artifactory/$repo")
            isAllowInsecureProtocol = true
            credentials { username = "admin"; password = "$KEY" }
        }
    }
}
rootProject.name = "use"
EOF
	cat > build.gradle.kts <<EOF
plugins { java }
dependencies { implementation("org.example.af:glib:1.0.$RUN") }
tasks.register("fetch") { val cp = configurations.runtimeClasspath; doLast { cp.get().files.forEach { println(it) } } }
EOF
	jar=$(gradle -q --no-daemon $GRADLE_RETRIES --refresh-dependencies fetch | grep "glib-1.0.$RUN.jar")
	echo "RESOLVED $repo $(sha256sum "$jar" | cut -d' ' -f1)"
done
`

// mavenPluginScript deploys mlib with the Maven plugin (mvn deploy, its publish goal) to each repository, then
// resolves it back with dependency:get from /artifactory/<repo>. The plugin comes from Maven Central.
const mavenPluginScript = `
mkdir -p /tmp/lib/src/main/java/org/example/af && cd /tmp/lib
printf 'package org.example.af;\npublic class Hello { public static String hi() { return "hi %s"; } }\n' "$RUN" \
	> src/main/java/org/example/af/Hello.java
cat > /tmp/settings.xml <<EOF
<settings><servers>
  <server><id>af-maven</id><username>admin</username><password>$KEY</password></server>
  <server><id>af-generic</id><username>admin</username><password>$KEY</password></server>
</servers></settings>
EOF
cat > pom.xml <<EOF
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example.af</groupId>
  <artifactId>mlib</artifactId>
  <version>1.0.$RUN</version>
  <properties>
    <maven.compiler.release>17</maven.compiler.release>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
  </properties>
  <build>
    <plugins>
      <plugin>
        <groupId>org.jfrog.buildinfo</groupId>
        <artifactId>artifactory-maven-plugin</artifactId>
        <version>$PLUGIN</version>
        <executions>
          <execution>
            <id>build-info</id>
            <goals><goal>publish</goal></goals>
            <configuration>
              <publisher>
                <contextUrl>$SY/artifactory</contextUrl>
                <username>admin</username>
                <password>$KEY</password>
                <repoKey>\${afRepo}</repoKey>
                <snapshotRepoKey>\${afRepo}</snapshotRepoKey>
                <publishBuildInfo>false</publishBuildInfo>
              </publisher>
            </configuration>
          </execution>
        </executions>
      </plugin>
    </plugins>
  </build>
</project>
EOF
for repo in "$MAVEN_REPO" "$GENERIC_REPO"; do
	# The plugin deploys, and skips Maven's own deploy plugin: no distributionManagement is needed.
	mvn -B -q -s /tmp/settings.xml -DafRepo="$repo" deploy >&2
done
echo "BUILT $(sha256sum target/mlib-1.0.$RUN.jar | cut -d' ' -f1)"
echo "PLUGIN $(sha256sum ~/.m2/repository/org/jfrog/buildinfo/artifactory-maven-plugin/$PLUGIN/artifactory-maven-plugin-$PLUGIN.jar | cut -d' ' -f1)"
rm -rf ~/.m2/repository/org/example/af
for repo in "$MAVEN_REPO" "$GENERIC_REPO"; do
	id=af-maven
	[ "$repo" = "$GENERIC_REPO" ] && id=af-generic
	mvn -B -q -s /tmp/settings.xml org.apache.maven.plugins:maven-dependency-plugin:3.8.1:get \
		-Dartifact="org.example.af:mlib:1.0.$RUN" -DremoteRepositories="$id::default::$SY/artifactory/$repo" >&2
	echo "RESOLVED $repo $(sha256sum ~/.m2/repository/org/example/af/mlib/1.0.$RUN/mlib-1.0.$RUN.jar | cut -d' ' -f1)"
	rm -rf ~/.m2/repository/org/example/af
done
`
