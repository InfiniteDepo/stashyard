// SPDX-License-Identifier: Apache-2.0

package maven

import (
	"strings"

	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	id, url := t.Repo.Name, t.URL
	creds := func(indent string) string {
		return strings.Join([]string{
			indent + "credentials {",
			indent + `    username = providers.environmentVariable("STASHYARD_USER").get()`,
			indent + `    password = providers.environmentVariable("STASHYARD_API_KEY").get()`,
			indent + "}",
		}, "\n")
	}
	mirror := []string{
		"  <mirrors>",
		"    <mirror>",
		"      <id>" + id + "</id>",
		"      <mirrorOf>*</mirrorOf>",
		"      <url>" + url + "/</url>",
		"    </mirror>",
		"  </mirrors>",
		"  <!-- Maven's built-in central repository never asks for snapshots; enable them. -->",
		"  <profiles>",
		"    <profile>",
		"      <id>snapshots</id>",
		"      <repositories>",
		"        <repository>",
		"          <id>central</id>",
		"          <url>https://central</url>",
		"          <snapshots><enabled>true</enabled></snapshots>",
		"        </repository>",
		"      </repositories>",
		"    </profile>",
		"  </profiles>",
		"  <activeProfiles>",
		"    <activeProfile>snapshots</activeProfile>",
		"  </activeProfiles>",
	}
	settings := []string{
		"<settings>",
		"  <servers>",
		"    <server>",
		"      <id>" + id + "</id>",
		"      <username>${env.STASHYARD_USER}</username>",
		"      <password>${env.STASHYARD_API_KEY}</password>",
		"    </server>",
		"  </servers>",
	}
	if t.Repo.Kind != repo.Local {
		settings = append(settings, mirror...)
	}
	settings = append(settings, "</settings>")
	resolve := []string{
		"dependencyResolutionManagement {",
		"    repositories {",
		"        maven {",
		`            url = uri("` + url + `/")`,
	}
	if !t.Repo.AnonymousRead {
		resolve = append(resolve, creds("            "))
	}
	resolve = append(resolve, "        }", "    }", "}")
	out := []format.Snippet{
		{Title: "Maven: credentials and a mirror (~/.m2/settings.xml)", Code: strings.Join(settings, "\n")},
		{Title: "Gradle: resolve dependencies (settings.gradle.kts)", Code: strings.Join(resolve, "\n")},
	}
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Maven: deploy (pom.xml), then mvn deploy",
			Code: strings.Join([]string{
				"<distributionManagement>",
				"  <repository>",
				"    <id>" + id + "</id>",
				"    <url>" + url + "/</url>",
				"  </repository>",
				"  <snapshotRepository>",
				"    <id>" + id + "</id>",
				"    <url>" + url + "/</url>",
				"  </snapshotRepository>",
				"</distributionManagement>",
			}, "\n"),
		}, format.Snippet{
			Title: "Gradle: publish (build.gradle.kts), then gradle publish",
			Code: strings.Join([]string{
				"plugins { `maven-publish` }",
				"",
				"publishing {",
				"    repositories {",
				"        maven {",
				`            url = uri("` + url + `/")`,
				creds("            "),
				"        }",
				"    }",
				"}",
			}, "\n"),
		})
	}
	return out
}
