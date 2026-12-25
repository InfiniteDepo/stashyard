// SPDX-License-Identifier: Apache-2.0

package bazel

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	rc := "# .bazelrc: the registry first; the Bazel Central Registry after it for modules it does not have\n" +
		"common --registry=" + t.URL + "\ncommon --registry=https://bcr.bazel.build"
	out := []format.Snippet{{Title: "Point Bazel at the registry (.bazelrc)", Code: rc}}
	if !t.Repo.AnonymousRead {
		out = append(out, format.Snippet{Title: "Store your credentials (~/.netrc, which Bazel reads)",
			Code: "machine " + t.Hostname() + "\nlogin <user>\npassword <your API key>"})
	}
	out = append(out, format.Snippet{Title: "Depend on a module (MODULE.bazel)",
		Code: `bazel_dep(name = "rules_foo", version = "1.0.0")`})
	if !t.Remote() {
		out = append(out, format.Snippet{Title: "Publish a module's source archive (MODULE.bazel names it)",
			Code: "git archive --format=tar.gz --prefix=my_module-1.0.0/ -o my_module-1.0.0.tar.gz v1.0.0\n" +
				"curl -f -u \"$USER:$API_KEY\" -F file=@my_module-1.0.0.tar.gz " + t.URL + "/api/modules"})
	}
	return out
}
