// SPDX-License-Identifier: Apache-2.0

package pypi

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	index := t.URL + "/simple/"
	out := []format.Snippet{
		{Title: "pip: use it as the index (pip.conf, or PIP_INDEX_URL)", Code: "[global]\nindex-url = " + index},
		{
			Title: "uv: use it as the default index (pyproject.toml)",
			Code:  "[[tool.uv.index]]\nurl = \"" + index + "\"\ndefault = true\n# In uv.toml, the same without tool.uv: [[index]]",
		},
		{Title: "Credentials for pip and uv (~/.netrc)", Code: "machine " + t.Hostname() + " login $USER password $API_KEY"},
	}
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Upload with twine",
			Code:  "twine upload --repository-url " + t.URL + `/ -u __token__ -p "$API_KEY" dist/*`,
		})
	}
	return out
}
