// SPDX-License-Identifier: Apache-2.0

package huggingface

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	endpoint := "export HF_ENDPOINT=" + t.URL
	if !t.Repo.AnonymousRead {
		endpoint += "\nexport HF_TOKEN=\"$API_KEY\""
	}
	out := []format.Snippet{
		{Title: "Point huggingface_hub (the hf CLI, transformers, datasets) at the repository", Code: endpoint},
		{
			Title: "Download a model or a dataset",
			Code:  "hf download my-org/my-model\nhf download my-org/my-dataset --repo-type dataset",
		},
	}
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Upload a folder (large files go through Git LFS, so turn Xet uploads off)",
			Code:  "HF_HUB_DISABLE_XET=1 hf upload my-org/my-model ./my-model .",
		})
	}
	return out
}
