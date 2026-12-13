// SPDX-License-Identifier: Apache-2.0

package declarative

import (
	"errors"
	"slices"
	"testing"

	"github.com/infinitedepo/stashyard/internal/repo"
)

// TestParseOverwriteRules checks a document's overwrite rules keep their order, and a misspelt field is refused.
func TestParseOverwriteRules(t *testing.T) {
	d, err := Parse([]byte(`
repositories:
  - name: containers
    format: docker
    kind: local
    local:
      allowOverwrite: false
      overwriteRules:
        - {pattern: "**/latest", allow: true}
        - {pattern: "**/v*", allow: false}
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []repo.OverwriteRule{{Pattern: "**/latest", Allow: true}, {Pattern: "**/v*", Allow: false}}
	if len(d.Repositories) != 1 || !slices.Equal(d.Repositories[0].Local.OverwriteRules, want) {
		t.Fatalf("repositories = %+v", d.Repositories)
	}
	_, err = Parse([]byte(`
repositories:
  - {name: x, format: generic, kind: local, local: {overwriteRules: [{pattern: "a/**", allowed: true}]}}
`))
	if !errors.Is(err, ErrInvalid) {
		t.Errorf("misspelt field: %v", err)
	}
}
