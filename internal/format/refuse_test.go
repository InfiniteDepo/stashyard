// SPDX-License-Identifier: Apache-2.0

package format_test

import (
	"testing"

	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// TestRefuseUnchecked checks that a package the gate cannot check is refused only where the gate blocks: not with
// the gate off, in report-only mode, or without a gate.
func TestRefuseUnchecked(t *testing.T) {
	rp := func(mode string) *repo.Repository {
		r := &repo.Repository{Name: "deb", Format: "apt", Kind: repo.Local}
		if mode != "" {
			r.Vulnerabilities = &repo.VulnPolicy{Mode: mode}
		}
		return r
	}
	for _, tc := range []struct {
		global, local string
		refuse        bool
	}{
		{"", "", true}, // the default mode is block
		{repo.VulnBlock, "", true},
		{repo.VulnOff, repo.VulnBlock, true},
		{repo.VulnBlock, repo.VulnOff, false},
		{repo.VulnBlock, repo.VulnReportOnly, false},
		{repo.VulnReportOnly, "", false},
		{repo.VulnOff, "", false},
	} {
		svc := &format.Services{Gate: vuln.NewGate(nil, nil, vuln.Options{Policy: repo.VulnPolicy{Mode: tc.global}})}
		if got := svc.RefuseUnchecked(rp(tc.local)); got != tc.refuse {
			t.Errorf("global %q, repository %q: refuse = %v", tc.global, tc.local, got)
		}
	}
	if (&format.Services{}).RefuseUnchecked(rp(repo.VulnBlock)) {
		t.Error("refused without a gate")
	}
}
