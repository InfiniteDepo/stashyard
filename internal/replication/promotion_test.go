// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A replica refuses a home whose repository is at a lower epoch than it has seen: that home was superseded by the
// promotion of another site, and nothing it serves may be applied (split brain). An equal or higher epoch is taken.
func TestCheckEpochRefusesASupersededHome(t *testing.T) {
	s := &Service{}
	row := &replicaRow{name: "mirror", homeRepo: "files", homeEpoch: 3}
	err := s.checkEpoch(context.Background(), row, RepositoryRef{Name: "files", Epoch: 2})
	if !errors.Is(err, errDiverged) || !strings.Contains(err.Error(), "epoch 2, below epoch 3") {
		t.Fatalf("a home at a lower epoch: %v", err)
	}
	if row.homeEpoch != 3 {
		t.Errorf("the epoch seen went back to %d", row.homeEpoch)
	}
	// The same epoch, not fenced, as seen before: nothing to record (no database needed).
	if err := s.checkEpoch(context.Background(), row, RepositoryRef{Name: "files", Epoch: 3}); err != nil {
		t.Fatalf("the same epoch: %v", err)
	}
}
