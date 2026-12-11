// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"context"
	"testing"
)

func TestCheckPublicHost(t *testing.T) {
	for _, h := range []string{"127.0.0.1", "::1", "10.1.2.3", "192.168.0.1", "169.254.169.254", "fe80::1", "0.0.0.0", "localhost", "100.64.0.1", "0.1.2.3", "64:ff9b::a00:1"} {
		if CheckPublicHost(context.Background(), h) == nil {
			t.Errorf("%s accepted", h)
		}
	}
	if err := CheckPublicHost(context.Background(), "192.0.2.10"); err != nil {
		t.Errorf("a public address refused: %v", err)
	}
}
