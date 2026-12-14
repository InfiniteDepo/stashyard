// SPDX-License-Identifier: Apache-2.0

package repo_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/secret"
)

// TestOpenPasswordErrors: a remote's password that does not open fails with fixed text, which never quotes any part
// of the sealed value (such as the key ID it names) nor the plain text, so nothing of it reaches a log or a client.
func TestOpenPasswordErrors(t *testing.T) {
	keyed := func(c string) *secret.Box {
		b, err := secret.NewBox(base64.StdEncoding.EncodeToString([]byte(strings.Repeat(c, 32))))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	gone, current := keyed("g"), keyed("k")
	noKey, err := secret.NewBox("")
	if err != nil {
		t.Fatal(err)
	}
	const plain = "SECRET-UPSTREAM-PASSWORD"
	sealedGone, err := gone.Seal(plain)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := current.Seal(plain)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(sealedGone, ":") // v2:<key ID>:<wrapped key>:<cipher text>
	tampered := sealed[:len(sealed)-4] + "AAAA"

	if got, err := repo.NewStore(nil, current, nil, nil).OpenPassword(sealed); err != nil || got != plain {
		t.Fatalf("OpenPassword = %q, %v", got, err)
	}
	for _, c := range []struct {
		box    *secret.Box
		sealed string
		want   error
	}{
		{noKey, sealed, repo.ErrPasswordNoKey},
		{current, sealedGone, repo.ErrPasswordUnknownKey},
		{current, tampered, repo.ErrPasswordUndecryptable},
		{current, "v2:SECRET-ID:SECRET-W:SECRET-C", repo.ErrPasswordUndecryptable},
	} {
		_, err := repo.NewStore(nil, c.box, nil, nil).OpenPassword(c.sealed)
		if !errors.Is(err, c.want) || errors.Unwrap(err) != nil {
			t.Errorf("%.12s…: %v, want exactly %v", c.sealed, err, c.want)
		}
		for _, p := range append(strings.Split(c.sealed, ":")[1:], parts[1], plain) {
			if p != "" && err != nil && strings.Contains(err.Error(), p) {
				t.Errorf("%v quotes %q", err, p)
			}
		}
	}
}
