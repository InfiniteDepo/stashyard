// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"context"
	"net/http"
	"testing"
)

func TestTokenChallengeRefusesUntrustedRealms(t *testing.T) {
	a := &tokenAuth{cache: newTokenCache(), client: http.DefaultClient, key: "k", username: "u", password: "p",
		host: "registry.example.org"}
	for _, h := range []string{
		`Bearer realm="http://127.0.0.1:1/token",service="x"`, // another host, on the server's own network
		`Bearer realm="https://169.254.169.254/latest",service="x"`,
		`Bearer realm="https://registry.example.org/token?x=1",service="x"`, // a query in the realm
		`Bearer realm="https://registry.example.org/token",service="a b"`,
		`Bearer realm="file:///etc/passwd"`,
	} {
		if ok, err := a.Challenge(context.Background(), h); ok || err == nil {
			t.Errorf("%s: accepted", h)
		}
	}
}
