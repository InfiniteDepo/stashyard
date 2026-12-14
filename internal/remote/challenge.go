// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"regexp"
	"strings"
)

// ParseChallenge parses a WWW-Authenticate challenge, `Bearer realm="...",service="...",scope="..."`: its scheme and
// parameters (names in lower case).
func ParseChallenge(h string) (string, map[string]string) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
	params := map[string]string{}
	for rest != "" {
		rest = strings.TrimLeft(rest, " ,")
		k, v, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if strings.HasPrefix(v, `"`) {
			end := strings.Index(v[1:], `"`)
			if end < 0 {
				params[k] = v[1:]
				break
			}
			params[k], rest = v[1:end+1], v[end+2:]
		} else {
			val, after, _ := strings.Cut(v, ",")
			params[k], rest = strings.TrimSpace(val), after
		}
	}
	return scheme, params
}

var (
	// realmRE, serviceRE and scopeRE accept a challenge's token realm, service and scope.
	realmRE   = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?$`)
	serviceRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{0,253}$`)
	scopeRE   = regexp.MustCompile(`^[A-Za-z0-9._:/,*@ -]*$`)
)

// ValidTokenChallenge reports whether a Bearer challenge's realm, service and scope are safe to put in a token
// request; anything else is refused before it reaches one.
func ValidTokenChallenge(realm, service, scope string) bool {
	return realmRE.MatchString(realm) && serviceRE.MatchString(service) && scopeRE.MatchString(scope) &&
		len(realm)+len(scope) <= 4096
}
