// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
)

// usernameRE is the server's username rule (usernameRE in internal/iam, which TestUsernameRuleIsTheServers keeps
// it equal to), lower case only: the server lower-cases usernames, so "Alice" would be saved as "alice" and every
// plan would show a change. It is the wider rule of the SCIM change (#100): '+' and up to 256 characters. Against
// a server that does not have it yet, a name with '+' or longer than 128 characters is refused by the server
// instead.
var usernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._@+-]{0,255}$`)

const usernameRule = "must be lower case: 1-256 characters of a-z, 0-9, '.', '_', '@', '+' and '-', starting with a letter or digit " +
	"(the server stores usernames in lower case)"

// usernameValidators check one username.
func usernameValidators() []validator.String {
	return []validator.String{stringvalidator.RegexMatches(usernameRE, usernameRule)}
}

// usernameSetValidators check every username in a set.
func usernameSetValidators() []validator.Set {
	return []validator.Set{setvalidator.ValueStringsAre(usernameValidators()...)}
}
