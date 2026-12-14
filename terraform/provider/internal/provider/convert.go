// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Conversions between Terraform values and the API models, which use pointers for optional fields.
//
// The server answers with defaults and normalized values: false and "" for what was not set, durations as Go
// durations ("10m" comes back as "10m0s", "30d" as "720h0m0s"), sizes with a unit. A value read back from the
// server keeps what the configuration says (the prior value: the plan after a change, the state on refresh) when
// the two mean the same, and a zero value the configuration left out stays null, so that a plan after an apply
// is empty. On import there is no prior value: zero values become null, matching a configuration that omits them.

// ptrTo returns a pointer to v.
func ptrTo[T any](v T) *T { return &v }

// ensure sets *p to a new T if it is nil and returns it. It fills the generated models' inline (anonymous) struct
// fields without naming their types.
func ensure[T any](p **T) *T {
	if *p == nil {
		*p = new(T)
	}
	return *p
}

// deref returns *p, or the zero value.
func deref[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}

// strPtr returns v's value, or nil if it is null or unknown.
func strPtr(v types.String) *string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	return ptrTo(v.ValueString())
}

func boolPtr(v types.Bool) *bool {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	return ptrTo(v.ValueBool())
}

func int64Ptr(v types.Int64) *int64 {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	return ptrTo(v.ValueInt64())
}

// strings returns the elements of a list or set of strings, or nil if it is null or unknown.
func stringsOf(ctx context.Context, v interface {
	IsNull() bool
	IsUnknown() bool
	ElementsAs(context.Context, any, bool) diag.Diagnostics
}, diags *diag.Diagnostics) *[]string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	out := []string{}
	diags.Append(v.ElementsAs(ctx, &out, false)...)
	return &out
}

// optString maps an API string back: equal (per eq, if given) to the prior value keeps the prior value; empty
// stays null unless the prior value was "".
func optString(prior types.String, api *string, eq func(a, b string) bool) types.String {
	s := deref(api)
	if !prior.IsNull() && !prior.IsUnknown() {
		p := prior.ValueString()
		if p == s || (eq != nil && s != "" && p != "" && eq(p, s)) {
			return prior
		}
	}
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}

// optBool maps an API bool back: false stays null unless the prior value was false.
func optBool(prior types.Bool, api *bool) types.Bool {
	if deref(api) {
		return types.BoolValue(true)
	}
	if !prior.IsNull() && !prior.IsUnknown() {
		return types.BoolValue(false)
	}
	return types.BoolNull()
}

// optInt64 maps an API number back: 0 stays null unless the prior value was 0.
func optInt64(prior types.Int64, api *int64) types.Int64 {
	if n := deref(api); n != 0 {
		return types.Int64Value(n)
	}
	if !prior.IsNull() && !prior.IsUnknown() {
		return types.Int64Value(0)
	}
	return types.Int64Null()
}

// optList maps an API list of strings back: empty stays null unless the prior value was an empty list.
func optList(prior types.List, api *[]string) types.List {
	if api == nil || len(*api) == 0 {
		if !prior.IsNull() && !prior.IsUnknown() && len(prior.Elements()) == 0 {
			return prior
		}
		return types.ListNull(types.StringType)
	}
	return listOf(*api)
}

// optSet maps an API list of strings to a set: empty stays null unless the prior value was an empty set.
func optSet(prior types.Set, api *[]string) types.Set {
	if api == nil || len(*api) == 0 {
		if !prior.IsNull() && !prior.IsUnknown() && len(prior.Elements()) == 0 {
			return prior
		}
		return types.SetNull(types.StringType)
	}
	return setOf(*api)
}

func listOf(s []string) types.List {
	elems := make([]attr.Value, len(s))
	for i, v := range s {
		elems[i] = types.StringValue(v)
	}
	return types.ListValueMust(types.StringType, elems)
}

func setOf(s []string) types.Set {
	elems := make([]attr.Value, len(s))
	for i, v := range s {
		elems[i] = types.StringValue(v)
	}
	return types.SetValueMust(types.StringType, elems)
}

// sameStrings reports whether two known sets of strings have the same elements.
func sameStrings(a, b types.Set) bool {
	as, bs := map[string]bool{}, map[string]bool{}
	for _, e := range a.Elements() {
		if v, ok := e.(types.String); ok {
			as[v.ValueString()] = true
		}
	}
	for _, e := range b.Elements() {
		if v, ok := e.(types.String); ok {
			bs[v.ValueString()] = true
		}
	}
	return maps.Equal(as, bs)
}

// setOrEmpty is setOf for computed sets, which are empty rather than null.
func setOrEmpty(s *[]string) types.Set {
	if s == nil {
		return types.SetValueMust(types.StringType, nil)
	}
	return setOf(*s)
}

// parseDuration parses a Go duration or a whole number of days ("30d"), as the server does.
func parseDuration(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days < 0 || days > 100*365 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// sameDuration reports whether a and b are the same duration ("30d" and "720h0m0s").
// shortDuration writes a Go duration without zero minutes and seconds, as configurations do: "1h0m0s" is "1h".
// Anything else is returned as it is.
func shortDuration(s string) string {
	d, err := time.ParseDuration(s)
	if err != nil || d == 0 {
		return s
	}
	out := d.String()
	if t, ok := strings.CutSuffix(out, "m0s"); ok {
		out = t + "m"
	}
	if t, ok := strings.CutSuffix(out, "h0m"); ok {
		out = t + "h"
	}
	return out
}

func sameDuration(a, b string) bool {
	da, err1 := parseDuration(a)
	db, err2 := parseDuration(b)
	return err1 == nil && err2 == nil && da == db
}

var byteUnits = []struct {
	suffix string
	n      int64
}{
	{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40},
	{"KB", 1e3}, {"MB", 1e6}, {"GB", 1e9}, {"TB", 1e12}, {"B", 1},
}

// parseByteSize parses "10GiB", "500MB" or a number of bytes, as the server does.
func parseByteSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	for _, u := range byteUnits {
		if n, ok := strings.CutSuffix(s, u.suffix); ok {
			v, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
			if err != nil || v < 0 {
				return 0, fmt.Errorf("invalid size %q", s)
			}
			return v * u.n, nil
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return v, nil
}

func sameByteSize(a, b string) bool {
	na, err1 := parseByteSize(a)
	nb, err2 := parseByteSize(b)
	return err1 == nil && err2 == nil && na == nb
}

// sameTime reports whether a and b are the same RFC 3339 instant.
func sameTime(a, b string) bool {
	ta, err1 := time.Parse(time.RFC3339, a)
	tb, err2 := time.Parse(time.RFC3339, b)
	return err1 == nil && err2 == nil && ta.Equal(tb)
}

// timeString formats an API time, or "" for nil.
func timeString(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func formatInt(n int64) string { return strconv.FormatInt(n, 10) }

// grow appends a zero element to *s and returns it, for the generated models' slices of inline structs.
func grow[S ~[]E, E any](s *S) *E {
	var zero E
	*s = append(*s, zero)
	return &(*s)[len(*s)-1]
}
