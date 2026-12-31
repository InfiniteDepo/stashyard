// SPDX-License-Identifier: Apache-2.0

package artifactoryimport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// API is Stashyard's REST API, as an admin: Do sends body as JSON (if not nil) and decodes the response into out
// (if not nil). An error response is an error.
type API interface {
	Do(ctx context.Context, method, path string, body, out any) error
}

// Action is what an import does with one object.
type Action string

// Actions.
const (
	Create    Action = "create"
	Update    Action = "update"
	Unchanged Action = "unchanged"
	Skip      Action = "unmapped"
	Failed    Action = "failed"
)

// Item is one object of a plan.
type Item struct {
	Kind string
	// Name is the Stashyard name; Source the Artifactory name, when it differs.
	Name, Source string
	Action       Action
	// Detail says what is created, which fields change, why the object is not mapped, or why it failed.
	Detail string
	apply  func(ctx context.Context, api API) error
}

// Plan is what an import does: every object, and every setting it does not carry over.
type Plan struct {
	Items []*Item
	Notes []Note
}

// state is what Stashyard has, read before planning.
type state struct {
	repos    map[string]*repo.Repository
	rawRepos map[string]map[string]any
	users    map[string]*iam.User
	groups   map[string]*iam.Group
	targets  map[string]*iam.Target
}

func load(ctx context.Context, api API) (*state, error) {
	st := &state{repos: map[string]*repo.Repository{}, rawRepos: map[string]map[string]any{},
		users: map[string]*iam.User{}, groups: map[string]*iam.Group{}, targets: map[string]*iam.Target{}}
	var repos struct {
		Repositories []json.RawMessage `json:"repositories"`
	}
	if err := api.Do(ctx, "GET", "/api/v1/repositories", nil, &repos); err != nil {
		return nil, fmt.Errorf("list Stashyard repositories: %w", err)
	}
	for _, raw := range repos.Repositories {
		var r repo.Repository
		var m map[string]any
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("list Stashyard repositories: %w", err)
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("list Stashyard repositories: %w", err)
		}
		st.repos[r.Name], st.rawRepos[r.Name] = &r, m
	}
	var users struct {
		Users []*iam.User `json:"users"`
	}
	if err := api.Do(ctx, "GET", "/api/v1/users", nil, &users); err != nil {
		return nil, fmt.Errorf("list Stashyard users: %w", err)
	}
	for _, u := range users.Users {
		st.users[strings.ToLower(u.Username)] = u
	}
	var groups struct {
		Groups []*iam.Group `json:"groups"`
	}
	if err := api.Do(ctx, "GET", "/api/v1/groups", nil, &groups); err != nil {
		return nil, fmt.Errorf("list Stashyard groups: %w", err)
	}
	for _, g := range groups.Groups {
		st.groups[g.Name] = g
	}
	var targets struct {
		Targets []*iam.Target `json:"permissions"`
	}
	if err := api.Do(ctx, "GET", "/api/v1/permissions", nil, &targets); err != nil {
		return nil, fmt.Errorf("list Stashyard permission targets: %w", err)
	}
	for _, t := range targets.Targets {
		st.targets[t.Name] = t
	}
	return st, nil
}

// NewPlan reads what Stashyard has and plans the import of snap. It changes nothing.
func NewPlan(ctx context.Context, api API, snap *Snapshot) (*Plan, error) {
	st, err := load(ctx, api)
	if err != nil {
		return nil, err
	}
	existing := map[string]Existing{}
	for name, r := range st.repos {
		existing[name] = Existing{Format: r.Format, Kind: r.Kind, Replica: r.IsReplica()}
	}
	m := Map(snap, existing)
	p := &Plan{Notes: m.Notes}
	for _, w := range m.users {
		p.Items = append(p.Items, planUser(w, st, p))
	}
	for _, w := range m.groups {
		p.Items = append(p.Items, planGroup(w, st))
	}
	for _, w := range m.repos {
		p.Items = append(p.Items, planRepo(w, st))
	}
	for _, w := range m.targets {
		p.Items = append(p.Items, planTarget(w, st))
	}
	for _, u := range m.Unmapped {
		p.Items = append(p.Items, &Item{Kind: u.Kind, Name: u.Object, Action: Skip, Detail: u.Reason})
	}
	return p, nil
}

func item(kind, name, source string) *Item {
	it := &Item{Kind: kind, Name: name}
	if source != name {
		it.Source = source
	}
	return it
}

func planUser(w *wantUser, st *state, p *Plan) *Item {
	it := item(KindUser, w.username, w.source)
	cur := st.users[w.username]
	if cur == nil {
		it.Action = Create
		details := []string{"local user without a password"}
		if w.admin {
			details = append(details, "admin")
		}
		if w.disabled {
			details = append(details, "disabled")
		}
		it.Detail = strings.Join(details, ", ")
		body := map[string]any{"username": w.username, "email": w.email, "admin": w.admin}
		it.apply = func(ctx context.Context, api API) error {
			if err := api.Do(ctx, "POST", "/api/v1/users", body, nil); err != nil {
				return err
			}
			if w.disabled {
				return api.Do(ctx, "PATCH", "/api/v1/users/"+url.PathEscape(w.username), map[string]any{"disabled": true}, nil)
			}
			return nil
		}
		return it
	}
	if cur.Kind == iam.KindService {
		it.Action, it.Detail = Skip, "a Stashyard service account has this name; left unchanged"
		return it
	}
	patch := map[string]any{}
	var changed []string
	if w.email != "" && w.email != cur.Email {
		patch["email"], changed = w.email, append(changed, "email")
	}
	if w.admin && !cur.Admin {
		patch["admin"], changed = true, append(changed, "admin")
	}
	if !w.admin && cur.Admin {
		p.Notes = append(p.Notes, Note{Kind: KindUser, Object: w.source, Setting: "admin",
			Reason: "the Stashyard user is an admin and stays one: the import does not remove admin rights"})
	}
	if w.disabled && !cur.Disabled {
		patch["disabled"], changed = true, append(changed, "disabled")
	}
	if len(changed) == 0 {
		it.Action = Unchanged
		return it
	}
	it.Action, it.Detail = Update, strings.Join(changed, ", ")
	it.apply = func(ctx context.Context, api API) error {
		return api.Do(ctx, "PATCH", "/api/v1/users/"+url.PathEscape(w.username), patch, nil)
	}
	return it
}

func planGroup(w *wantGroup, st *state) *Item {
	it := item(KindGroup, w.name, w.source)
	cur := st.groups[w.name]
	if cur == nil {
		it.Action = Create
		it.Detail = fmt.Sprintf("%d members", len(w.members))
		body := map[string]any{"name": w.name, "description": w.description, "members": nonNil(w.members),
			"externalNames": []string{}}
		it.apply = func(ctx context.Context, api API) error { return api.Do(ctx, "POST", "/api/v1/groups", body, nil) }
		return it
	}
	var changed []string
	if w.description != cur.Description {
		changed = append(changed, "description")
	}
	members := slices.Clone(cur.Members)
	for _, u := range w.members {
		if !slices.Contains(members, u) {
			members = append(members, u)
		}
	}
	if len(members) != len(cur.Members) {
		changed = append(changed, fmt.Sprintf("members (+%d)", len(members)-len(cur.Members)))
	}
	if len(changed) == 0 {
		it.Action = Unchanged
		return it
	}
	it.Action, it.Detail = Update, strings.Join(changed, ", ")
	// The members by hand are the group's and Artifactory's; SSO and SCIM members, external names and key lifetimes
	// stay as they are.
	body := map[string]any{"description": w.description, "members": nonNil(members), "externalNames": nonNil(cur.ExternalNames)}
	if cur.TokenMaxLifetime != nil {
		body["tokenMaxLifetime"] = cur.TokenMaxLifetime
	}
	if cur.TokenDefaultLifetime != nil {
		body["tokenDefaultLifetime"] = cur.TokenDefaultLifetime
	}
	it.apply = func(ctx context.Context, api API) error {
		return api.Do(ctx, "PUT", "/api/v1/groups/"+url.PathEscape(w.name), body, nil)
	}
	return it
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// asMap is v as a JSON object, without the fields the server sets.
func asMap(v any) map[string]any {
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	delete(m, "createdAt")
	delete(m, "updatedAt")
	if r, ok := m["remote"].(map[string]any); ok {
		delete(r, "passwordSet") // never sent: an absent password keeps the stored one, and the import sets none
	}
	return m
}

// repoField is the value of a managed field of r, for comparing.
func repoField(r *repo.Repository, path string) any {
	l, rc, v := r.Local, r.Remote, r.Virtual
	if l == nil {
		l = &repo.LocalConfig{}
	}
	if rc == nil {
		rc = &repo.RemoteConfig{}
	}
	if v == nil {
		v = &repo.VirtualConfig{}
	}
	switch path {
	case "description":
		return r.Description
	case "local.versionPolicy":
		return l.VersionPolicy
	case "remote.url":
		return rc.URL
	case "remote.offline":
		return rc.Offline
	case "remote.timeout":
		return time.Duration(rc.Timeout)
	case "remote.metadataTTL":
		return time.Duration(rc.MetadataTTL)
	case "remote.include":
		return nonNil(rc.Include)
	case "remote.exclude":
		return nonNil(rc.Exclude)
	case "virtual.members":
		return nonNil(v.Members)
	case "virtual.defaultDeploy":
		return v.DefaultDeploy
	}
	panic("unknown repository field " + path)
}

func planRepo(w *wantRepo, st *state) *Item {
	it := item(KindRepository, w.r.Name, w.source)
	cur := st.repos[w.r.Name]
	if cur == nil {
		it.Action, it.Detail = Create, w.r.Format+" "+string(w.r.Kind)
		body := asMap(&w.r)
		it.apply = func(ctx context.Context, api API) error {
			return api.Do(ctx, "POST", "/api/v1/repositories", body, nil)
		}
		return it
	}
	switch {
	case cur.Kind != w.r.Kind || cur.Format != w.r.Format:
		it.Action = Skip
		it.Detail = fmt.Sprintf("Stashyard has a %s %s repository of this name; Artifactory's is %s %s; left unchanged",
			cur.Format, cur.Kind, w.r.Format, w.r.Kind)
		return it
	case cur.IsReplica():
		it.Action, it.Detail = Skip, "a replica in Stashyard (its home site defines it); left unchanged"
		return it
	}
	var changed []string
	for _, f := range w.managed {
		if !reflect.DeepEqual(repoField(cur, f), repoField(&w.r, f)) {
			changed = append(changed, f)
		}
	}
	if len(changed) == 0 {
		it.Action = Unchanged
		return it
	}
	it.Action, it.Detail = Update, strings.Join(changed, ", ")
	// The repository as Stashyard has it, with the changed fields as Artifactory has them; whatever else is set
	// in Stashyard (cleanup, vulnerability policy, quotas, credentials) stays.
	body := map[string]any{}
	for k, v := range st.rawRepos[w.r.Name] {
		body[k] = v
	}
	delete(body, "createdAt")
	delete(body, "updatedAt")
	want := asMap(&w.r)
	for _, f := range changed {
		section, field, nested := strings.Cut(f, ".")
		if !nested {
			body[section] = want[section]
			continue
		}
		dst, _ := body[section].(map[string]any)
		if dst == nil {
			dst = map[string]any{}
		} else {
			dst = cloneMap(dst)
		}
		src, _ := want[section].(map[string]any)
		if v, ok := src[field]; ok {
			dst[field] = v
		} else {
			delete(dst, field)
		}
		body[section] = dst
	}
	if r, ok := body["remote"].(map[string]any); ok {
		r = cloneMap(r)
		delete(r, "passwordSet")
		delete(r, "password")
		body["remote"] = r
	}
	it.apply = func(ctx context.Context, api API) error {
		return api.Do(ctx, "PUT", "/api/v1/repositories/"+url.PathEscape(w.r.Name), body, nil)
	}
	return it
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func planTarget(w *wantTarget, st *state) *Item {
	it := item(KindPermission, w.t.Name, w.source)
	cur := st.targets[w.t.Name]
	body := asMap(&w.t)
	if cur == nil {
		it.Action = Create
		it.Detail = fmt.Sprintf("%d repositories, %d builds, %d grants", len(w.t.Repositories), len(w.t.Builds), len(w.t.Grants))
		it.apply = func(ctx context.Context, api API) error { return api.Do(ctx, "POST", "/api/v1/permissions", body, nil) }
		return it
	}
	c := *cur
	c.Grants = slices.Clone(cur.Grants)
	for i := range c.Grants {
		c.Grants[i].Actions = slices.Clone(c.Grants[i].Actions)
	}
	normalize(&c)
	var changed []string
	if !slices.Equal(c.Repositories, w.t.Repositories) {
		changed = append(changed, "repositories")
	}
	if !slices.Equal(c.Paths, w.t.Paths) {
		changed = append(changed, "paths")
	}
	if !slices.Equal(c.Builds, w.t.Builds) {
		changed = append(changed, "builds")
	}
	if !grantsEqual(c.Grants, w.t.Grants) {
		changed = append(changed, "grants")
	}
	if len(changed) == 0 {
		it.Action = Unchanged
		return it
	}
	it.Action, it.Detail = Update, strings.Join(changed, ", ")
	it.apply = func(ctx context.Context, api API) error {
		return api.Do(ctx, "PUT", "/api/v1/permissions/"+url.PathEscape(w.t.Name), body, nil)
	}
	return it
}

// ErrFailed means some objects could not be created or updated; the plan's items say which and why.
var ErrFailed = errors.New("some objects were not imported")

// Apply creates and updates what the plan says, in order: users, groups, repositories (virtual ones after their
// members), permission targets. An object that fails is marked failed and the rest go on; the error is then
// ErrFailed.
func (p *Plan) Apply(ctx context.Context, api API) error {
	failed := 0
	for _, it := range p.Items {
		if it.apply == nil {
			continue
		}
		if err := it.apply(ctx, api); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			it.Action, it.Detail = Failed, err.Error()
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%w: %d failed", ErrFailed, failed)
	}
	return nil
}

// Count is how many items have each action.
func (p *Plan) Count() map[Action]int {
	n := map[Action]int{}
	for _, it := range p.Items {
		n[it.Action]++
	}
	return n
}

// Print writes the plan for people: one line per object, then the settings not imported, then a summary. dryRun
// says whether it was applied.
func (p *Plan) Print(w io.Writer, dryRun bool) {
	kinds := map[string]int{KindUser: 0, KindGroup: 1, KindRepository: 2, KindPermission: 3}
	items := slices.Clone(p.Items)
	sort.SliceStable(items, func(i, j int) bool { return kinds[items[i].Kind] < kinds[items[j].Kind] })
	for _, it := range items {
		name := it.Name
		if it.Source != "" {
			name += " (Artifactory: " + it.Source + ")"
		}
		label := string(it.Action)
		if !dryRun && (it.Action == Create || it.Action == Update) {
			label += "d"
		}
		line := fmt.Sprintf("%-10s %-11s %s", label, it.Kind, name)
		if it.Detail != "" {
			line += ": " + it.Detail
		}
		_, _ = fmt.Fprintln(w, oneLine(line))
	}
	if len(p.Notes) > 0 {
		_, _ = fmt.Fprintln(w, "\nSettings not imported:")
		notes := slices.Clone(p.Notes)
		sort.SliceStable(notes, func(i, j int) bool { return kinds[notes[i].Kind] < kinds[notes[j].Kind] })
		for _, n := range notes {
			_, _ = fmt.Fprintln(w, oneLine(fmt.Sprintf("  %s %s: %s: %s", n.Kind, n.Object, n.Setting, n.Reason)))
		}
	}
	c := p.Count()
	verb := map[bool][2]string{true: {"to create", "to update"}, false: {"created", "updated"}}[dryRun]
	summary := fmt.Sprintf("\n%d %s, %d %s, %d unchanged, %d unmapped", c[Create], verb[0], c[Update], verb[1],
		c[Unchanged], c[Skip])
	if c[Failed] > 0 {
		summary += fmt.Sprintf(", %d failed", c[Failed])
	}
	summary += fmt.Sprintf("; %d settings not imported.", len(p.Notes))
	if dryRun {
		summary += " Dry run: nothing was changed."
	}
	_, _ = fmt.Fprintln(w, summary)
}

// oneLine keeps a line to one line of printable text, whatever the names in it hold.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return ' '
		}
		return r
	}, s)
}
