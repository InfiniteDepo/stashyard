// SPDX-License-Identifier: Apache-2.0

package artifactoryimport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// Actions. The import only ever creates: an object Stashyard has already is never changed.
const (
	Create Action = "create"
	// Unchanged is an object Stashyard has already, the same as the import would create it (from an earlier run).
	Unchanged Action = "unchanged"
	// NotImported is an object the import leaves out: one Stashyard has already and that differs, or one that
	// cannot be mapped without granting, fetching or enabling more than Artifactory does.
	NotImported Action = "not imported"
	Failed      Action = "failed"
)

// Item is one object of a plan.
type Item struct {
	Kind string
	// Name is the Stashyard name; Source the Artifactory name, when it differs.
	Name, Source string
	Action       Action
	// Detail says what is created, why the object is not imported, or why it failed.
	Detail string
	// create sends a POST with body to path.
	path string
	body any
}

// Plan is what an import does: every object, and every setting it does not carry over.
type Plan struct {
	Items []*Item
	Notes []Note
}

// state is what Stashyard has, read before planning.
type state struct {
	repos   map[string]*repo.Repository
	users   map[string]*iam.User
	groups  map[string]*iam.Group
	targets map[string]*iam.Target
}

func load(ctx context.Context, api API) (*state, error) {
	st := &state{repos: map[string]*repo.Repository{}, users: map[string]*iam.User{}, groups: map[string]*iam.Group{},
		targets: map[string]*iam.Target{}}
	var repos struct {
		Repositories []*repo.Repository `json:"repositories"`
	}
	if err := api.Do(ctx, "GET", "/api/v1/repositories", nil, &repos); err != nil {
		return nil, fmt.Errorf("list Stashyard repositories: %w", err)
	}
	for _, r := range repos.Repositories {
		st.repos[strings.ToLower(r.Name)] = r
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
		st.groups[strings.ToLower(g.Name)] = g
	}
	var targets struct {
		Targets []*iam.Target `json:"permissions"`
	}
	if err := api.Do(ctx, "GET", "/api/v1/permissions", nil, &targets); err != nil {
		return nil, fmt.Errorf("list Stashyard permission targets: %w", err)
	}
	for _, t := range targets.Targets {
		st.targets[strings.ToLower(t.Name)] = t
	}
	return st, nil
}

// NewPlan reads what Stashyard has and plans the import of snap. It changes nothing.
func NewPlan(ctx context.Context, api API, snap *Snapshot, opts Options) (*Plan, error) {
	st, err := load(ctx, api)
	if err != nil {
		return nil, err
	}
	p := &Plan{}
	b := &builder{ctx: ctx, plan: p, st: st, opts: opts, users: map[string]string{}, groups: map[string]string{},
		repos: map[string]imported{}, userGroups: map[string][]string{}}
	for _, name := range snap.Missing {
		kind, obj, _ := strings.Cut(name, "/")
		b.notImported(kind, obj, "", "listed by Artifactory but not found when read")
	}
	b.mapUsers(snap.Users)
	b.mapGroups(snap.Groups)
	b.mapRepos(snap.Repositories)
	b.mapTargets(snap.Permissions)
	return p, nil
}

func item(kind, name, source string) *Item {
	it := &Item{Kind: kind, Name: name}
	if source != name {
		it.Source = source
	}
	return it
}

// existing is the item for an object Stashyard has already: unchanged if it is what the import would create, else
// not imported.
func existing(it *Item, same bool, what string) *Item {
	if same {
		it.Action = Unchanged
	} else {
		it.Action, it.Detail = NotImported, "a "+what+" with this name already exists in Stashyard"
	}
	return it
}

func planUser(w *wantUser, st *state) *Item {
	it := item(KindUser, w.username, w.source)
	if cur := st.users[w.username]; cur != nil {
		return existing(it, cur.Kind == iam.KindUser && cur.Source == iam.SourceLocal && cur.Email == w.email &&
			cur.Admin == w.admin && !cur.Disabled, "user")
	}
	it.Action, it.Detail = Create, "local user without a password"
	if w.admin {
		it.Detail += ", admin"
	}
	it.path, it.body = "/api/v1/users", map[string]any{"username": w.username, "email": w.email, "admin": w.admin}
	return it
}

func planGroup(w *wantGroup, st *state) *Item {
	it := item(KindGroup, w.name, w.source)
	if cur := st.groups[w.name]; cur != nil {
		members := slices.Clone(cur.Members)
		sort.Strings(members)
		return existing(it, cur.Description == w.description && slices.Equal(members, w.members) &&
			len(cur.ExternalNames) == 0 && cur.SCIM == nil && cur.TokenMaxLifetime == nil && cur.TokenDefaultLifetime == nil, "group")
	}
	it.Action, it.Detail = Create, fmt.Sprintf("%d members", len(w.members))
	it.path, it.body = "/api/v1/groups", map[string]any{"name": w.name, "description": w.description, "members": w.members,
		"externalNames": []string{}}
	return it
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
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
	if cur := st.repos[w.r.Name]; cur != nil {
		same := cur.Kind == w.r.Kind && cur.Format == w.r.Format && !cur.IsReplica()
		for _, f := range w.managed {
			same = same && reflect.DeepEqual(repoField(cur, f), repoField(&w.r, f))
		}
		return existing(it, same, "repository")
	}
	it.Action, it.Detail = Create, w.r.Format+" "+string(w.r.Kind)
	// The body is built from the mapped repository alone: it never holds a username or password.
	b, _ := json.Marshal(&w.r)
	var body map[string]any
	_ = json.Unmarshal(b, &body)
	delete(body, "createdAt")
	delete(body, "updatedAt")
	if r, ok := body["remote"].(map[string]any); ok {
		delete(r, "passwordSet")
		delete(r, "password")
		delete(r, "username")
	}
	it.path, it.body = "/api/v1/repositories", body
	return it
}

func planTarget(w *wantTarget, st *state) *Item {
	it := item(KindPermission, w.t.Name, w.source)
	if cur := st.targets[w.t.Name]; cur != nil {
		c := *cur
		c.Grants = slices.Clone(cur.Grants)
		for i := range c.Grants {
			c.Grants[i].Actions = slices.Clone(c.Grants[i].Actions)
		}
		normalize(&c)
		return existing(it, slices.Equal(c.Repositories, w.t.Repositories) && slices.Equal(c.Paths, w.t.Paths) &&
			slices.Equal(c.Builds, w.t.Builds) && grantsEqual(c.Grants, w.t.Grants), "permission target")
	}
	it.Action = Create
	it.Detail = fmt.Sprintf("%d repositories, %d builds, %d grants", len(w.t.Repositories), len(w.t.Builds), len(w.t.Grants))
	it.path, it.body = "/api/v1/permissions", map[string]any{"name": w.t.Name, "repositories": w.t.Repositories,
		"paths": w.t.Paths, "builds": w.t.Builds, "grants": w.t.Grants}
	return it
}

// ErrFailed means some objects could not be created; the plan's items say which and why.
var ErrFailed = errors.New("some objects failed")

// ErrNotImported means some objects are not imported; the plan's "Not imported" section says which and why.
var ErrNotImported = errors.New("some objects were not imported")

// Apply creates what the plan says, in order: users, groups, repositories (virtual ones after their members),
// permission targets. It only creates (POST): an object made in Stashyard since the plan is refused by the server,
// never replaced. An object that fails is marked failed and the rest go on; the error is then ErrFailed.
func (p *Plan) Apply(ctx context.Context, api API) error {
	failed := 0
	for _, it := range p.Items {
		if it.Action != Create {
			continue
		}
		if err := api.Do(ctx, "POST", it.path, it.body, nil); err != nil {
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

// Result is the error a finished run reports: ErrFailed if objects failed, else ErrNotImported if objects are not
// imported, else nil.
func (p *Plan) Result() error {
	c := p.Count()
	switch {
	case c[Failed] > 0:
		return fmt.Errorf("%w: %d failed, %d not imported", ErrFailed, c[Failed], c[NotImported])
	case c[NotImported] > 0:
		return fmt.Errorf("%w: %d (see \"Not imported\")", ErrNotImported, c[NotImported])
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

var kindOrder = map[string]int{KindUser: 0, KindGroup: 1, KindRepository: 2, KindPermission: 3}

func itemName(it *Item) string {
	if it.Source != "" {
		return it.Name + " (Artifactory: " + it.Source + ")"
	}
	return it.Name
}

// Print writes the plan for people: one line per object created, unchanged or failed; the objects not imported;
// the settings not carried over; a summary. dryRun says whether it was applied.
func (p *Plan) Print(w io.Writer, dryRun bool) {
	items := slices.Clone(p.Items)
	sort.SliceStable(items, func(i, j int) bool { return kindOrder[items[i].Kind] < kindOrder[items[j].Kind] })
	var skipped []*Item
	for _, it := range items {
		if it.Action == NotImported {
			skipped = append(skipped, it)
			continue
		}
		label := string(it.Action)
		if !dryRun && it.Action == Create {
			label = "created"
		}
		line := fmt.Sprintf("%-10s %-11s %s", label, it.Kind, itemName(it))
		if it.Detail != "" {
			line += ": " + it.Detail
		}
		_, _ = fmt.Fprintln(w, oneLine(line))
	}
	if len(skipped) > 0 {
		_, _ = fmt.Fprintln(w, "\nNot imported:")
		for _, it := range skipped {
			_, _ = fmt.Fprintln(w, oneLine(fmt.Sprintf("  %s %s: %s", it.Kind, itemName(it), it.Detail)))
		}
	}
	if len(p.Notes) > 0 {
		_, _ = fmt.Fprintln(w, "\nSettings not imported:")
		notes := slices.Clone(p.Notes)
		sort.SliceStable(notes, func(i, j int) bool { return kindOrder[notes[i].Kind] < kindOrder[notes[j].Kind] })
		for _, n := range notes {
			_, _ = fmt.Fprintln(w, oneLine(fmt.Sprintf("  %s %s: %s: %s", n.Kind, n.Object, n.Setting, n.Reason)))
		}
	}
	c := p.Count()
	verb := "created"
	if dryRun {
		verb = "to create"
	}
	summary := fmt.Sprintf("\n%d %s, %d unchanged, %d not imported", c[Create], verb, c[Unchanged], c[NotImported])
	if c[Failed] > 0 {
		summary += fmt.Sprintf(", %d failed", c[Failed])
	}
	summary += fmt.Sprintf("; %d settings not imported.", len(p.Notes))
	if dryRun {
		summary += " Dry run: nothing was changed."
	}
	_, _ = fmt.Fprintln(w, summary)
}

// oneLine keeps a line to one line of printable text, whatever the names in it hold: control and format characters
// (such as bidirectional overrides) become spaces.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			return ' '
		}
		return r
	}, s)
}
