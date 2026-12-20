// SPDX-License-Identifier: Apache-2.0

// Package declarative applies configuration as code: a YAML (or JSON) document listing users, groups, service
// accounts, repositories, permission targets and keyless CI trust rules (requirements §7.1). Each object is created if
// missing or replaced if present; objects not in the document are left alone. The document uses the same field
// names as the REST API.
package declarative

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/keyvault"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/settings"
)

// Document is a configuration-as-code file.
type Document struct {
	Users           []User           `json:"users"`
	Groups          []iam.Group      `json:"groups"`
	ServiceAccounts []ServiceAccount `json:"serviceAccounts"`
	// ReplicationPeers are the peer sites of cross-site replication (docs/replication.md), applied before the
	// repositories, whose local.replica names them.
	ReplicationPeers []ReplicationPeer `json:"replicationPeers"`
	Repositories     []repo.Repository `json:"repositories"`
	Permissions      []iam.Target      `json:"permissions"`
	CITrust          []iam.TrustRule   `json:"ciTrust"`
	// Settings overrides server-wide settings, as the portal does (package settings).
	Settings *Settings `json:"settings"`
	// ArtifactProperties sets the properties of existing artifacts.
	ArtifactProperties []ArtifactProperties `json:"artifactProperties"`
}

// ArtifactProperties declares every property of one artifact: the artifact's properties are replaced with these.
// Artifacts that do not exist are skipped and listed in Result.Skipped, so a document exported from one server
// applies to another that holds only some of its artifacts.
type ArtifactProperties struct {
	Repository string            `json:"repository"`
	Path       string            `json:"path"`
	Properties map[string]string `json:"properties"`
}

// Settings are the server-wide settings a document may set. Each one set replaces the saved value; one left out
// is unchanged.
type Settings struct {
	VulnerabilityPolicy json.RawMessage `json:"vulnerabilityPolicy"`
	TokenPolicy         json.RawMessage `json:"tokenPolicy"`
	BuildRetention      json.RawMessage `json:"buildRetention"`
}

// ServiceAccount declares a service account.
type ServiceAccount struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	OwnerGroup  string `json:"ownerGroup"`
	// Disabled stops the account's keys and its CI trust rules.
	Disabled bool `json:"disabled,omitempty"`
}

// User declares a person: a local user, or an SSO or LDAP user restored before their next sign-in. It holds no
// secret: a new local user has no password until an admin sets one.
type User struct {
	Username    string `json:"username"`
	DisplayName string `json:"displayName,omitempty"`
	Email       string `json:"email,omitempty"`
	// Source is local (the default), ldap, oidc:<provider>, saml:<provider> or github:<provider>; it cannot
	// change.
	Source string `json:"source,omitempty"`
	// ExternalID is the user's id at the identity provider; required for SSO and LDAP users.
	ExternalID string `json:"externalId,omitempty"`
	Admin      bool   `json:"admin,omitempty"`
	Disabled   bool   `json:"disabled,omitempty"`
}

// ReplicationPeer declares a peer site. For a peer this site replicates from, url, key and linkKey connect to it.
// The key and link key may each be given inline, as a keyvault: reference, or with keyFile or linkKeyFile; references
// and files are read only in the server's own apply file (apply.file), not in a document sent to the API. Left out, a
// stored key or link key stays. A link key that differs from the stored one becomes the next link key (a rotation).
type ReplicationPeer struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	URL         string `json:"url,omitempty"`
	CACert      string `json:"caCert,omitempty"`
	CertSHA256  string `json:"certSha256,omitempty"`
	Key         string `json:"key,omitempty"`
	KeyFile     string `json:"keyFile,omitempty"`
	LinkKey     string `json:"linkKey,omitempty"`
	LinkKeyFile string `json:"linkKeyFile,omitempty"`
}

// Peers stores replication peers (replication.Service, through the app: this package cannot import it). PutPeer
// takes a peer whose key and link key are resolved (no files or references), and reports whether it created the
// peer and how its link keys changed: "create", "rotate" or "".
type Peers interface {
	PutPeer(ctx context.Context, p ReplicationPeer, by string) (created bool, linkKeyChange string, err error)
}

// Result lists what Apply did, as "kind/name" entries.
type Result struct {
	Created []string `json:"created"`
	Updated []string `json:"updated"`
	// Skipped lists artifactProperties entries whose artifact does not exist.
	Skipped []string `json:"skipped,omitempty"`
	// Warnings are declarations not applied in full, such as a user SCIM disabled whom the document declares
	// enabled.
	Warnings []string `json:"warnings,omitempty"`
}

// ErrInvalid wraps problems with the document itself.
var ErrInvalid = errors.New("invalid configuration document")

// Parse decodes a YAML or JSON document strictly: unknown fields are errors.
func Parse(data []byte) (*Document, error) {
	var generic any
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&generic); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if generic == nil {
		return &Document{}, nil
	}
	b, err := json.Marshal(generic)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	jd := json.NewDecoder(bytes.NewReader(b))
	jd.DisallowUnknownFields()
	var d Document
	if err := jd.Decode(&d); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return &d, nil
}

// Applier applies documents to the stores.
type Applier struct {
	IAM   *iam.Store
	Repos *repo.Store
	// Settings saves the document's settings; a document with settings is refused without it.
	Settings *settings.Store
	// Artifacts sets artifact properties; documents with artifactProperties need it.
	Artifacts *artifact.Store
	// Replication stores replication peers; documents with replicationPeers need it.
	Replication Peers
	// Secret reads a secret reference: a file (keyFile, linkKeyFile) or a keyvault: reference. Nil refuses them, as
	// for documents sent to the API, which must not read the server's files.
	Secret func(ctx context.Context, file, ref string) (string, error)
	// Audit records a changed setting, with the value before and after, and changed artifact properties, like a
	// change in the portal.
	Audit func(ctx context.Context, actor, action, target string, details map[string]any)
}

// Apply applies d in dependency order: groups (without their members), users and service accounts, group
// members, repositories (virtual ones last), permission targets, trust rules, settings, then artifact properties.
// It stops at the first error; what was applied before it stays applied. actor names who applied it, for the audit
// log.
func (a *Applier) Apply(ctx context.Context, d *Document, actor string) (*Result, error) {
	res := &Result{Created: []string{}, Updated: []string{}}
	order, err := repositoryOrder(d.Repositories)
	if err != nil {
		return res, err // before anything is applied
	}
	sets, err := a.settings(d)
	if err != nil {
		return res, err // before anything is applied
	}
	note := func(created bool, kind, name string) {
		if created {
			res.Created = append(res.Created, kind+"/"+name)
		} else {
			res.Updated = append(res.Updated, kind+"/"+name)
		}
	}
	// Groups come first, empty when new, as service accounts need their owner group; their members, which may be
	// service accounts or users of the document, are set once those exist.
	newGroups := map[string]bool{}
	for i := range d.Groups {
		g := d.Groups[i]
		_, err := a.IAM.GetGroup(ctx, g.Name)
		if errors.Is(err, iam.ErrNotFound) {
			g.Members = nil
			_, err = a.IAM.CreateGroup(ctx, &g)
			newGroups[g.Name] = true
		}
		if err != nil {
			return res, fmt.Errorf("group %s: %w", g.Name, err)
		}
	}
	for _, u := range d.Users {
		created, err := a.applyUser(ctx, u, actor, res)
		if err != nil {
			return res, fmt.Errorf("user %s: %w", u.Username, err)
		}
		note(created, "user", strings.ToLower(u.Username))
	}
	for _, sa := range d.ServiceAccounts {
		cur, err := a.IAM.GetUser(ctx, sa.Name)
		switch {
		case errors.Is(err, iam.ErrNotFound):
			_, err = a.IAM.CreateUser(ctx, iam.NewUser{Username: sa.Name, DisplayName: sa.DisplayName,
				Kind: iam.KindService, OwnerGroup: sa.OwnerGroup})
			if err == nil && sa.Disabled {
				_, err = a.IAM.UpdateUser(ctx, sa.Name, iam.UserPatch{Disabled: &sa.Disabled})
			}
			note(true, "serviceAccount", sa.Name)
		case err == nil:
			if cur.Kind != iam.KindService {
				err = fmt.Errorf("%w: %s exists and is not a service account", iam.ErrInvalid, sa.Name)
			} else if cur.OwnerGroup != sa.OwnerGroup {
				err = fmt.Errorf("%w: the owner group of an existing service account cannot change", iam.ErrInvalid)
			} else {
				_, err = a.IAM.UpdateUser(ctx, sa.Name, iam.UserPatch{DisplayName: &sa.DisplayName, Disabled: &sa.Disabled})
				note(false, "serviceAccount", sa.Name)
			}
		}
		if err != nil {
			return res, fmt.Errorf("service account %s: %w", sa.Name, err)
		}
	}
	for i := range d.Groups {
		g := d.Groups[i]
		if _, err := a.IAM.UpdateGroup(ctx, g.Name, &g); err != nil {
			return res, fmt.Errorf("group %s: %w", g.Name, err)
		}
		note(newGroups[g.Name], "group", g.Name)
	}
	for _, p := range d.ReplicationPeers {
		created, err := a.applyPeer(ctx, p, actor)
		if err != nil {
			return res, fmt.Errorf("replication peer %s: %w", p.Name, err)
		}
		note(created, "replicationPeer", p.Name)
	}
	for _, i := range order {
		r := d.Repositories[i]
		_, err := a.Repos.Get(ctx, r.Name)
		switch {
		case errors.Is(err, repo.ErrNotFound):
			_, err = a.Repos.Create(ctx, &r)
			note(true, "repository", r.Name)
		case err == nil:
			_, err = a.Repos.Update(ctx, r.Name, &r)
			note(false, "repository", r.Name)
		}
		if err != nil {
			return res, fmt.Errorf("repository %s: %w", r.Name, err)
		}
	}
	for i := range d.Permissions {
		t := d.Permissions[i]
		_, err := a.IAM.GetTarget(ctx, t.Name)
		switch {
		case errors.Is(err, iam.ErrNotFound):
			_, err = a.IAM.CreateTarget(ctx, &t)
			note(true, "permission", t.Name)
		case err == nil:
			_, err = a.IAM.UpdateTarget(ctx, t.Name, &t)
			note(false, "permission", t.Name)
		}
		if err != nil {
			return res, fmt.Errorf("permission target %s: %w", t.Name, err)
		}
	}
	for i := range d.CITrust {
		t := d.CITrust[i]
		_, err := a.IAM.GetTrustRule(ctx, t.Name)
		created := errors.Is(err, iam.ErrNotFound)
		if err != nil && !created {
			return res, err
		}
		if _, err := a.IAM.PutTrustRule(ctx, &t); err != nil {
			return res, fmt.Errorf("ci trust rule %s: %w", t.Name, err)
		}
		note(created, "ciTrust", t.Name)
	}
	for _, s := range sets {
		before, err := a.Settings.Get(s.key)
		if err != nil {
			return res, err
		}
		changed, err := a.Settings.Put(ctx, s.key, s.value, actor+" (config as code)")
		if err != nil {
			return res, fmt.Errorf("setting %s: %w", s.key, err)
		}
		if !changed {
			continue // already saved with this value: neither written nor audited
		}
		after, _ := a.Settings.Get(s.key)
		if a.Audit != nil {
			a.Audit(ctx, actor, "settings.update", s.key, map[string]any{"before": before.Value, "after": after.Value,
				"via": "config as code"})
		}
		note(before.Source == settings.SourceConfig, "setting", s.key)
	}
	for _, ap := range d.ArtifactProperties {
		name := "artifactProperties/" + ap.Repository + "/" + ap.Path
		if a.Artifacts == nil {
			return res, fmt.Errorf("%w: artifactProperties cannot be applied here", ErrInvalid)
		}
		r, err := a.Repos.Get(ctx, ap.Repository)
		if errors.Is(err, repo.ErrNotFound) {
			res.Skipped = append(res.Skipped, name)
			continue
		}
		if err != nil {
			return res, fmt.Errorf("artifact properties %s/%s: %w", ap.Repository, ap.Path, err)
		}
		props := ap.Properties
		if props == nil {
			props = map[string]string{}
		}
		change, err := a.Artifacts.SetProperties(ctx, r.ID, ap.Path, props)
		if errors.Is(err, artifact.ErrNotFound) {
			res.Skipped = append(res.Skipped, name)
			continue
		}
		if err != nil {
			return res, fmt.Errorf("artifact properties %s/%s: %w", ap.Repository, ap.Path, err)
		}
		if !change.Empty() {
			res.Updated = append(res.Updated, name)
			if a.Audit != nil {
				a.Audit(ctx, actor, "artifact.properties", ap.Repository+"/"+ap.Path,
					map[string]any{"set": change.Set, "removed": change.Removed, "via": "config as code"})
			}
		}
	}
	return res, nil
}

type setting struct {
	key   string
	value any
}

// settings validates the document's settings.
func (a *Applier) settings(d *Document) ([]setting, error) {
	if d.Settings == nil {
		return nil, nil
	}
	var out []setting
	for _, s := range []struct {
		key string
		raw json.RawMessage
	}{{settings.VulnerabilityPolicy, d.Settings.VulnerabilityPolicy}, {settings.TokenPolicy, d.Settings.TokenPolicy},
		{settings.BuildRetention, d.Settings.BuildRetention}} {
		if len(s.raw) == 0 || string(s.raw) == "null" {
			continue
		}
		v, err := settings.Decode(s.key, s.raw)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		out = append(out, setting{s.key, v})
	}
	if len(out) > 0 && a.Settings == nil {
		return nil, fmt.Errorf("%w: settings cannot be applied here", ErrInvalid)
	}
	return out, nil
}

// applyUser creates u, or updates its profile, admin and disabled flags; it reports whether it created it. A
// user's kind, source and external id cannot change, and a password is never set here. A user SCIM disabled stays
// disabled: only SCIM or an admin enables them again, or every apply (at each start, with apply.file) would undo
// the identity provider's decision. That is noted in res.Warnings and the audit log.
func (a *Applier) applyUser(ctx context.Context, u User, actor string, res *Result) (bool, error) {
	if u.Source == "" {
		u.Source = iam.SourceLocal
	}
	switch {
	case !iam.ValidSource(u.Source):
		return false, fmt.Errorf("%w: source must be local, ldap, oidc:<provider>, saml:<provider> or github:<provider>", iam.ErrInvalid)
	case u.Source == iam.SourceLocal && u.ExternalID != "":
		return false, fmt.Errorf("%w: local users have no externalId", iam.ErrInvalid)
	case u.Source != iam.SourceLocal && u.ExternalID == "":
		return false, fmt.Errorf("%w: %s users need an externalId", iam.ErrInvalid, u.Source)
	}
	cur, err := a.IAM.GetUser(ctx, u.Username)
	created := errors.Is(err, iam.ErrNotFound)
	switch {
	case created && u.Source == iam.SourceLocal:
		_, err = a.IAM.CreateUser(ctx, iam.NewUser{Username: u.Username, DisplayName: u.DisplayName, Email: u.Email})
	case created:
		_, err = a.IAM.CreateExternalUser(ctx, iam.ExternalIdentity{Source: u.Source, ExternalID: u.ExternalID,
			Username: u.Username, DisplayName: u.DisplayName, Email: u.Email})
	case err != nil:
	case cur.Kind != iam.KindUser:
		err = fmt.Errorf("%w: %s exists and is a service account; declare it under serviceAccounts", iam.ErrInvalid, u.Username)
	case cur.Source != u.Source || cur.Subject != u.ExternalID:
		err = fmt.Errorf("%w: %s exists with another source or externalId, which cannot change", iam.ErrInvalid, u.Username)
	}
	// UpdateUser refuses to leave no enabled admin, under the lock the users API and SCIM take too.
	if err != nil {
		return false, err
	}
	if !created && !u.Disabled && cur.SCIM != nil && cur.SCIM.DisabledAt != nil {
		u.Disabled = true
		msg := fmt.Sprintf("user %s: SCIM provider %s disabled the user; configuration as code does not enable them again "+
			"(SCIM or an admin can)", cur.Username, cur.SCIM.Provider)
		res.Warnings = append(res.Warnings, msg)
		if a.Audit != nil {
			a.Audit(ctx, actor, "user.enable-refused", cur.Username, map[string]any{"via": "config as code",
				"reason": "disabled by SCIM", "provider": cur.SCIM.Provider})
		}
	}
	_, warnings, err := a.IAM.UpdateUserWithWarnings(ctx, u.Username, iam.UserPatch{DisplayName: &u.DisplayName,
		Email: &u.Email, Admin: &u.Admin, Disabled: &u.Disabled})
	for _, w := range warnings {
		res.Warnings = append(res.Warnings, "user "+u.Username+": "+w)
	}
	return created, err
}

// applyPeer creates or replaces a replication peer, reading its key and link key from their references.
func (a *Applier) applyPeer(ctx context.Context, p ReplicationPeer, actor string) (bool, error) {
	if a.Replication == nil {
		return false, fmt.Errorf("%w: replicationPeers cannot be applied here", ErrInvalid)
	}
	secret := func(field, inline, file string) (string, error) {
		switch {
		case inline != "" && file != "":
			return "", fmt.Errorf("%w: give %s or %sFile, not both", ErrInvalid, field, field)
		case file == "" && !keyvault.IsReference(inline):
			return inline, nil
		case a.Secret == nil:
			return "", fmt.Errorf("%w: %s: files and keyvault: references are read only in the server's apply file "+
				"(apply.file)", ErrInvalid, field)
		}
		return a.Secret(ctx, file, inline)
	}
	key, err := secret("key", p.Key, p.KeyFile)
	if err != nil {
		return false, err
	}
	link, err := secret("linkKey", p.LinkKey, p.LinkKeyFile)
	if err != nil {
		return false, err
	}
	p.Key, p.KeyFile, p.LinkKey, p.LinkKeyFile = key, "", link, ""
	created, change, err := a.Replication.PutPeer(ctx, p, actor+" (config as code)")
	if err != nil {
		return false, err
	}
	if a.Audit != nil {
		action := "replication.peer.update"
		if created {
			action = "replication.peer.create"
		}
		a.Audit(ctx, actor, action, p.Name, map[string]any{"url": p.URL, "keyChanged": key != "",
			"via": "config as code"})
		if change != "" {
			a.Audit(ctx, actor, "replication.link_key."+change, p.Name, map[string]any{"via": "config as code"})
		}
	}
	return created, nil
}

// repositoryOrder returns the order to apply repositories in: local and remote ones first, in document order, then
// virtual ones with every member the document declares before them, so a virtual repository can include another.
// A cycle among the document's virtual repositories, or a name declared twice, is an error.
func repositoryOrder(rs []repo.Repository) ([]int, error) {
	index := make(map[string]int, len(rs))
	for i, r := range rs {
		if _, dup := index[r.Name]; dup {
			return nil, fmt.Errorf("%w: repository %s is declared twice", ErrInvalid, r.Name)
		}
		index[r.Name] = i
	}
	order := make([]int, 0, len(rs))
	for i, r := range rs {
		if r.Kind != repo.Virtual {
			order = append(order, i)
		}
	}
	const (
		unvisited = iota
		visiting
		done
	)
	state := make([]int, len(rs))
	var visit func(i int, path []string) error
	visit = func(i int, path []string) error {
		switch state[i] {
		case done:
			return nil
		case visiting:
			return fmt.Errorf("%w: virtual repositories include each other: %s", ErrInvalid,
				strings.Join(append(path, rs[i].Name), " -> "))
		}
		state[i] = visiting
		if rs[i].Virtual != nil {
			for _, m := range rs[i].Virtual.Members {
				if j, ok := index[m]; ok && rs[j].Kind == repo.Virtual {
					if err := visit(j, append(path, rs[i].Name)); err != nil {
						return err
					}
				}
			}
		}
		state[i] = done
		order = append(order, i)
		return nil
	}
	for i, r := range rs {
		if r.Kind == repo.Virtual {
			if err := visit(i, nil); err != nil {
				return nil, err
			}
		}
	}
	return order, nil
}
