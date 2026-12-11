// SPDX-License-Identifier: Apache-2.0

// Package declarative applies configuration as code: a YAML (or JSON) document listing groups, service accounts,
// repositories, permission targets and keyless CI trust rules (requirements §7.1). Each object is created if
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

	"go.yaml.in/yaml/v3"

	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Document is a configuration-as-code file.
type Document struct {
	Groups          []iam.Group       `json:"groups"`
	ServiceAccounts []ServiceAccount  `json:"serviceAccounts"`
	Repositories    []repo.Repository `json:"repositories"`
	Permissions     []iam.Target      `json:"permissions"`
	CITrust         []iam.TrustRule   `json:"ciTrust"`
}

// ServiceAccount declares a service account.
type ServiceAccount struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	OwnerGroup  string `json:"ownerGroup"`
}

// Result lists what Apply did, as "kind/name" entries.
type Result struct {
	Created []string `json:"created"`
	Updated []string `json:"updated"`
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
}

// Apply applies d in dependency order: groups, service accounts, repositories (virtual ones last), permission
// targets, then trust rules. It stops at the first error; what was applied before it stays applied.
func (a *Applier) Apply(ctx context.Context, d *Document) (*Result, error) {
	res := &Result{Created: []string{}, Updated: []string{}}
	note := func(created bool, kind, name string) {
		if created {
			res.Created = append(res.Created, kind+"/"+name)
		} else {
			res.Updated = append(res.Updated, kind+"/"+name)
		}
	}
	for i := range d.Groups {
		g := d.Groups[i]
		_, err := a.IAM.GetGroup(ctx, g.Name)
		switch {
		case errors.Is(err, iam.ErrNotFound):
			_, err = a.IAM.CreateGroup(ctx, &g)
			note(true, "group", g.Name)
		case err == nil:
			_, err = a.IAM.UpdateGroup(ctx, g.Name, &g)
			note(false, "group", g.Name)
		}
		if err != nil {
			return res, fmt.Errorf("group %s: %w", g.Name, err)
		}
	}
	for _, sa := range d.ServiceAccounts {
		cur, err := a.IAM.GetUser(ctx, sa.Name)
		switch {
		case errors.Is(err, iam.ErrNotFound):
			_, err = a.IAM.CreateUser(ctx, iam.NewUser{Username: sa.Name, DisplayName: sa.DisplayName,
				Kind: iam.KindService, OwnerGroup: sa.OwnerGroup})
			note(true, "serviceAccount", sa.Name)
		case err == nil:
			if cur.Kind != iam.KindService {
				err = fmt.Errorf("%w: %s exists and is not a service account", iam.ErrInvalid, sa.Name)
			} else if cur.OwnerGroup != sa.OwnerGroup {
				err = fmt.Errorf("%w: the owner group of an existing service account cannot change", iam.ErrInvalid)
			} else {
				_, err = a.IAM.UpdateUser(ctx, sa.Name, iam.UserPatch{DisplayName: &sa.DisplayName})
				note(false, "serviceAccount", sa.Name)
			}
		}
		if err != nil {
			return res, fmt.Errorf("service account %s: %w", sa.Name, err)
		}
	}
	// Non-virtual repositories first, so virtual ones can reference them.
	for _, virtual := range []bool{false, true} {
		for i := range d.Repositories {
			r := d.Repositories[i]
			if (r.Kind == repo.Virtual) != virtual {
				continue
			}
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
	return res, nil
}
