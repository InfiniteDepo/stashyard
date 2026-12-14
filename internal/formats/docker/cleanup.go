// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// orphanGrace is how long a layer no manifest references is kept, so that the layers of a push in progress, whose
// manifest comes last, are not cleaned up under it.
const orphanGrace = 24 * time.Hour

// dirUntagged is the folder cleanup rules see untagged image manifests in: <image>/_untagged/<digest>.
const dirUntagged = "_untagged"

// Reasons for what follows a deleted tag.
const (
	reasonManifest = "no remaining tag, index or kept referrer points at this manifest"
	reasonReferrer = "referrer of a deleted manifest"
	reasonLayer    = "no remaining manifest references this blob"
	reasonOrphan   = "no manifest references this blob"
)

func init() {
	cleanup.RegisterPlanner(Name, planCleanup)
	// A remote of Amazon ECR or Azure Container Registry may get its credentials from a cloud identity.
	repo.RegisterFeatures(Name, repo.FeatureCloudAuth)
}

// splitStored splits a stored path into image, folder (_tags, _manifests or _blobs) and name. ok is false for
// paths of another shape.
func splitStored(p string) (image, dir, name string, ok bool) {
	i := strings.Index(p, "/_") // image name components never start with "_", but tags may
	if i <= 0 {
		return "", "", "", false
	}
	rest := p[i+1:]
	j := strings.IndexByte(rest, '/')
	if j < 0 {
		return "", "", "", false
	}
	dir, name = rest[:j], rest[j+1:]
	switch dir {
	case dirTags, dirManifests, dirBlobs:
		if name != "" && !strings.Contains(name, "/") {
			return p[:i], dir, name, true
		}
	}
	return "", "", "", false
}

type imageKey struct{ image, digest string }

// planCleanup plans a cleanup of an image repository (requirements §3.1). Rules apply to tags, which they see as
// <image>/<tag> so image names act as folders, and to untagged manifests nothing else points at, seen as
// <image>/_untagged/<digest>. What the kept tags and manifests reach stays: index children, config and layers,
// referrers of a kept manifest and the subject of a kept referrer. Every other manifest and blob of the image
// goes with the tags that held it, so layers are never deleted directly and never while a manifest uses them.
func planCleanup(p *repo.CleanupPolicy, items []cleanup.Item, external map[int64]string, now time.Time) *cleanup.Plan {
	if p == nil {
		p = &repo.CleanupPolicy{}
	}
	manifests := map[imageKey]*cleanup.Item{}
	metas := map[imageKey]manifestMeta{}
	blobs := map[imageKey]*cleanup.Item{}
	var tags []*cleanup.Item
	var roots []cleanup.Item
	tagTarget := map[int64]imageKey{}
	for i := range items {
		it := &items[i]
		image, dir, name, ok := splitStored(it.Path)
		if !ok {
			roots = append(roots, *it) // not image content: the plain rules apply
			continue
		}
		k := imageKey{image, name}
		switch dir {
		case dirManifests:
			manifests[k] = it
			var m manifestMeta
			if len(it.Meta) > 0 {
				_ = json.Unmarshal(it.Meta, &m)
			}
			metas[k] = m
		case dirBlobs:
			blobs[k] = it
		case dirTags:
			tags = append(tags, it)
			d := it.Digest
			var tm tagMeta
			if len(it.Meta) > 0 && json.Unmarshal(it.Meta, &tm) == nil && tm.Digest != "" {
				d = tm.Digest
			}
			tagTarget[it.ID] = imageKey{image, d}
		}
	}

	tagged := map[imageKey]bool{}
	for _, t := range tags {
		tagged[tagTarget[t.ID]] = true
	}
	inIndex := map[imageKey]bool{}
	referrers := map[imageKey][]imageKey{}
	for k, m := range metas {
		for _, d := range m.Manifests {
			inIndex[imageKey{k.image, d}] = true
		}
		if m.Subject != "" {
			s := imageKey{k.image, m.Subject}
			referrers[s] = append(referrers[s], k)
		}
	}
	// Roots: every tag, and every manifest nothing in the image points at (pushed by digest, left behind by a
	// moved tag, or a referrer whose subject is not here).
	rootKey := map[int64]imageKey{}
	for _, t := range tags {
		image, _, name, _ := splitStored(t.Path)
		r := *t
		r.Path = image + "/" + name
		rootKey[t.ID] = tagTarget[t.ID]
		roots = append(roots, r)
	}
	for _, k := range sortedKeys(manifests) {
		m := metas[k]
		if tagged[k] || inIndex[k] || (m.Subject != "" && manifests[imageKey{k.image, m.Subject}] != nil) {
			continue
		}
		r := *manifests[k]
		r.Path = k.image + "/" + dirUntagged + "/" + k.digest
		rootKey[r.ID] = k
		roots = append(roots, r)
	}

	rootPlan := cleanup.Compute(p, roots, external, now)
	deleted := map[int64]cleanup.Candidate{}
	var out []cleanup.Candidate
	for _, c := range rootPlan.Delete {
		deleted[c.ID] = c
		if _, isRoot := rootKey[c.ID]; !isRoot {
			out = append(out, c)
		}
	}

	// Mark what stays: from kept roots, held or protected manifests and blobs.
	keptM := map[imageKey]bool{}
	keptB := map[imageKey]bool{}
	var mark func(k imageKey)
	mark = func(k imageKey) {
		if keptM[k] || manifests[k] == nil {
			return
		}
		keptM[k] = true
		m := metas[k]
		for _, d := range m.Blobs {
			keptB[imageKey{k.image, d}] = true
		}
		for _, d := range m.Manifests {
			mark(imageKey{k.image, d})
		}
		if m.Subject != "" {
			mark(imageKey{k.image, m.Subject})
		}
		for _, r := range referrers[k] {
			mark(r)
		}
	}
	for id, k := range rootKey {
		if _, gone := deleted[id]; !gone {
			mark(k)
		}
	}
	for k, it := range manifests {
		if it.Hold || external[it.ID] != "" {
			mark(k)
		}
	}
	for k, it := range blobs {
		if it.Hold || external[it.ID] != "" {
			keptB[k] = true
		}
	}

	// Walk from each deleted root, in path order, collecting what only it held.
	type follow struct {
		rule  string
		count int
		bytes int64
	}
	took := map[imageKey]bool{}
	tookB := map[imageKey]bool{}
	var walk func(k imageKey, f *follow, reason string)
	walk = func(k imageKey, f *follow, reason string) {
		it := manifests[k]
		if it == nil || keptM[k] || took[k] {
			return
		}
		took[k] = true
		if _, isRoot := deleted[it.ID]; !isRoot {
			out = append(out, cleanup.Candidate{Item: *it, Rule: f.rule, Reason: reason})
			f.count++
			f.bytes += it.Size
		}
		m := metas[k]
		for _, d := range m.Blobs {
			bk := imageKey{k.image, d}
			if b := blobs[bk]; b != nil && !keptB[bk] && !tookB[bk] {
				tookB[bk] = true
				out = append(out, cleanup.Candidate{Item: *b, Rule: f.rule, Reason: reasonLayer})
				f.count++
				f.bytes += b.Size
			}
		}
		for _, d := range m.Manifests {
			walk(imageKey{k.image, d}, f, reasonManifest)
		}
		for _, r := range referrers[k] {
			walk(r, f, reasonReferrer)
		}
	}
	rootCands := make([]cleanup.Candidate, 0, len(deleted))
	for id, c := range deleted {
		if _, isRoot := rootKey[id]; isRoot {
			rootCands = append(rootCands, c)
		}
	}
	slices.SortFunc(rootCands, func(a, b cleanup.Candidate) int { return strings.Compare(a.Path, b.Path) })
	var tagCands []cleanup.Candidate
	for i := range rootCands {
		c := &rootCands[i]
		f := &follow{rule: c.Rule}
		walk(rootKey[c.ID], f, reasonManifest)
		if f.count > 0 {
			c.Reason = strings.TrimPrefix(c.Reason+fmt.Sprintf("; frees %d manifests and blobs (%d bytes) no kept tag uses", f.count, f.bytes), "; ")
		}
		// Report and delete the stored artifact, not the name the rules saw.
		if _, isTag := tagTarget[c.ID]; isTag {
			c.Path = byID(tags, c.ID).Path
		} else {
			c.Path = manifests[rootKey[c.ID]].Path
		}
		tagCands = append(tagCands, *c)
	}
	out = append(out, tagCands...)

	// Blobs no manifest references, once their push has had time to finish, where a cleanup rule covers the image.
	referenced := map[imageKey]bool{}
	for k, m := range metas {
		for _, d := range m.Blobs {
			referenced[imageKey{k.image, d}] = true
		}
	}
	for _, k := range sortedKeys(blobs) {
		b := blobs[k]
		if keptB[k] || tookB[k] || referenced[k] || now.Sub(b.Updated) < orphanGrace {
			continue
		}
		if rule, label := ruleFor(p, k.image+"/"+dirBlobs+"/"+k.digest); rule != nil && rule.Action == repo.CleanupDelete {
			out = append(out, cleanup.Candidate{Item: *b, Rule: label, Reason: reasonOrphan})
		}
	}

	linkDependencies(out, metas)
	slices.SortFunc(out, func(a, b cleanup.Candidate) int { return strings.Compare(a.Path, b.Path) })
	plan := &cleanup.Plan{Delete: out, Scanned: len(items), KeptForever: rootPlan.KeptForever,
		Protected: rootPlan.Protected, Rules: rootPlan.Rules}
	index := map[string]int{}
	for i := range plan.Rules {
		plan.Rules[i].Artifacts, plan.Rules[i].Bytes = 0, 0
		index[plan.Rules[i].Rule] = i
	}
	for _, c := range out {
		i, ok := index[c.Rule]
		if !ok {
			plan.Rules = append(plan.Rules, cleanup.RuleSummary{Rule: c.Rule, Action: repo.CleanupDelete})
			i = len(plan.Rules) - 1
			index[c.Rule] = i
		}
		plan.Rules[i].Artifacts++
		plan.Rules[i].Bytes += c.Size
		plan.Artifacts++
		plan.Bytes += c.Size
	}
	return plan
}

// linkDependencies records, on each deleted manifest and blob, the deleted tags and manifests that reference it,
// so a run deletes tags first, then manifests from the top down, then blobs, and keeps whatever a skipped delete
// still references.
func linkDependencies(out []cleanup.Candidate, metas map[imageKey]manifestMeta) {
	ids := map[string]int64{}
	for _, c := range out {
		ids[c.Path] = c.ID
	}
	refs := map[int64][]int64{}
	ref := func(from int64, image, dir, digest string) {
		if id, ok := ids[image+"/"+dir+"/"+digest]; ok && id != from {
			refs[id] = append(refs[id], from)
		}
	}
	for _, c := range out {
		image, dir, name, ok := splitStored(c.Path)
		if !ok {
			continue
		}
		switch dir {
		case dirTags:
			d := c.Digest
			var tm tagMeta
			if len(c.Meta) > 0 && json.Unmarshal(c.Meta, &tm) == nil && tm.Digest != "" {
				d = tm.Digest
			}
			ref(c.ID, image, dirManifests, d)
		case dirManifests:
			m := metas[imageKey{image, name}]
			for _, d := range m.Blobs {
				ref(c.ID, image, dirBlobs, d)
			}
			for _, d := range m.Manifests {
				ref(c.ID, image, dirManifests, d)
			}
			if m.Subject != "" {
				ref(c.ID, image, dirManifests, m.Subject)
			}
		}
	}
	for i := range out {
		out[i].DependsOn = refs[out[i].ID]
	}
}

// ruleFor returns the rule that decides for path, and its label.
func ruleFor(p *repo.CleanupPolicy, path string) (*repo.CleanupRule, string) {
	for i := range p.Rules {
		if p.Rules[i].Matches(path) {
			return &p.Rules[i], p.Rules[i].Label(i)
		}
	}
	if p.Default != nil {
		return p.Default, p.Default.Label(-1)
	}
	return nil, ""
}

func byID(items []*cleanup.Item, id int64) *cleanup.Item {
	for _, it := range items {
		if it.ID == id {
			return it
		}
	}
	return nil
}

func sortedKeys(m map[imageKey]*cleanup.Item) []imageKey {
	keys := make([]imageKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b imageKey) int {
		return cmp.Or(strings.Compare(a.image, b.image), strings.Compare(a.digest, b.digest))
	})
	return keys
}
