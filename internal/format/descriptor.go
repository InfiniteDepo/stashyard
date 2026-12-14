// SPDX-License-Identifier: Apache-2.0

package format

import "github.com/infinitedepo/stashyard/internal/repo"

// UploadKind is how the portal uploads a file to a repository of a format.
type UploadKind string

const (
	// UploadPath stores the file at a path: PUT /<format>/<repo>/<prefix>/<folder>/<file>.
	UploadPath UploadKind = "path"
	// UploadPost posts the file to the format's publish endpoint, which names it from the package.
	UploadPost UploadKind = "post"
	// UploadClient means the portal does not upload: only the format's own client publishes packages correctly.
	UploadClient UploadKind = "client"
)

// FolderField is the folder the portal asks for with a path upload: what it means, an example, and whether it is
// required.
type FolderField struct {
	Label       string `json:"label"`
	Hint        string `json:"hint"`
	Placeholder string `json:"placeholder,omitempty"`
	Required    bool   `json:"required,omitempty"`
	// Segments is the number of folders the field must have, if fixed (2 for "<branch>/<repository>").
	Segments int `json:"segments,omitempty"`
}

// UploadPlan tells the portal how to upload files to a repository of a format.
type UploadPlan struct {
	Kind UploadKind `json:"kind"`
	// Accept lists the file extensions accepted (lower case, with the dot); empty for any file.
	Accept []string `json:"accept"`
	// Folder is the folder field of a path upload; nil uploads to Prefix (or the top level).
	Folder *FolderField `json:"folder,omitempty"`
	// Prefix is prepended to the folder in a path upload's path.
	Prefix string `json:"prefix,omitempty"`
	// Endpoint is a post upload's path under /<format>/<repo>/.
	Endpoint string `json:"endpoint,omitempty"`
	Note     string `json:"note,omitempty"`
	// Tool and Why name, for UploadClient, the client that publishes packages and why the portal does not.
	Tool string `json:"tool,omitempty"`
	Why  string `json:"why,omitempty"`
}

// Uploader is implemented by every format: how the portal uploads to its repositories.
type Uploader interface {
	UploadPlan() UploadPlan
}

// Ecosystemer is implemented by every format: the OSV ecosystems its packages are checked against and ordered in,
// which the format registers with vuln.RegisterEcosystem at init time. Formats whose packages have no ecosystem
// return none.
type Ecosystemer interface {
	Ecosystems() []string
}

// Descriptor describes a format to the portal and API clients.
type Descriptor struct {
	Name   string     `json:"name"`
	Upload UploadPlan `json:"upload"`
	// Ecosystems are the OSV ecosystems of the format's packages.
	Ecosystems []string `json:"ecosystems"`
	// Features are the format-specific repository settings and operations its repositories have
	// (repo.RegisterFeatures), e.g. "local.versionPolicy".
	Features []repo.Feature `json:"features"`
	// Distribution describes the distribution setting, for formats whose repositories have one
	// (repo.RegisterDistributions).
	Distribution *DistributionSetting `json:"distribution,omitempty"`
}

// DistributionSetting describes a format's distribution setting to the portal.
type DistributionSetting struct {
	// Example is an example setting, e.g. "debian:12 or ubuntu:22.04".
	Example string `json:"example"`
	// Note, if set, qualifies what the setting is for.
	Note string `json:"note,omitempty"`
}

// Describe returns the descriptor of a registered format.
func Describe(name string) (Descriptor, bool) {
	mu.RLock()
	f, ok := registry[name]
	mu.RUnlock()
	if !ok {
		return Descriptor{}, false
	}
	d := Descriptor{Name: name, Ecosystems: []string{},
		Upload: UploadPlan{Kind: UploadClient, Tool: "the format's client", Why: "this format needs its own client"}}
	if u, ok := f.(Uploader); ok {
		d.Upload = u.UploadPlan()
	}
	if d.Upload.Accept == nil {
		d.Upload.Accept = []string{}
	}
	if e, ok := f.(Ecosystemer); ok && e.Ecosystems() != nil {
		d.Ecosystems = e.Ecosystems()
	}
	d.Features = repo.Features(name)
	if ds, ok := repo.FormatDistributions(name); ok {
		d.Distribution = &DistributionSetting{Example: ds.Example, Note: ds.Note}
	}
	return d, true
}
