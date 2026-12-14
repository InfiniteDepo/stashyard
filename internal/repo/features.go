// SPDX-License-Identifier: Apache-2.0

package repo

import (
	"slices"
	"strings"
	"sync"
)

// Feature is a repository setting or operation that applies to some formats only. Formats register the ones their
// repositories have (RegisterFeatures) at init time, so this package names no format: a setting a format does not
// register is refused for its repositories.
type Feature string

const (
	// FeatureVersionPolicy is local.versionPolicy: the repository accepts releases, snapshots or both.
	FeatureVersionPolicy Feature = "local.versionPolicy"
	// FeatureExportTargets is local.exportTargets: uploaded files are copied to Azure Blob containers or S3 buckets.
	FeatureExportTargets Feature = "local.exportTargets"
	// FeatureCloudAuth is remote.cloudAuth: the upstream's credentials come from a cloud identity.
	FeatureCloudAuth Feature = "remote.cloudAuth"
	// FeatureSumdbKeys is remote.sumdbKeys: verifier keys of the checksum databases a remote proxies. The server
	// accepts the setting for any remote; the feature tells the portal which formats show it.
	FeatureSumdbKeys Feature = "remote.sumdbKeys"
	// FeaturePromotion means build promotion may copy or move the repository's artifacts: copying the stored files
	// is all a promotion of them needs (no tags, metadata or indexes to update).
	FeaturePromotion Feature = "promotion"
)

var (
	featureMu sync.RWMutex
	features  = map[string]map[Feature]bool{}
)

// RegisterFeatures records the features a format's repositories have. Formats call it at init time. It panics on
// a feature registered twice for a format, which is a programming error.
func RegisterFeatures(format string, fs ...Feature) {
	featureMu.Lock()
	defer featureMu.Unlock()
	if format == "" {
		panic("repository features registered without a format")
	}
	m := features[format]
	if m == nil {
		m = map[Feature]bool{}
		features[format] = m
	}
	for _, f := range fs {
		if m[f] {
			panic("repository feature registered twice: " + format + " " + string(f))
		}
		m[f] = true
	}
}

// HasFeature reports whether a format's repositories have a feature (RegisterFeatures).
func HasFeature(format string, f Feature) bool {
	featureMu.RLock()
	defer featureMu.RUnlock()
	return features[format][f]
}

// Features returns the features registered for a format, sorted.
func Features(format string) []Feature {
	featureMu.RLock()
	defer featureMu.RUnlock()
	fs := make([]Feature, 0, len(features[format]))
	for f := range features[format] {
		fs = append(fs, f)
	}
	slices.Sort(fs)
	return fs
}

// FormatsWith returns the formats that registered a feature, sorted.
func FormatsWith(f Feature) []string {
	featureMu.RLock()
	defer featureMu.RUnlock()
	var out []string
	for name, m := range features {
		if m[f] {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// formatList names formats in a message: "maven", "apk and apt", "apk, apt and rpm"; "no" if there are none.
func formatList(formats []string) string {
	switch len(formats) {
	case 0:
		return "no"
	case 1:
		return formats[0]
	}
	return strings.Join(formats[:len(formats)-1], ", ") + " and " + formats[len(formats)-1]
}

// FormatsWithText names the formats that registered a feature, for messages: "generic", "apk, apt and rpm".
func FormatsWithText(f Feature) string { return formatList(FormatsWith(f)) }
