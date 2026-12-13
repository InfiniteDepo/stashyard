// SPDX-License-Identifier: Apache-2.0

package vuln

// PURLTypes returns the registered package URL types by type: the OSV ecosystem, or "release" for distribution
// types, whose ecosystem depends on the release.
func PURLTypes() map[string]string {
	purlMu.RLock()
	defer purlMu.RUnlock()
	out := map[string]string{}
	for k, t := range purlTypes {
		out[k] = t.Ecosystem
		if t.Release != nil {
			out[k] = "release"
		}
	}
	return out
}
